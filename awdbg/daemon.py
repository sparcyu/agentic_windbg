"""Background daemon that keeps debugging sessions alive between CLI invocations.

Transport: a per-user named pipe (\\\\.\\pipe\\agentic-windbg-<user>) via
multiprocessing.connection, authenticated with a random key stored in the user's data folder.
Messages are JSON (send_bytes/recv_bytes); nothing is unpickled.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import subprocess
import sys
import threading
import time
from multiprocessing.connection import AuthenticationError, Client, Listener
from pathlib import Path
from typing import Any

from .core import Core, data_root
from .host import HostError

DETACHED_PROCESS = 0x00000008
CREATE_NEW_PROCESS_GROUP = 0x00000200
CREATE_BREAKAWAY_FROM_JOB = 0x01000000
IDLE_TIMEOUT_S = int(os.environ.get("AGENTIC_WINDBG_DAEMON_IDLE", "1800"))


def pipe_name() -> str:
    override = os.environ.get("AGENTIC_WINDBG_PIPE")
    if override:
        return override if override.startswith("\\\\") else rf"\\.\pipe\{override}"
    user = re.sub(r"[^A-Za-z0-9_.-]", "_", os.environ.get("USERNAME", "user"))
    return rf"\\.\pipe\agentic-windbg-{user}"


def _key(create: bool) -> bytes:
    path = data_root() / "daemon.key"
    if path.exists():
        return bytes.fromhex(path.read_text().strip())
    if not create:
        raise HostError("daemon_not_running", "the awdbg daemon has never been started")
    key = secrets.token_bytes(32)
    path.write_text(key.hex())
    return key


class Daemon:
    def __init__(self, idle_timeout_s: int = IDLE_TIMEOUT_S):
        self.core = Core()
        self.idle_timeout_s = idle_timeout_s
        self.last_activity = time.time()
        self.active = 0
        self.stop = threading.Event()

    def dispatch(self, op: str, args: dict) -> Any:
        c = self.core
        if op == "ping":
            return {"pid": os.getpid(), "sessions": list(c.sessions), "idle_timeout_s": self.idle_timeout_s}
        if op == "launch":
            return c.launch(**args)
        if op == "attach":
            return c.attach(**args)
        if op == "list_processes":
            return c.list_processes(**args)
        if op == "list_sessions":
            return c.list_sessions()
        if op == "end":
            return c.end(**args)
        if op == "call":
            return c.call(args.get("session"), args["method"], args.get("params") or {},
                          max_chars=args.get("max_chars"), grep=args.get("grep"))
        if op == "shutdown":
            self.stop.set()
            return {"stopping": True, "sessions_ended": list(c.sessions)}
        raise HostError("bad_params", f"unknown daemon op '{op}'")

    def handle(self, conn) -> None:
        self.active += 1
        try:
            req = json.loads(conn.recv_bytes())
            try:
                res = {"ok": True, "result": self.dispatch(req.get("op", ""), req.get("args") or {})}
            except HostError as e:
                res = {"ok": False, "error": e.to_dict()}
            except Exception as e:  # keep the daemon alive whatever happens
                res = {"ok": False, "error": {"code": "internal_error", "message": repr(e)}}
            conn.send_bytes(json.dumps(res, default=str).encode("utf-8"))
        except (EOFError, OSError, ValueError):
            pass
        finally:
            self.active -= 1
            self.last_activity = time.time()
            conn.close()

    def serve(self) -> None:
        key = _key(create=True)
        listener = Listener(pipe_name(), family="AF_PIPE", authkey=key)
        (data_root() / "daemon.pid").write_text(str(os.getpid()))
        threading.Thread(target=self._idle_watch, daemon=True).start()
        try:
            while not self.stop.is_set():
                try:
                    conn = listener.accept()
                except (AuthenticationError, EOFError, OSError):
                    continue
                if self.stop.is_set():
                    conn.close()
                    break
                self.last_activity = time.time()
                threading.Thread(target=self.handle, args=(conn,), daemon=True).start()
        finally:
            self.core.shutdown()
            listener.close()
            try:
                (data_root() / "daemon.pid").unlink()
            except OSError:
                pass

    def _idle_watch(self) -> None:
        while not self.stop.wait(5):
            self.core.sweep()
            idle = time.time() - self.last_activity
            if not self.core.sessions and not self.active and idle > self.idle_timeout_s:
                self.stop.set()
        try:  # wake the blocking accept()
            Client(pipe_name(), family="AF_PIPE", authkey=_key(create=False)).close()
        except Exception:
            pass


def spawn_daemon() -> None:
    exe = Path(sys.executable)
    pyw = exe.with_name("pythonw.exe")
    if pyw.exists():
        exe = pyw
    env = dict(os.environ)
    root = str(Path(__file__).resolve().parents[1])
    env["PYTHONPATH"] = root + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    log = open(data_root() / "daemon.log", "ab")
    args = [str(exe), "-m", "awdbg", "daemon", "run"]
    flags = DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP
    try:  # leave the caller's job object so the daemon outlives the shell that started it
        subprocess.Popen(args, env=env, stdin=subprocess.DEVNULL, stdout=log, stderr=log,
                         creationflags=flags | CREATE_BREAKAWAY_FROM_JOB, close_fds=True)
    except OSError:
        subprocess.Popen(args, env=env, stdin=subprocess.DEVNULL, stdout=log, stderr=log,
                         creationflags=flags, close_fds=True)
    finally:
        log.close()


def connect(autostart: bool = True, wait_s: float = 15.0):
    try:
        return Client(pipe_name(), family="AF_PIPE", authkey=_key(create=False))
    except (FileNotFoundError, HostError, ConnectionError, OSError):
        if not autostart:
            raise HostError("daemon_not_running", "the awdbg daemon is not running")
    _key(create=True)
    spawn_daemon()
    deadline = time.time() + wait_s
    last: Exception | None = None
    while time.time() < deadline:
        time.sleep(0.2)
        try:
            return Client(pipe_name(), family="AF_PIPE", authkey=_key(create=False))
        except (FileNotFoundError, ConnectionError, OSError) as e:
            last = e
    raise HostError("daemon_start_failed", f"could not reach the awdbg daemon ({last}); see {data_root() / 'daemon.log'}")


class DaemonBackend:
    """Same interface as Core, but forwards every call to the daemon."""

    def __init__(self, autostart: bool = True):
        self.autostart = autostart

    def request(self, op: str, args: dict | None = None) -> Any:
        conn = connect(self.autostart)
        try:
            conn.send_bytes(json.dumps({"op": op, "args": args or {}}).encode("utf-8"))
            res = json.loads(conn.recv_bytes())
        except (EOFError, OSError) as e:
            raise HostError("daemon_error", f"lost connection to the awdbg daemon: {e}")
        finally:
            conn.close()
        if res.get("ok"):
            return res.get("result")
        err = dict(res.get("error") or {})
        raise HostError(err.pop("code", "error"), err.pop("message", ""), err)

    def launch(self, command_line: str, **params: Any) -> dict:
        return self.request("launch", {"command_line": command_line, **params})

    def attach(self, pid: int | None = None, name: str | None = None, **params: Any) -> dict:
        return self.request("attach", {"pid": pid, "name": name, **params})

    def list_processes(self, filter: str | None = None) -> dict:
        return self.request("list_processes", {"filter": filter})

    def list_sessions(self) -> dict:
        return self.request("list_sessions")

    def end(self, session: str | None = None, action: str = "auto") -> dict:
        return self.request("end", {"session": session, "action": action})

    def call(self, session: str | None, method: str, params: dict | None = None,
             max_chars: int | None = None, grep: str | None = None) -> dict:
        return self.request("call", {"session": session, "method": method, "params": params or {},
                                     "max_chars": max_chars, "grep": grep})


def run() -> None:
    Daemon().serve()
