"""Client for dbghost.exe: spawns the native host and speaks its line-delimited JSON protocol."""

from __future__ import annotations

import itertools
import json
import os
import subprocess
import threading
from concurrent.futures import Future
from concurrent.futures import TimeoutError as FutureTimeout
from pathlib import Path
from typing import Any

CREATE_NO_WINDOW = 0x08000000

# Methods whose timeout_ms means "how long to wait for the target to stop".
_WAIT_METHODS = {"launch", "attach", "go", "step", "run_to", "wait", "break"}

END_ACTIONS = ("auto", "detach", "terminate")


class HostError(Exception):
    """An error reported by dbghost, or a failure talking to it."""

    def __init__(self, code: str, message: str, data: dict | None = None):
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message
        self.data = data or {}

    def to_dict(self) -> dict:
        d = {"code": self.code, "message": self.message}
        for k, v in self.data.items():
            if k not in d:
                d[k] = v
        return d


def check_end_action(action: str, name: str = "action") -> None:
    if action not in END_ACTIONS:
        raise HostError("bad_params", f"{name} must be one of {', '.join(END_ACTIONS)}, not {action!r}")


def find_host_exe(arch: str | None = None) -> Path:
    """Locate the dbghost.exe built for arch ("x64", "x86", "arm64"; default: the OS's).

    Order: $AGENTIC_WINDBG_HOST_<ARCH> (and $AGENTIC_WINDBG_HOST for 64-bit), the copy bundled
    in the package (bin/<arch>/), then the repo's build output; the newest file wins.
    """
    from .winutil import native_arch

    native = native_arch()
    arch = arch or native
    envs = [f"AGENTIC_WINDBG_HOST_{arch.upper()}"] + (["AGENTIC_WINDBG_HOST"] if arch == native else [])
    for name in envs:
        env = os.environ.get(name)
        if env:
            p = Path(env)
            if p.is_file():
                return p
            raise HostError("host_not_found", f"{name} points to a missing file: {env}")
    here = Path(__file__).resolve()
    repo = here.parents[1]
    candidates = [here.parent / "bin" / arch / "dbghost.exe"]
    candidates += [repo / "build" / arch / cfg / "dbghost.exe" for cfg in ("Release", "Debug")]
    found = [c for c in candidates if c.is_file()]
    if found:
        return max(found, key=lambda c: c.stat().st_mtime)  # a fresh build beats a stale bundled copy
    platform = {"x86": "Win32"}.get(arch, arch)
    raise HostError(
        "host_not_found",
        f"no {arch} dbghost.exe found; build DbgHost/DbgHost.vcxproj (Release|{platform}) with build.ps1, "
        f"or set AGENTIC_WINDBG_HOST_{arch.upper()}",
    )


class HostClient:
    """One dbghost.exe process = one debugging session."""

    def __init__(
        self,
        exe: str | Path | None = None,
        dbgeng_dir: str | None = None,
        allow_shell: bool = False,
        stderr_path: str | Path | None = None,
        ready_timeout: float = 15.0,
        arch: str | None = None,
    ):
        self.exe = Path(exe) if exe else find_host_exe(arch)
        args = [str(self.exe)]
        dbgeng_dir = dbgeng_dir or os.environ.get("AGENTIC_WINDBG_DBGENG_DIR")
        if dbgeng_dir:
            args += ["--dbgeng-dir", dbgeng_dir]
        if allow_shell:
            args.append("--allow-shell")
        self._stderr = open(stderr_path, "ab") if stderr_path else subprocess.DEVNULL
        self.proc = subprocess.Popen(
            args,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=self._stderr,
            creationflags=CREATE_NO_WINDOW,
        )
        self._ids = itertools.count(1)
        self._pending: dict[int, Future] = {}
        self._lock = threading.Lock()
        self._write_lock = threading.Lock()
        self._close_lock = threading.Lock()
        self._closed: dict | None = None
        self._ready: Future = Future()
        self.dead_reason: str | None = None
        self._reader = threading.Thread(target=self._read_loop, name="dbghost-reader", daemon=True)
        self._reader.start()
        try:
            hello = self._ready.result(timeout=ready_timeout)
        except FutureTimeout:
            self.kill()
            raise HostError("host_start_failed", "dbghost did not report ready in time")
        if hello.get("event") == "fatal":
            self.kill()
            raise HostError("host_start_failed", hello.get("error", "dbghost failed to start"))
        self.info = hello
        self.arch: str = hello.get("arch", "")

    # -- reading ---------------------------------------------------------------

    def _read_loop(self) -> None:
        assert self.proc.stdout is not None
        try:
            for raw in self.proc.stdout:
                line = raw.strip()
                if not line:
                    continue
                try:
                    msg = json.loads(line)
                except ValueError:
                    continue
                if "event" in msg and "id" not in msg:
                    if not self._ready.done():
                        self._ready.set_result(msg)
                    continue
                mid = msg.get("id")
                with self._lock:
                    fut = self._pending.pop(mid, None) if isinstance(mid, int) else None
                if fut is not None and not fut.done():
                    fut.set_result(msg)
        finally:
            self.dead_reason = self.dead_reason or f"dbghost exited (code {self.proc.poll()})"
            if not self._ready.done():
                self._ready.set_result({"event": "fatal", "error": self.dead_reason})
            with self._lock:
                pending, self._pending = self._pending, {}
            for fut in pending.values():
                if not fut.done():
                    fut.set_exception(HostError("host_died", self.dead_reason))

    # -- calls -----------------------------------------------------------------

    @property
    def alive(self) -> bool:
        return self.proc.poll() is None and self.dead_reason is None

    def call(self, method: str, params: dict | None = None, timeout: float | None = None) -> tuple[dict, str]:
        """Send one request. Returns (result, state); raises HostError on an error reply."""
        if not self.alive:
            raise HostError("host_died", self.dead_reason or "dbghost is not running")
        params = {k: v for k, v in (params or {}).items() if v is not None}
        if timeout is None:
            timeout = _default_timeout(method, params)
        mid = next(self._ids)
        fut: Future = Future()
        with self._lock:
            self._pending[mid] = fut
        line = json.dumps({"id": mid, "method": method, "params": params}) + "\n"
        try:
            with self._write_lock:
                assert self.proc.stdin is not None
                self.proc.stdin.write(line.encode("utf-8"))
                self.proc.stdin.flush()
        except OSError as e:
            with self._lock:
                self._pending.pop(mid, None)
            raise HostError("host_died", f"cannot write to dbghost: {e}")
        try:
            msg = fut.result(timeout=timeout)
        except FutureTimeout:
            with self._lock:
                self._pending.pop(mid, None)
            raise HostError("host_timeout", f"no reply from dbghost to '{method}' within {timeout:.0f}s")
        state = msg.get("state", "unknown")
        if "error" in msg:
            err = dict(msg["error"])
            code = err.pop("code", "error")
            message = err.pop("message", "")
            err["state"] = state
            raise HostError(code, message, err)
        return msg.get("result", {}), state

    def close(self, action: str = "auto", timeout: float = 20.0) -> dict:
        """End the session (detach/terminate per action), stop dbghost and report how that went.

        The only place that sends "shutdown", and it sends it once: closing again returns the first
        report. "debugger" says what the engine did (ended, no_target, failed, timeout, host_died or
        unknown), "target" what the process itself shows, "host" how dbghost.exe ended.
        """
        check_end_action(action)
        with self._close_lock:
            if self._closed is not None:
                return self._closed
            out: dict[str, Any] = {"requested_action": action}
            try:
                r, _ = self.call("shutdown", {"action": action}, timeout=timeout)
                out.update(r)
                out.setdefault("debugger", {"outcome": "unknown"})  # a dbghost that predates the report
            except HostError as e:
                outcome = {"host_timeout": "timeout", "host_died": "host_died"}.get(e.code, "failed")
                out["debugger"] = {"outcome": outcome, "error": e.to_dict()}
            try:
                self.proc.wait(timeout=0.1 if out["debugger"]["outcome"] == "timeout" else 5)
                out["host"] = {"outcome": "exited", "exit_code": self.proc.returncode}
            except subprocess.TimeoutExpired:
                self.kill()
                out["host"] = {"outcome": "killed"}
            self._close_files()
            self._closed = out
            return out

    def kill(self) -> None:
        try:
            self.proc.kill()
            self.proc.wait(timeout=5)
        except Exception:
            pass
        self._close_files()

    def _close_files(self) -> None:
        for f in (self.proc.stdin, self.proc.stdout):
            try:
                if f:
                    f.close()
            except Exception:
                pass
        if self._stderr not in (None, subprocess.DEVNULL):
            try:
                self._stderr.close()  # type: ignore[union-attr]
            except Exception:
                pass


def _default_timeout(method: str, params: dict[str, Any]) -> float:
    # dbghost always answers wait-style requests by their timeout_ms; leave generous slack
    # for symbol downloads that can block the engine thread.
    if method in _WAIT_METHODS:
        return params.get("timeout_ms", 30000) / 1000.0 + 120.0
    if method == "exec":
        return (params.get("timeout_ms", 60000) + params.get("wait_ms", 10000)) / 1000.0 + 60.0
    return params.get("timeout_ms", 60000) / 1000.0 + 120.0
