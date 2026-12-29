"""Session management and agent-oriented output shaping, shared by the MCP server and the CLI daemon."""

from __future__ import annotations

import itertools
import json
import os
import re
import threading
import time
from collections import deque
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Iterator

from .host import HostClient, HostError, check_end_action, find_host_exe
from .winutil import ProcessWatch, exe_arch, native_arch, pids_by_name, process_arch, resolve_program, split_program

DEFAULT_MAX_CHARS = int(os.environ.get("AGENTIC_WINDBG_MAX_CHARS", "12000"))
_TEXT_FIELDS = ("output", "debuggee_output", "errors", "engine_messages")


def data_root() -> Path:
    base = os.environ.get("AGENTIC_WINDBG_HOME")
    if base:
        root = Path(base)
    else:
        root = Path(os.environ.get("LOCALAPPDATA", Path.home())) / "agentic_windbg"
    root.mkdir(parents=True, exist_ok=True)
    return root


def _iso(t: float) -> str:
    return datetime.fromtimestamp(t).isoformat(timespec="seconds")


def shape_text(text: str, max_chars: int, save_path: Path | None, grep: str | None = None) -> tuple[str, dict]:
    """Bound a block of debugger output for an agent's context window.

    grep keeps only matching lines (case-insensitive regex). If the result is still longer than
    max_chars, the full text is written to save_path and the middle is elided.
    """
    meta: dict[str, Any] = {}
    full = text
    if grep:
        try:
            rx = re.compile(grep, re.IGNORECASE)
        except re.error as e:
            raise HostError("bad_params", f"invalid grep pattern: {e}")
        lines = text.splitlines()
        kept = [ln for ln in lines if rx.search(ln)]
        meta["grep"] = {"pattern": grep, "matched_lines": len(kept), "total_lines": len(lines)}
        text = "\n".join(kept)
    if max_chars and len(text) > max_chars:
        where = ""
        if save_path is not None:
            save_path.parent.mkdir(parents=True, exist_ok=True)
            save_path.write_text(full, encoding="utf-8", errors="replace")
            meta["full_output_file"] = str(save_path)
            where = f"; full output saved to {save_path}"
        head_n = int(max_chars * 0.6)
        tail_n = max_chars - head_n
        head = text[:head_n]
        cut = head.rfind("\n")
        if cut > head_n // 2:
            head = head[: cut + 1]
        tail = text[-tail_n:]
        cut = tail.find("\n")
        if 0 <= cut < tail_n // 2:
            tail = tail[cut + 1 :]
        omitted = text[len(head) : len(text) - len(tail)]
        text = (
            f"{head}\n... [{len(omitted)} chars / {omitted.count(chr(10))} lines omitted of "
            f"{len(full)} chars{where}] ...\n{tail}"
        )
        meta["truncated"] = True
    return text, meta


class Session:
    def __init__(self, sid: str, host: HostClient, log_dir: Path, label: str, now: float | None = None):
        self.id = sid
        self.host = host
        self.log_dir = log_dir
        self.label = label
        self.created = self.last_activity = time.time() if now is None else now
        self.busy = 0  # requests in progress; guarded by Core's lock, like last_activity
        self.expire_after_s: float | None = None
        self.expire_action = "auto"
        self.default_action = "terminate"  # what "auto" does: "detach" for an attached target
        self.watch: ProcessWatch | None = None
        self._seq = itertools.count(1)
        self._log_lock = threading.Lock()

    def log(self, entry: dict) -> None:
        entry = {"t": datetime.now().isoformat(timespec="milliseconds"), **entry}
        with self._log_lock:
            with open(self.log_dir / "transcript.jsonl", "a", encoding="utf-8") as f:
                f.write(json.dumps(entry, ensure_ascii=False, default=str) + "\n")

    def call(self, method: str, params: dict | None = None, max_chars: int | None = None,
             grep: str | None = None) -> dict:
        params = {k: v for k, v in (params or {}).items() if v is not None}
        n = next(self._seq)
        try:
            result, state = self.host.call(method, params)
        except HostError as e:
            self.log({"n": n, "method": method, "params": params, "error": e.to_dict()})
            raise
        self.log({"n": n, "method": method, "params": params, "result": result, "state": state})
        result.setdefault("state", state)
        return self.shape(result, n, max_chars, grep)

    def shape(self, result: dict, n: int, max_chars: int | None, grep: str | None) -> dict:
        limit = DEFAULT_MAX_CHARS if max_chars is None else max_chars
        for field in _TEXT_FIELDS:
            v = result.get(field)
            if not isinstance(v, str) or not v:
                continue
            text, meta = shape_text(
                v, limit, self.log_dir / f"{n:04d}-{field}.txt", grep if field == "output" else None
            )
            result[field] = text
            if meta:
                result.setdefault("shaping", {})[field] = meta
        return result


class Core:
    """Owns debugging sessions. Each session is a separate dbghost.exe process."""

    def __init__(self, host_exe: str | None = None, dbgeng_dir: str | None = None, allow_shell: bool = False,
                 clock: Callable[[], float] = time.time, sweep_interval_s: float = 5.0):
        """sweep_interval_s: how often to look for expired sessions (0: only when sweep() is called)."""
        self.clock = clock
        self.sweep_interval_s = sweep_interval_s
        self._sweeper: threading.Thread | None = None
        self._stop = threading.Event()
        self.recently_closed: deque[dict] = deque(maxlen=20)  # sessions that no client closed
        self.host_exe = host_exe
        self.dbgeng_dir = dbgeng_dir
        self.allow_shell = allow_shell
        self.sessions: dict[str, Session] = {}
        self._lock = threading.Lock()
        self._ids = itertools.count(1)
        self.root = data_root() / "sessions"

    # -- lifecycle ---------------------------------------------------------------

    def _pick_host(self, target_arch: str | None) -> tuple[str | None, list[str]]:
        """Choose the dbghost.exe matching the target's architecture. Returns (exe, warnings)."""
        if self.host_exe:
            return self.host_exe, []
        arch = target_arch or native_arch()
        try:
            return str(find_host_exe(arch)), []
        except HostError as e:
            if arch == native_arch():
                raise
            # A 64-bit engine can still debug a 32-bit process through WOW64, less cleanly.
            return str(find_host_exe(native_arch())), [
                f"{e.message}. Using the {native_arch()} host instead: 32-bit stacks may show the WOW64 "
                "layer (exec('.effmach x86') switches the view)."
            ]

    def _new_session(self, label: str, target_arch: str | None) -> tuple[Session, list[str]]:
        exe, warnings = self._pick_host(target_arch)
        with self._lock:
            sid = f"s{next(self._ids)}"
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        log_dir = self.root / f"{stamp}-{os.getpid()}-{sid}"
        log_dir.mkdir(parents=True, exist_ok=True)
        host = HostClient(exe, self.dbgeng_dir, self.allow_shell, stderr_path=log_dir / "dbghost.log")
        return Session(sid, host, log_dir, label, self.clock()), warnings

    def _start(self, method: str, label: str, params: dict, target_arch: str | None,
               extra: dict | None = None) -> dict:
        expire_after_s = params.pop("expire_after_s", None)
        expire_action = params.pop("expire_action", None) or "auto"
        check_end_action(expire_action, "expire_action")
        if expire_after_s is not None and not expire_after_s > 0:
            raise HostError("bad_params", "expire_after_s must be greater than 0")
        s, warnings = self._new_session(label, target_arch)
        s.expire_after_s, s.expire_action = expire_after_s, expire_action
        s.default_action = "detach" if method == "attach" else "terminate"
        try:
            result = s.call(method, params)
            pid = (result.get("target") or {}).get("pid") or params.get("pid")
            if not pid:  # still starting, so the reply does not name the process yet
                pid = (s.host.call("status", timeout=10)[0].get("target") or {}).get("pid")
        except Exception:
            s.host.close("auto")
            raise
        if pid:
            s.watch = ProcessWatch(pid)
        with self._lock:
            s.last_activity = self.clock()
            self.sessions[s.id] = s
        out = {"session": s.id, **(extra or {}), **result,
               "debugger_arch": s.host.arch, "log_dir": str(s.log_dir)}
        if expire_after_s is not None:
            out["expiry"] = self._expiry(s)
            self._start_sweeper()
        if warnings:
            out["warnings"] = warnings + out.get("warnings", [])
        return out

    def launch(self, command_line: str, **params: Any) -> dict:
        path, how = resolve_program(command_line, params.get("cwd"))
        extra: dict[str, Any] = {}
        if how == "app_paths" and path:
            # CreateProcess does not consult App Paths (that is how "excel.exe" works in Run/Start).
            _, rest = split_program(command_line)
            command_line = f'"{path}"{rest}'
            extra["resolved_program"] = path
        arch = exe_arch(path) if path else None
        return self._start("launch", command_line, {"command_line": command_line, **params}, arch, extra)

    def attach(self, pid: int | None = None, name: str | None = None, **params: Any) -> dict:
        label = f"pid {pid}"
        if not pid and name:
            pids = pids_by_name(name)
            if not pids:
                raise HostError("not_found", f"no running process named '{name}'; see list_processes")
            if len(pids) > 1:
                raise HostError("ambiguous", f"{len(pids)} processes are named '{name}'; pass pid",
                                {"pids": pids})
            pid, label = pids[0], f"{name} (pid {pids[0]})"
        return self._start("attach", label, {"pid": pid, **params}, process_arch(pid) if pid else None)

    def list_processes(self, filter: str | None = None) -> dict:
        host = HostClient(self.host_exe, self.dbgeng_dir)
        try:
            result, _ = host.call("list_processes", {"filter": filter})
            return result
        finally:
            host.close()

    def end(self, session: str | None = None, action: str = "auto") -> dict:
        """End a session and report what happened to the debugger and, separately, to the target.

        ended: the session is closed (always true on return). verified: the target was seen to have
        exited (terminate) or to be still running (detach); if false, see debugger / target / host.
        """
        check_end_action(action)
        with self._lock:
            s = self.sessions.pop(self._find(session).id)
        return self._close(s, action)

    def _close(self, s: Session, action: str) -> dict:
        """Close a session already taken out of self.sessions (so only one caller gets here)."""
        report = s.host.close(action, timeout=30)
        result: dict[str, Any] = {"session": s.id, "action": action, **report}
        outcome = report["debugger"]["outcome"]
        effective = report.get("effective_action") or (s.default_action if action == "auto" else action)
        result["effective_action"] = effective
        # Without a clean report, look at the process now that dbghost, and its hold on it, is gone.
        if s.watch and (outcome not in ("ended", "no_target") or "target" not in report):
            result["target"] = s.watch.outcome(5000 if effective == "terminate" else 0)
        target = result.setdefault("target", {"outcome": "unverified"})
        if s.watch:
            s.watch.close()
        expected = {"terminate": ("exited",), "detach": ("running",)}.get(effective, ("exited", "none"))
        result["verified"] = target["outcome"] in expected
        if outcome not in ("ended", "no_target"):
            error = report["debugger"].get("error", {}).get("message") or report["debugger"].get("hr", "")
            result["warning"] = (f"the debugger did not confirm the {effective} ({outcome}: {error}); "
                                 f"target afterwards: {target['outcome']}")
        result["ended"] = True
        s.log({"method": "end", "action": action, "result": result})
        return result

    def shutdown(self) -> None:
        self._stop.set()
        for sid in list(self.sessions):
            try:
                self.end(sid)
            except HostError:
                pass

    # -- abandoned sessions ----------------------------------------------------------

    def _expiry(self, s: Session) -> dict:
        assert s.expire_after_s is not None
        left = s.last_activity + s.expire_after_s - self.clock()
        return {"after_s": s.expire_after_s, "action": s.expire_action, "expires_in_s": round(max(0.0, left), 1)}

    def _start_sweeper(self) -> None:
        with self._lock:
            if self._sweeper or not self.sweep_interval_s:
                return
            self._sweeper = threading.Thread(target=self._sweep_loop, name="session-sweeper", daemon=True)
        self._sweeper.start()

    def _sweep_loop(self) -> None:
        while not self._stop.wait(self.sweep_interval_s):
            self.sweep()

    def sweep(self, expire: bool = True) -> list[dict]:
        """Close sessions whose dbghost has died and those whose opted-in expiry has passed.

        A session with a request in progress is left alone. Returns the records of the sessions
        closed; list_sessions shows them as recently_closed.
        """
        taken = []
        with self._lock:
            now = self.clock()
            for s in list(self.sessions.values()):
                if s.busy:
                    continue
                if not s.host.alive:
                    taken.append((s, self._take_abandoned(s, "host_died")))
                elif expire and s.expire_after_s is not None and now - s.last_activity >= s.expire_after_s:
                    taken.append((s, self._take_abandoned(s, "expired")))
        for s, record in taken:
            self._finish_abandoned(s, record)
        return [r for _, r in taken]

    def _take_abandoned(self, s: Session, reason: str) -> dict:  # caller holds the lock
        del self.sessions[s.id]
        record = {"session": s.id, "label": s.label, "reason": reason, "log_dir": str(s.log_dir),
                  "last_activity": _iso(s.last_activity), "closed_at": _iso(self.clock()), "cleanup": "in_progress"}
        self.recently_closed.append(record)
        return record

    def _finish_abandoned(self, s: Session, record: dict) -> None:
        try:
            record["cleanup"] = self._close(s, s.expire_action if record["reason"] == "expired" else "auto")
        except Exception as e:  # keep the sweeper alive whatever happens
            record["cleanup"] = {"error": repr(e)}

    # -- queries -------------------------------------------------------------------

    def list_sessions(self) -> dict:
        self.sweep(expire=False)
        out = []
        for s in list(self.sessions.values()):
            info: dict[str, Any] = {"session": s.id, "label": s.label, "debugger_arch": s.host.arch,
                                    "log_dir": str(s.log_dir),
                                    "age_s": round(self.clock() - s.created),
                                    "last_activity": _iso(s.last_activity)}
            if s.expire_after_s is not None:
                info["expiry"] = self._expiry(s)
            try:
                st, state = s.host.call("status", timeout=10)  # not through call(): looking is not activity
                info["state"] = state
                if "target" in st:
                    info["target"] = st["target"]
            except HostError as e:
                info["state"] = f"error: {e.code}"
            out.append(info)
        result: dict[str, Any] = {"sessions": out}
        if self.recently_closed:
            result["recently_closed"] = list(self.recently_closed)
        return result

    def _find(self, session: str | None) -> Session:  # caller holds the lock
        if session:
            s = self.sessions.get(session)
            if s is not None:
                return s
            closed = next((r for r in reversed(self.recently_closed) if r["session"] == session), None)
            known = ", ".join(self.sessions) or "none"
            if closed:
                raise HostError("no_session", f"session '{session}' was closed: {closed['reason']} "
                                              f"(see list_sessions; active: {known})")
            raise HostError("no_session", f"no session '{session}' (active: {known})")
        if len(self.sessions) == 1:
            return next(iter(self.sessions.values()))
        if not self.sessions:
            last = self.recently_closed[-1] if self.recently_closed else None
            note = f" (session {last['session']} was closed: {last['reason']}; see list_sessions)" if last else ""
            raise HostError("no_session", f"no active session; call launch or attach first{note}")
        raise HostError("ambiguous_session",
                        f"several sessions are active ({', '.join(self.sessions)}); pass session=")

    @contextmanager
    def using(self, session: str | None) -> Iterator[Session]:
        """The session, protected from expiry while in use and renewed afterwards."""
        with self._lock:
            s = self._find(session)
            dead = None if s.host.alive else self._take_abandoned(s, "host_died")
            s.busy += 1
        try:
            if dead:
                self._finish_abandoned(s, dead)
                raise HostError(
                    "host_died",
                    f"dbghost for session {s.id} exited unexpectedly ({s.host.dead_reason}); "
                    f"see {s.log_dir / 'dbghost.log'}",
                )
            yield s
        finally:
            with self._lock:
                s.busy -= 1
                s.last_activity = self.clock()

    def call(self, session: str | None, method: str, params: dict | None = None,
             max_chars: int | None = None, grep: str | None = None) -> dict:
        with self.using(session) as s:
            return s.call(method, params, max_chars=max_chars, grep=grep)
