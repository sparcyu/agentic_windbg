"""Session management and agent-oriented output shaping, shared by the MCP server and the CLI daemon."""

from __future__ import annotations

import itertools
import json
import os
import re
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Any

from .host import HostClient, HostError, find_host_exe
from .winutil import exe_arch, native_arch, pids_by_name, process_arch, resolve_program, split_program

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
    def __init__(self, sid: str, host: HostClient, log_dir: Path, label: str):
        self.id = sid
        self.host = host
        self.log_dir = log_dir
        self.label = label
        self.created = time.time()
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

    def __init__(self, host_exe: str | None = None, dbgeng_dir: str | None = None, allow_shell: bool = False):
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
        return Session(sid, host, log_dir, label), warnings

    def _start(self, method: str, label: str, params: dict, target_arch: str | None,
               extra: dict | None = None) -> dict:
        s, warnings = self._new_session(label, target_arch)
        try:
            result = s.call(method, params)
        except Exception:
            s.host.close("auto")
            raise
        with self._lock:
            self.sessions[s.id] = s
        out = {"session": s.id, **(extra or {}), **result,
               "debugger_arch": s.host.arch, "log_dir": str(s.log_dir)}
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
        s = self.resolve(session)
        result: dict = {"session": s.id, "action": action}
        try:
            r, _ = s.host.call("shutdown", {"action": action}, timeout=30)
            result.update(r)
        except HostError as e:
            result["warning"] = e.message
        s.log({"method": "end", "action": action})
        s.host.close(action)
        with self._lock:
            self.sessions.pop(s.id, None)
        result["ended"] = True
        return result

    def shutdown(self) -> None:
        for sid in list(self.sessions):
            try:
                self.end(sid)
            except HostError:
                pass

    # -- queries -------------------------------------------------------------------

    def list_sessions(self) -> dict:
        out = []
        for s in list(self.sessions.values()):
            info: dict[str, Any] = {"session": s.id, "label": s.label, "debugger_arch": s.host.arch,
                                    "log_dir": str(s.log_dir),
                                    "age_s": round(time.time() - s.created)}
            if s.host.alive:
                try:
                    st, state = s.host.call("status", timeout=10)
                    info["state"] = state
                    if "target" in st:
                        info["target"] = st["target"]
                except HostError as e:
                    info["state"] = f"error: {e.code}"
            else:
                info["state"] = "host_dead"
            out.append(info)
        return {"sessions": out}

    def resolve(self, session: str | None) -> Session:
        with self._lock:
            if session:
                s = self.sessions.get(session)
                if s is None:
                    known = ", ".join(self.sessions) or "none"
                    raise HostError("no_session", f"no session '{session}' (active: {known})")
            elif len(self.sessions) == 1:
                s = next(iter(self.sessions.values()))
            elif not self.sessions:
                raise HostError("no_session", "no active session; call launch or attach first")
            else:
                raise HostError(
                    "ambiguous_session",
                    f"several sessions are active ({', '.join(self.sessions)}); pass session=",
                )
        if not s.host.alive:
            with self._lock:
                self.sessions.pop(s.id, None)
            raise HostError(
                "host_died",
                f"dbghost for session {s.id} exited unexpectedly ({s.host.dead_reason}); "
                f"see {s.log_dir / 'dbghost.log'}",
            )
        return s

    def call(self, session: str | None, method: str, params: dict | None = None,
             max_chars: int | None = None, grep: str | None = None) -> dict:
        return self.resolve(session).call(method, params, max_chars=max_chars, grep=grep)
