import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

TESTAPP = ROOT / "build" / "x64" / "Debug" / "testapp.exe"
HOST = ROOT / "build" / "x64" / "Release" / "dbghost.exe"
TESTAPP32 = ROOT / "build" / "x86" / "Debug" / "testapp.exe"
HOST32 = ROOT / "build" / "x86" / "Release" / "dbghost.exe"


def pytest_collection_modifyitems(config, items):
    for marker, paths in (("integration", (TESTAPP, HOST)), ("x86", (TESTAPP32, HOST32))):
        missing = [str(p) for p in paths if not p.is_file()]
        if not missing:
            continue
        skip = pytest.mark.skip(reason=f"build outputs missing: {', '.join(missing)}")
        for item in items:
            if marker in item.keywords:
                item.add_marker(skip)


def pytest_configure(config):
    config.addinivalue_line("markers", "integration: needs dbghost.exe and testapp.exe built")
    config.addinivalue_line("markers", "x86: needs the 32-bit dbghost.exe and testapp.exe built")
    config.addinivalue_line("markers", "desktop: opens windows; needs an interactive desktop")
    config.addinivalue_line("markers", "excel: opens a private Excel window and drives its GUI")


@pytest.fixture(autouse=True)
def isolated_home(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENTIC_WINDBG_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("AGENTIC_WINDBG_HOST", str(HOST))
    monkeypatch.setenv("AGENTIC_WINDBG_HOST_X86", str(HOST32))


@pytest.fixture
def core():
    from awdbg.core import Core

    c = Core()
    yield c
    c.shutdown()


@pytest.fixture
def app_cmd():
    def make(*args: str) -> str:
        return subprocess.list2cmdline([str(TESTAPP), *args])

    return make


@pytest.fixture
def app32_cmd():
    def make(*args: str) -> str:
        return subprocess.list2cmdline([str(TESTAPP32), *args])

    return make


def _waiting(exe: Path):
    p = subprocess.Popen([str(exe), "wait"], stdout=subprocess.DEVNULL, creationflags=0x08000000)
    time.sleep(0.5)
    return p


def _stop(p):
    if p.poll() is None:
        p.kill()
        p.wait(timeout=10)


@pytest.fixture
def waiting_app():
    """A running `testapp wait` that the test can attach to; killed afterwards if still alive."""
    p = _waiting(TESTAPP)
    yield p
    _stop(p)


@pytest.fixture
def waiting_app32():
    p = _waiting(TESTAPP32)
    yield p
    _stop(p)


class Gui:
    """A running `testapp gui` under the debugger, with its window."""

    def __init__(self, core, command_line: str):
        self.core = core
        core.launch(command_line, stop_at="none")
        deadline = time.time() + 20
        while not (found := [w for w in self.windows() if w["class"] == "AgenticTestWindow"]):
            assert time.time() < deadline, "gui window never appeared"
            time.sleep(0.1)
        self.hwnd = found[0]["hwnd"]
        self.pid = found[0]["pid"]

    def windows(self):
        return self.core.call(None, "ui_windows")["windows"]

    def title(self):
        return next((w["title"] for w in self.windows() if w["hwnd"] == self.hwnd), None)

    def call(self, method, **params):
        return self.core.call(None, method, {"hwnd": self.hwnd, **params})

    def element(self, automation_id):
        return self.call("ui_walk_find", automation_id=automation_id)["matched"]


@pytest.fixture(params=["x64", pytest.param("x86", marks=pytest.mark.x86)])
def gui(request, core):
    exe = TESTAPP if request.param == "x64" else TESTAPP32
    g = Gui(core, subprocess.list2cmdline([str(exe), "gui"]))
    assert core.sessions["s1"].host.arch == request.param
    return g
