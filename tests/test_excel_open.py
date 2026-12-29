"""Runs the C++ UI automation test, ExcelOpenTest/excel_open_test.cpp, as part of the suite."""

import json
import subprocess
import sys

import pytest

from conftest import ROOT

EXE = ROOT / "build" / "x64" / "Debug" / "excel_open_test.exe"
FAKE = ROOT / "tests" / "fake_excel_host.py"

pytestmark = pytest.mark.skipif(not EXE.is_file(), reason=f"not built: {EXE}")


def _run(*args):
    p = subprocess.run([str(EXE), *args], capture_output=True, text=True, encoding="utf-8", timeout=120)
    line = next((ln for ln in p.stdout.splitlines() if ln.startswith("RESULT ")), None)
    return p, json.loads(line[len("RESULT "):]) if line else None


@pytest.mark.integration
@pytest.mark.x86
@pytest.mark.desktop
@pytest.mark.excel
def test_open_workbook_from_start_screen():
    p, r = _run("--strict")
    if p.returncode == 2:
        pytest.skip(p.stdout.strip())
    assert p.returncode == 0, p.stdout + p.stderr
    assert r == {"passed": True, "mode": "strict", "workbook": "valid", "windows_closed": True,
                 "process_exited": True, "exit_code": 0, "forced_cleanup": False}


# The outcomes below are played by a fake dbghost: no Excel, no windows on the desktop.
@pytest.mark.parametrize("scenario, strict, relaxed, expected", [
    ("clean", 0, 0, dict(workbook="valid", windows_closed=True, process_exited=True, exit_code=0,
                         forced_cleanup=False)),
    ("lingers", 1, 0, dict(workbook="valid", windows_closed=True, process_exited=False, exit_code=None,
                           forced_cleanup=True)),
    ("dialog_stays", 1, 1, dict(workbook="valid", windows_closed=False, process_exited=False, exit_code=None,
                                forced_cleanup=True)),
    ("nonzero_exit", 1, 1, dict(workbook="valid", windows_closed=True, process_exited=True, exit_code=3,
                                forced_cleanup=False)),
    ("crash", 1, 1, dict(workbook="valid", windows_closed=None, process_exited=False, exit_code=None,
                         forced_cleanup=True)),
    ("host_dies", 1, 1, dict(workbook="valid", windows_closed=None, process_exited=False, exit_code=None,
                             forced_cleanup=True)),
    ("wrong_cell", 1, 1, dict(workbook="invalid", windows_closed=None, process_exited=False, exit_code=None,
                              forced_cleanup=True)),
])
def test_shutdown_outcomes_with_fake_host(scenario, strict, relaxed, expected):
    command = subprocess.list2cmdline([sys.executable, str(FAKE), scenario])
    for flags, code, mode in ((["--strict"], strict, "strict"), ([], relaxed, "workbook_only")):
        p, r = _run(*flags, "--host", command)
        assert p.returncode == code, p.stdout
        assert r == {"passed": code == 0, "mode": mode, **expected}, p.stdout
        assert ("PASSED" in p.stdout) == (code == 0)
        if code == 0 and mode == "workbook_only":
            assert "PASSED (workbook only)" in p.stdout
