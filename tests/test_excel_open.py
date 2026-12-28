"""Runs the C++ UI automation test, ExcelOpenTest/excel_open_test.cpp, as part of the suite."""

import subprocess

import pytest

from conftest import ROOT

EXE = ROOT / "build" / "x64" / "Debug" / "excel_open_test.exe"

pytestmark = [pytest.mark.integration, pytest.mark.x86, pytest.mark.excel]


@pytest.mark.skipif(not EXE.is_file(), reason=f"not built: {EXE}")
def test_open_workbook_from_start_screen():
    p = subprocess.run([str(EXE)], capture_output=True, text=True, encoding="utf-8", timeout=120)
    if p.returncode == 2:
        pytest.skip(p.stdout.strip())
    assert p.returncode == 0, p.stdout + p.stderr
