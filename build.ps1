<#
.SYNOPSIS
  Build dbghost.exe (Release) and the test programs (Debug) for each platform, then copy each
  dbghost.exe into the Python package (awdbg\bin\<arch>\) so `pip install .` ships it.
  The 32-bit host (Win32) is needed for 32-bit targets such as 32-bit Office.
.EXAMPLE
  .\build.ps1                       # x64 + Win32
  .\build.ps1 -Platforms ARM64 -SkipTestApp
#>
param(
    [ValidateSet('x64', 'Win32', 'ARM64')] [string[]] $Platforms = @('x64', 'Win32'),
    [switch] $SkipTestApp
)
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot

$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
if (-not (Test-Path $vswhere)) { throw 'vswhere.exe not found: install Visual Studio 2022 with the C++ workload' }
$msbuild = & $vswhere -latest -requires Microsoft.Component.MSBuild -find 'MSBuild\**\Bin\MSBuild.exe' | Select-Object -First 1
if (-not $msbuild) { throw 'MSBuild.exe not found' }

foreach ($platform in $Platforms) {
    $arch = if ($platform -eq 'Win32') { 'x86' } else { $platform.ToLower() }
    & $msbuild (Join-Path $root 'DbgHost\DbgHost.vcxproj') -p:Configuration=Release -p:Platform=$platform -m -nologo -v:minimal
    if ($LASTEXITCODE) { throw "dbghost build failed ($platform)" }
    if (-not $SkipTestApp) {
        & $msbuild (Join-Path $root 'TestApp\TestApp.vcxproj') -p:Configuration=Debug -p:Platform=$platform -m -nologo -v:minimal
        if ($LASTEXITCODE) { throw "testapp build failed ($platform)" }
        & $msbuild (Join-Path $root 'ExcelOpenTest\ExcelOpenTest.vcxproj') -p:Configuration=Debug -p:Platform=$platform -m -nologo -v:minimal
        if ($LASTEXITCODE) { throw "excel_open_test build failed ($platform)" }
    }
    $bin = Join-Path $root "awdbg\bin\$arch"
    New-Item -ItemType Directory -Force $bin | Out-Null
    Copy-Item (Join-Path $root "build\$arch\Release\dbghost.exe") $bin -Force
    Write-Host "dbghost.exe ($arch) -> $bin"
}
