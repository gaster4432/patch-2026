[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
if (!(Test-Path -LiteralPath $vswhere)) { throw 'Visual Studio C++ x64 build tools are required.' }
$installation = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if (!$installation) { throw 'Visual Studio C++ x64 build tools are required.' }
$developerCommand = Join-Path $installation 'Common7\Tools\VsDevCmd.bat'
$build = Join-Path $root 'x64\Build\Tests'
New-Item -ItemType Directory -Force -Path $build | Out-Null
$recipe = Join-Path $build 'run-config-tests.cmd'
$source = Join-Path $root 'tests\ConfigTests.cpp'
$executable = Join-Path $build 'ConfigTests.exe'
$commands = @"
@echo off
call "$developerCommand" -arch=x64 -host_arch=x64
if errorlevel 1 exit /b 1
cd /d "$build"
if errorlevel 1 exit /b 1
cl /nologo /W4 /WX /O2 /MT /EHsc /std:c++17 "$source" /Fe"$executable"
if errorlevel 1 exit /b 1
"$executable"
if errorlevel 1 exit /b 1
exit /b 0
"@
[IO.File]::WriteAllText($recipe, $commands, [Text.Encoding]::ASCII)
& $env:ComSpec /d /c $recipe
if ($LASTEXITCODE -ne 0) { throw "Native tests failed: $LASTEXITCODE" }
