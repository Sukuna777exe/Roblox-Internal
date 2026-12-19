# tools/build.ps1 - configure + build rbxexec.dll and rbxinject.exe (x64)
param(
    [string]$Config = "Release",
    [string]$Generator = "Visual Studio 17 2022"
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$build = Join-Path $root "build"

cmake -S $root -B $build -G $Generator -A x64
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

cmake --build $build --config $Config
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host ""
Write-Host ("built: {0}" -f (Join-Path $build "bin\rbxexec.dll"))
Write-Host ("built: {0}" -f (Join-Path $build "bin\rbxinject.exe"))
