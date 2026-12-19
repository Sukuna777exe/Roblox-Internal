# tools/harness.ps1 - start the offline Luau host, run the suite, shut it down
#
#   harness.ps1                run every host-agnostic test
#   harness.ps1 -Tag all       run everything (roblox-only tests will fail here)
#   harness.ps1 -Seconds 300   keep the host alive longer
param(
    [int]$Seconds = 120,
    [string]$Tag = "any",
    [string]$Pipe = ""
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$bin = Join-Path $root "build\bin"
$exe = Join-Path $bin "rbxtarget.exe"

if (-not (Test-Path -LiteralPath $exe)) {
    Write-Host "rbxtarget.exe missing - run tools\build.bat first"
    exit 2
}

$stdout = Join-Path $bin "harness.out"
$stderr = Join-Path $bin "harness.err"

# rbxtarget serves the pipe name from executor.ini, overridden by the
# RBXEXEC_PIPE environment variable (dllmain reads it at load). A live attached
# client is a resident rbxexec on the default name "rbxexec": Windows routes
# each connect to one of the instances, so tests sent to "rbxexec" can run
# inside the game client (observed 2026-12-17: the suite ran there, two tests
# reported false failures, and the host resumed mis-ordered). Give the offline
# host its own name so a resident client never collides with a harness run.
if (-not $Pipe) { $Pipe = "rbxexec-harness-$PID" }

$taken = Get-ChildItem '\\.\pipe\' -ErrorAction SilentlyContinue |
         Where-Object { $_.Name -eq $Pipe }
if ($taken) {
    Write-Host ("pipe '{0}' already exists - pick another -Pipe name" -f $Pipe)
    exit 3
}

Write-Host ("starting rbxtarget ({0}s, pipe {1})" -f $Seconds, $Pipe)
$savedPipeEnv = $env:RBXEXEC_PIPE
$env:RBXEXEC_PIPE = $Pipe
try {
    $proc = Start-Process -FilePath $exe -ArgumentList "--seconds", "$Seconds" `
        -WorkingDirectory $bin -PassThru `
        -RedirectStandardOutput $stdout -RedirectStandardError $stderr
}
finally {
    if ($null -eq $savedPipeEnv) { Remove-Item Env:\RBXEXEC_PIPE -ErrorAction SilentlyContinue }
    else { $env:RBXEXEC_PIPE = $savedPipeEnv }
}

$deadline = (Get-Date).AddSeconds(20)
while ((Get-Date) -lt $deadline) {
    $found = Get-ChildItem '\\.\pipe\' -ErrorAction SilentlyContinue |
             Where-Object { $_.Name -eq $Pipe }
    if ($found) { break }
    if ($proc.HasExited) { break }
    Start-Sleep -Milliseconds 200
}

if ($proc.HasExited) {
    Write-Host "rbxtarget exited before the pipe came up:"
    Get-Content $stdout -ErrorAction SilentlyContinue
    Get-Content $stderr -ErrorAction SilentlyContinue
    exit 1
}

# The pipe exists before the Luau state is captured; give capture a moment.
Start-Sleep -Milliseconds 1200

try {
    & (Join-Path $PSScriptRoot "test.ps1") -Tag $Tag -Pipe $Pipe
    $code = $LASTEXITCODE
}
finally {
    if (-not $proc.HasExited) { Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue }
}

Write-Host ""
Write-Host "--- host log tail ---"
Get-Content $stdout -Tail 12 -ErrorAction SilentlyContinue

exit $code
