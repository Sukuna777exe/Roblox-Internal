# tools/attach_game.ps1 - attach the --dance executor to an already-running client
#
# For the "operator is already in a game" flow: the client was launched by the
# Roblox app, not by a harness. This script finds the newest RobloxPlayerBeta
# process, waits for a safe window in the periodic gate schedule
# (T(k) = 50.95 + 48.2*(k-1) s of process uptime), captures its lua_State
# (--find-vm), starts the resident --dance controller detached (WMI, survives
# this script exiting), waits for installed=1, and runs the requested script.
#
# The injector must stay alive for the life of the client: it parks the mapped
# image through every gate scan. This script never kills it.
param(
    [string]$Script = "",
    [int]$TargetPid = 0,
    [double]$GateFirst = 50.95,
    [double]$GatePeriod = 48.2,
    [double]$MinLead = 15.0,
    [int]$BootTimeoutSec = 25,
    [switch]$NoScript
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
if (-not $Script) { $Script = Join-Path $root 'scripts\fly.lua' }
$injExe = Join-Path $root 'build\bin\rbxinject.exe'
$console = Join-Path $PSScriptRoot 'console.ps1'
$dataDir = Join-Path $env:LOCALAPPDATA 'rbxexec'
$vmFile = Join-Path $dataDir 'vm.txt'
$tmp = Join-Path $env:TEMP 'opencode'
New-Item -ItemType Directory -Force -Path $tmp | Out-Null
$cmdFile = Join-Path $tmp 'attach_cmd.txt'
$danceOut = Join-Path $dataDir 'dance.out'
$danceErr = Join-Path $dataDir 'dance.err'

if (-not (Test-Path $injExe)) { throw "injector missing: $injExe" }
if (-not (Test-Path $Script)) { throw "script missing: $Script" }

$proc = $null
if ($TargetPid -gt 0) {
    $proc = Get-Process -Id $TargetPid -ErrorAction SilentlyContinue
} else {
    $proc = Get-Process RobloxPlayerBeta -ErrorAction SilentlyContinue |
        Sort-Object StartTime -Descending | Select-Object -First 1
}
if (-not $proc) { Write-Output 'attach: no RobloxPlayerBeta process found'; exit 2 }
$target = $proc.Id
$t0 = $proc.StartTime
function Uptime { ((Get-Date) - $t0).TotalSeconds }
function Alive { [bool](Get-Process -Id $target -ErrorAction SilentlyContinue) }
function Say([string]$s) { Write-Output ("[attach +{0:N2}s] {1}" -f (Uptime), $s) }

function Next-Gate([double]$now) {
    $k = [math]::Max(1, [math]::Floor(($now - $GateFirst) / $GatePeriod) + 1)
    while (($GateFirst + $GatePeriod * ($k - 1)) -le ($now + 0.2)) { $k++ }
    return ($GateFirst + $GatePeriod * ($k - 1))
}

function Send-Pipe([string]$cmd, [int]$timeout = 8) {
    Set-Content -Path $cmdFile -Value $cmd -Encoding ASCII -NoNewline
    $o = & powershell -NoProfile -ExecutionPolicy Bypass -File $console -CmdFile $cmdFile -TimeoutSec $timeout 2>&1
    return (($o | Out-String).Trim())
}

Say ("target pid={0} start={1:HH:mm:ss}" -f $target, $t0)
if (Get-Process rbxinject -ErrorAction SilentlyContinue) {
    Say 'note: an rbxinject.exe is already running (stale or resident)'
}

# 1. Wait for a gate-safe window: enough time before the next scan to run
#    --find-vm (~5 s) and boot the controller (~3 s) inside its 10 s lead.
$needBeforeFind = $MinLead + 7.0
for (;;) {
    if (-not (Alive)) { Say 'client exited while waiting'; exit 1 }
    $now = Uptime
    $T = Next-Gate $now
    $rem = $T - $now
    if ($rem -ge $needBeforeFind) { break }
    $waitTo = $T + 2.6
    Say ("too close to gate T={0:N2}s (rem={1:N1}s) - letting it pass uninjected" -f $T, $rem)
    while ((Uptime) -lt $waitTo) {
        if (-not (Alive)) { Say 'client exited while waiting for the gate'; exit 1 }
        Start-Sleep -Milliseconds 100
    }
}

# 2. Capture the game lua_State for this pid.
$findOut = Join-Path $tmp 'attach_findvm.out'
$findErr = Join-Path $tmp 'attach_findvm.err'
$fp = Start-Process -FilePath $injExe -ArgumentList @('--pid', "$target", '--find-vm') -PassThru -NoNewWindow `
    -RedirectStandardOutput $findOut -RedirectStandardError $findErr
if (-not $fp.WaitForExit(30000)) { try { $fp.Kill() } catch {}; Say 'find-vm timed out'; exit 1 }
# Start-Process -PassThru leaves ExitCode null until the handle is waited on
# without a timeout; without this the rc check fails on a successful scan.
try { $fp.WaitForExit() } catch {}
$rc = $fp.ExitCode
$vm = Get-Content $vmFile -ErrorAction SilentlyContinue | Out-String
if (($rc -ne $null -and $rc -ne 0) -or ($vm -notmatch ("(?m)^pid=" + $target + "\s*$"))) {
    Say ("find-vm failed (rc={0}): {1}" -f $rc, ((Get-Content $findOut -ErrorAction SilentlyContinue | Out-String).Trim()))
    exit 1
}
Say ("find-vm ok (up={0:N2}s) - vm.txt holds pid {1}" -f (Uptime), $target)

# 3. If find-vm ate the window, let this gate pass (client is still unmodified),
#    then inject right after it; vm.txt stays valid for this pid.
$now = Uptime
$T = Next-Gate $now
if (($T - $now) -lt $MinLead) {
    $waitTo = $T + 2.6
    Say ("window shortened by find-vm (T={0:N2}s, rem={1:N1}s) - waiting for gate to pass" -f $T, ($T - $now))
    while ((Uptime) -lt $waitTo) {
        if (-not (Alive)) { Say 'client exited while waiting for the gate'; exit 1 }
        Start-Sleep -Milliseconds 100
    }
}

# 4. Start --dance detached through WMI so the controller survives this shell
#    exiting. A tiny .bat carries the redirection without cmd quoting games.
$bat = Join-Path $dataDir 'run_dance.bat'
$batBody = @(
    '@echo off'
    ('"' + $injExe + '" --pid %1 --dance > "' + $danceOut + '" 2> "' + $danceErr + '"')
) -join "`r`n"
Set-Content -Path $bat -Value $batBody -Encoding ASCII
$null = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{
    CommandLine = "cmd.exe /c `"$bat`" $target"; CurrentDirectory = $root
}
Say ("dance controller launched detached: T={0:N2}s next (rem={1:N1}s)" -f (Next-Gate (Uptime)), ((Next-Gate (Uptime)) - (Uptime)))

# 5. Wait for the mapped image to boot.
$booted = $false
$state = ''
$deadline = (Get-Date).AddSeconds($BootTimeoutSec)
while ((Get-Date) -lt $deadline) {
    if (-not (Alive)) { Say 'client exited during boot'; exit 1 }
    $state = Send-Pipe '.state' 3
    if ($state -match 'installed=1') { $booted = $true; break }
    Start-Sleep -Milliseconds 250
}
if (-not $booted) {
    Say ("boot timeout (state: {0})" -f (($state -replace "`r?`n", ' | ')))
    if (Test-Path $danceErr) { Get-Content $danceErr -Tail 5 }
    exit 1
}
Say ("boot ok: {0}" -f (($state -replace "`r?`n", ' | ')))

# 6. Run the script on the game thread.
if (-not $NoScript) {
    $r = Send-Pipe ('.exec "' + $Script + '"') 20
    Say ("exec {0} -> {1}" -f (Split-Path -Leaf $Script), (($r -replace "`r?`n", ' | ')))
}
$injProc = Get-Process rbxinject -ErrorAction SilentlyContinue | Select-Object -First 1
if ($injProc) { Say ("controller resident pid={0} (do not kill while playing)" -f $injProc.Id) }
Say 'done'
