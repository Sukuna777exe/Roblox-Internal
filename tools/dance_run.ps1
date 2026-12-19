# tools/dance_run.ps1 - live validation of the --dance survival controller
#
# Launches the client, runs `rbxinject --find-vm` against the same pid so vm.txt
# holds that process's lua_State (the mapped image adopts it at boot), then
# injects with --dance and keeps the injector resident. Exercises the pipe:
# .state, .lua, .exec (file channel script), Instance.new("ScreenGui"), and a
# .lua issued inside every gate park window (must come back after unpark).
# Watches the client across 4 gate cycles (~200 s uptime).
param(
    [double]$FindVmAtSec = 4.0,
    [int]$FindVmTries = 5,
    [string]$Tag = "dance"
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$injExe = Join-Path $root 'build\bin\rbxinject.exe'
$console = Join-Path $PSScriptRoot 'console.ps1'
$ver = Get-ChildItem (Join-Path $env:LOCALAPPDATA 'Roblox\Versions') -Directory |
    Where-Object { Test-Path (Join-Path $_.FullName 'RobloxPlayerBeta.exe') } |
    Sort-Object LastWriteTime -Descending | Select-Object -First 1
$exe = Join-Path $ver.FullName 'RobloxPlayerBeta.exe'
$tmp = Join-Path $env:TEMP 'opencode'
New-Item -ItemType Directory -Force -Path $tmp | Out-Null
$fileLua = Join-Path $tmp 'dance_file.lua'
Set-Content -Path $fileLua -Value 'print("file "..tostring(6*7))' -Encoding ASCII
$dataDir = Join-Path $env:LOCALAPPDATA 'rbxexec'
$vmFile = Join-Path $dataDir 'vm.txt'

Get-Process RobloxPlayerBeta, rbxinject -ErrorAction SilentlyContinue | Stop-Process -Force
Start-Sleep -Milliseconds 800
foreach ($f in 'in.txt', 'out.txt') {
    $p = Join-Path $dataDir $f
    if (Test-Path $p) { Remove-Item $p -Force -ErrorAction SilentlyContinue }
}

$null = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{
    CommandLine = "`"$exe`""; CurrentDirectory = $ver.FullName
}
$tCreate = Get-Date
$p = $null
$target = 0
while (((Get-Date) - $tCreate).TotalSeconds -lt 20) {
    $q = Get-Process RobloxPlayerBeta -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($q) { $p = $q; $target = $q.Id; break }
    Start-Sleep -Milliseconds 20
}
if (-not $target) { Write-Output "[$Tag] no client pid"; exit 2 }
$t0 = $p.StartTime
$script:injOut = Join-Path $tmp "${Tag}_inj.out"
$script:injErr = Join-Path $tmp "${Tag}_inj.err"
$script:failed = $false
$script:inj = $null

function Uptime { return ((Get-Date) - $t0).TotalSeconds }
function Alive { return [bool](Get-Process -Id $target -ErrorAction SilentlyContinue) }
function Say([string]$s) { Write-Output ("[{0} +{1:N2}s] {2}" -f $Tag, (Uptime), $s) }
function Wait-Until([double]$u, [string]$diedAt) {
    while ((Uptime) -lt $u) {
        if (-not (Alive)) {
            Say ("DEAD at uptime {0:N2}s ({1})" -f (Uptime), $diedAt)
            $script:failed = $true
            return $false
        }
        if ($script:inj -and $script:inj.HasExited) {
            Say ("INJECTOR EXITED code={0} at uptime {1:N2}s ({2})" -f $script:inj.ExitCode, (Uptime), $diedAt)
            $script:failed = $true
            return $false
        }
        Start-Sleep -Milliseconds 50
    }
    if (-not (Alive)) {
        Say ("DEAD at uptime {0:N2}s ({1})" -f (Uptime), $diedAt)
        $script:failed = $true
        return $false
    }
    return $true
}
$cmdFile = Join-Path $tmp 'dance_cmd.txt'
function Send-Cmd([string]$cmd, [int]$timeout = 25) {
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    Set-Content -Path $cmdFile -Value $cmd -Encoding ASCII -NoNewline
    $out = & powershell -NoProfile -ExecutionPolicy Bypass -File $console -CmdFile $cmdFile -TimeoutSec $timeout 2>&1
    $txt = (($out | Out-String).Trim()) -replace "`r?`n", ' | '
    Say ("cmd [{0}] -> ({1:N1}s) {2}" -f $cmd, $sw.Elapsed.TotalSeconds, $txt)
}

try {
    if (-not (Wait-Until $FindVmAtSec 'pre-findvm')) { throw 'stopped' }
    Say ("pid=$target start={0:HH:mm:ss.fff}" -f $t0)

    # Locate the lua_State from outside and write vm.txt for THIS process: the
    # mapped image has no probe detour on this client (hook.flag absent), and
    # the image's writable sections do not hold a root, so vm.txt is the state
    # source the boot adopts.
    $findOut = Join-Path $tmp "${Tag}_findvm.out"
    $findErr = Join-Path $tmp "${Tag}_findvm.err"
    $found = $false
    for ($try = 1; $try -le $FindVmTries; $try++) {
        if (-not (Alive)) { Say 'DEAD during find-vm'; $script:failed = $true; throw 'stopped' }
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        & $injExe --pid "$target" --find-vm 2>&1 | Set-Content -Path $findOut -Encoding ASCII
        $rc = $LASTEXITCODE
        $ftxt = ((Get-Content $findOut -ErrorAction SilentlyContinue | Out-String).Trim()) -replace "`r?`n", ' | '
        if ($ftxt.Length -gt 220) { $ftxt = $ftxt.Substring(0, 220) }
        $vm = Get-Content $vmFile -ErrorAction SilentlyContinue | Out-String
        $pidOk = ($vm -match ("(?m)^pid=" + $target + "\s*$"))
        Say ("find-vm try {0} rc={1} ({2:N1}s) pidOk={3} :: {4}" -f $try, $rc, $sw.Elapsed.TotalSeconds, $pidOk, $ftxt)
        if ($rc -eq 0 -and $pidOk) { $found = $true; break }
        Start-Sleep -Seconds 2
    }
    if (-not $found) { Say 'find-vm failed - no state captured'; throw 'stopped' }

    $argList = @('--pid', "$target", '--dance')
    $script:inj = Start-Process -FilePath $injExe -ArgumentList $argList -PassThru -NoNewWindow `
        -RedirectStandardOutput $script:injOut -RedirectStandardError $script:injErr
    Say ("dance injector started pid={0}" -f $script:inj.Id)

    if (-not (Wait-Until ((Uptime) + 3.0) 'boot')) { throw 'stopped' }
    Send-Cmd '.state' 25
    if (-not (Wait-Until ((Uptime) + 0.5) 'pre-lua')) { throw 'stopped' }
    Send-Cmd '.lua print("live "..tostring(6*7))' 25
    if (-not (Wait-Until ((Uptime) + 0.5) 'pre-exec')) { throw 'stopped' }
    Send-Cmd ('.exec "' + $fileLua + '"') 25
    if (-not (Wait-Until ((Uptime) + 0.5) 'pre-ui')) { throw 'stopped' }
    Send-Cmd '.lua local sg = Instance.new("ScreenGui"); sg.Name = "rbx_ui"; print("ui "..sg.ClassName.." "..sg.Name)' 25
    # Full in-game UI script: ScreenGui -> Frame -> TextLabel parented to PlayerGui.
    if (-not (Wait-Until ((Uptime) + 0.5) 'pre-ui2')) { throw 'stopped' }
    Send-Cmd '.lua local sg = Instance.new("ScreenGui"); sg.Name = "RbxExecUI"; local f = Instance.new("Frame"); f.Size = UDim2.new(0,240,0,90); f.Position = UDim2.new(0,20,0,20); f.Parent = sg; local t = Instance.new("TextLabel"); t.Text = "rbxexec live"; t.Size = UDim2.new(1,0,1,0); t.Parent = f; local pg = game:GetService("Players").LocalPlayer and game:GetService("Players").LocalPlayer:FindFirstChild("PlayerGui"); if pg then sg.Parent = pg; print("ui ok parented="..tostring(sg.Parent ~= nil).." ident="..tostring(getidentity())) else print("ui ok no PlayerGui ident="..tostring(getidentity())) end' 25
    # Identity: native getidentity + engine printidentity (logs to Roblox CreatorOutput).
    if (-not (Wait-Until ((Uptime) + 0.5) 'pre-pi')) { throw 'stopped' }
    Send-Cmd '.lua pcall(printidentity); print("ident "..tostring(getidentity()))' 25

    for ($gate = 1; $gate -le 4; $gate++) {
        $T = 50.95 + 48.2 * ($gate - 1)
        $parkCmdAt = $T - 8.0
        $afterGate = $T + 4.0
        if (-not (Wait-Until $parkCmdAt ("gate$gate-park"))) { throw 'stopped' }
        Send-Cmd ('.lua print("parked' + $gate + ' "..tostring(6*7))') 45
        if (-not (Wait-Until $afterGate ("gate$gate-$T"))) { throw 'stopped' }
        Say ("survived gate $gate ($T)")
        Send-Cmd ('.lua print("live' + $gate + ' "..tostring(6*7))') 25
    }

    if (-not (Wait-Until ((Uptime) + 0.5) 'final')) { throw 'stopped' }
    Send-Cmd '.lua print("final "..tostring(6*7))' 25
    if (Alive) { Say ("RESULT ALIVE uptime={0:N2}s" -f (Uptime)) } else { Say 'RESULT DEAD' }
}
catch {
    if (-not $script:failed) { Say ("harness error: " + $_.Exception.Message) }
}
finally {
    if ($script:inj -and -not $script:inj.HasExited) {
        try { $script:inj.Kill() } catch {}
    }
    Get-Process -Id $target -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 300
    Write-Output "--- injector stdout ---"
    if (Test-Path $script:injOut) { Get-Content $script:injOut -ErrorAction SilentlyContinue }
    Write-Output "--- injector stderr ---"
    if (Test-Path $script:injErr) { Get-Content $script:injErr -ErrorAction SilentlyContinue }
    Write-Output "--- cave.txt ---"
    $cave = Join-Path $dataDir 'cave.txt'
    if (Test-Path $cave) { Get-Content $cave }
    Write-Output "--- rbxexec.log tail 45 ---"
    $log = Join-Path $dataDir 'rbxexec.log'
    if (Test-Path $log) { Get-Content $log -Tail 45 }
    # The crash-handler log is written at kill time and often newer than the
    # Player log that holds CreatorOutput - pick the Player log explicitly.
    $lf = Get-ChildItem (Join-Path $env:LOCALAPPDATA 'Roblox\logs\*_Player_*.log') -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -notmatch 'CrashHandler' } |
        Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if ($lf) {
        Write-Output "--- roblox CreatorOutput identity ---"
        # The client has just been killed and its log may still be mid-rename or
        # locked; never let this tail step abort the rest of the report.
        for ($try = 0; $try -lt 6; $try++) {
            $hits = Select-String -Path $lf.FullName -Pattern 'Current identity' -ErrorAction SilentlyContinue |
                Select-Object -Last 6
            if ($hits) { $hits | ForEach-Object { $_.Line }; break }
            Start-Sleep -Milliseconds 300
        }
    }
    # Only our own target/injector were killed above - never a blanket kill of every
    # RobloxPlayerBeta/rbxinject, a stale harness doing that once killed a newer run.
}
