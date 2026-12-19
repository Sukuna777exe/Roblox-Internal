# tools/console.ps1 - send one raw command to the rbxexec pipe
#
#   console.ps1 -Command ".state"
#   console.ps1 -Command '.lua print(6*7)'
#   console.ps1 -Command '.exec "C:\path\script.lua"'
#
# Hard deadline on every wait. A pipe that accepts the connection and then says
# nothing used to block ReadLine forever, which hung the whole test harness and
# looked like a dead client. Now the command fails with a message instead.
#
# Connect retries until the deadline: the server only arms a listening instance
# while its pump runs, and in dance mode the pump is parked through every gate
# window (~12 s each ~48 s), so a single Connect(3000) can race the listen state.
param(
    [string]$Command = "",
    [string]$CmdFile = "",
    [string]$Pipe = "rbxexec",
    [int]$TimeoutSec = 15
)

$ErrorActionPreference = "Stop"
if ($CmdFile) {
    $Command = (Get-Content -Path $CmdFile -Raw -Encoding ASCII).TrimEnd("`r", "`n")
}
if (-not $Command) {
    Write-Output "[error] no command (-Command or -CmdFile required)"
    exit 1
}
$deadline = (Get-Date).AddSeconds($TimeoutSec)

$client = $null
try {
    while ((Get-Date) -lt $deadline) {
        $c = [System.IO.Pipes.NamedPipeClientStream]::new(".", $Pipe, [System.IO.Pipes.PipeDirection]::InOut)
        $connected = $false
        try {
            $c.Connect(500)
            $connected = $c.IsConnected
        } catch {
            $connected = $false
        }
        if ($connected) {
            $client = $c
            break
        }
        $c.Dispose()
        Start-Sleep -Milliseconds 100
    }
    if (-not $client) {
        Write-Output "[timeout] pipe '$Pipe' not reachable within ${TimeoutSec}s"
        exit 1
    }
    Write-Verbose "connected"

    $writer = [System.IO.StreamWriter]::new($client)
    $writer.AutoFlush = $true
    $writer.WriteLine($Command)

    $reader = [System.IO.StreamReader]::new($client)
    while ((Get-Date) -lt $deadline) {
        $left = [int](($deadline - (Get-Date)).TotalMilliseconds)
        if ($left -lt 50) { break }
        $task = $reader.ReadLineAsync()
        if (-not $task.Wait($left)) {
            Write-Output "[timeout] no reply within ${TimeoutSec}s"
            break
        }
        $line = $task.Result
        if ($null -eq $line) { break }
        if ($line.Trim() -eq ".__END__") { break }
        Write-Output $line
    }
}
catch {
    Write-Output ("[error] " + $_.Exception.Message)
    exit 1
}
finally {
    if ($client) { $client.Dispose() }
}
