# tools/send.ps1 - send one .exec line to the rbxexec pipe and print the response
param(
    [Parameter(Mandatory = $true)][string]$Script,
    [string]$Pipe = "rbxexec",
    [int]$TimeoutSec = 60
)

$ErrorActionPreference = "Stop"
$full = (Resolve-Path -LiteralPath $Script).Path

$client = [System.IO.Pipes.NamedPipeClientStream]::new(".", $Pipe, [System.IO.Pipes.PipeDirection]::InOut)
try {
    $client.Connect(5000)

    $writer = [System.IO.StreamWriter]::new($client)
    $writer.AutoFlush = $true
    $writer.WriteLine(('.exec "{0}"' -f $full))

    $reader = [System.IO.StreamReader]::new($client)
    $sb = [System.Text.StringBuilder]::new()
    $deadline = (Get-Date).AddSeconds($TimeoutSec)

    while ((Get-Date) -lt $deadline) {
        $line = $reader.ReadLine()
        if ($null -eq $line) { break }
        if ($line.Trim() -eq ".__END__") { break }
        [void]$sb.AppendLine($line)
    }
    $sb.ToString()
}
finally {
    $client.Dispose()
}
