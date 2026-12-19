# tools/test.ps1 - run tests/*.lua through the rbxexec pipe
#
# A test passes when the response contains [DONE], contains no [FAIL], and the
# status line is [status] ok. tests/negative/*.lua must instead produce
# [status] error with a non-empty [error] section.
#
#   test.ps1                 run every test that works on any Luau host
#   test.ps1 -Tag roblox     run only tests that need a DataModel
#   test.ps1 -Tag all        run everything
param(
    [string]$Tag = "any",
    [string]$Pipe = "rbxexec"
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$testsDir = Join-Path $root "tests"
$failed = 0
$ran = 0

function Get-TestTag([string]$path) {
    foreach ($line in Get-Content -LiteralPath $path -TotalCount 4) {
        if ($line -match '^\s*--\s*requires:\s*(\w+)') { return $Matches[1].ToLower() }
    }
    return "any"
}

function Invoke-Test([string]$path) {
    $out = & (Join-Path $PSScriptRoot "send.ps1") -Script $path -Pipe $Pipe
    return ($out | Out-String)
}

# NOTE: PowerShell variable names are case-insensitive. NEVER name the per-test
# value `$tag` here - it would overwrite the `-Tag` parameter and disable the
# whole filter (that bug made the roblox-only tests run against the bare host).
$tests = Get-ChildItem -LiteralPath $testsDir -Filter "*.lua" | Sort-Object Name
foreach ($t in $tests) {
    $requires = Get-TestTag $t.FullName
    if ($Tag -ne "all" -and $requires -ne $Tag -and $requires -ne "any") {
        Write-Host ("SKIP  {0} (requires {1})" -f $t.Name, $requires)
        continue
    }

    $ran++
    Write-Host ("=== {0} ===" -f $t.Name)
    $text = Invoke-Test $t.FullName
    Write-Host $text

    $ok = ($text -match "\[DONE\]") -and
          ($text -notmatch "\[FAIL\]") -and
          ($text -match "(?m)^\[status\] ok\s*$")

    if ($ok) {
        Write-Host ("RESULT: PASS  {0}" -f $t.Name)
    } else {
        Write-Host ("RESULT: FAIL  {0}" -f $t.Name)
        $failed++
    }
}

$negativeDir = Join-Path $testsDir "negative"
if (Test-Path -LiteralPath $negativeDir) {
    foreach ($t in Get-ChildItem -LiteralPath $negativeDir -Filter "*.lua" | Sort-Object Name) {
        $ran++
        Write-Host ("=== negative/{0} ===" -f $t.Name)
        $text = Invoke-Test $t.FullName
        Write-Host $text

        $ok = ($text -match "(?m)^\[status\] error\s*$") -and ($text -match "(?m)^\[error\]")
        if ($ok) {
            Write-Host ("RESULT: PASS  negative/{0}" -f $t.Name)
        } else {
            Write-Host ("RESULT: FAIL  negative/{0}" -f $t.Name)
            $failed++
        }
    }
}

if ($ran -eq 0) {
    Write-Host "no tests matched tag '$Tag'"
    exit 2
}

if ($failed -gt 0) {
    Write-Host ("{0} of {1} test(s) failed" -f $failed, $ran)
    exit 1
}

Write-Host ("ALL TESTS PASS ({0} run, tag={1})" -f $ran, $Tag)
exit 0
