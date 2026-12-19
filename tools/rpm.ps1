# tools/rpm.ps1 - read qwords out of a live process.
#   rpm.ps1 -ProcId 9604 -Addr 0x124968036b0 [-Count 1]
param([int]$ProcId = 0, [string]$Addr = '', [int]$Count = 1)
$ErrorActionPreference = 'Stop'
Add-Type -Namespace RbxRpm -Name K2 -MemberDefinition @'
[DllImport("kernel32.dll", SetLastError=true)] public static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
[DllImport("kernel32.dll", SetLastError=true)] public static extern bool ReadProcessMemory(IntPtr h, IntPtr addr, byte[] buf, IntPtr n, out IntPtr got);
[DllImport("kernel32.dll")] public static extern bool CloseHandle(IntPtr h);
'@
if (-not $ProcId -or -not $Addr) { Write-Output 'usage: -ProcId <pid> -Addr <hex>'; exit 1 }
$a = [Convert]::ToUInt64(($Addr -replace '^0x', ''), 16)
$h = [RbxRpm.K2]::OpenProcess(0x0410, $false, $ProcId)
if ($h -eq [IntPtr]::Zero) { Write-Output ("open failed err={0}" -f [System.Runtime.InteropServices.Marshal]::GetLastWin32Error()); exit 2 }
try {
    for ($i = 0; $i -lt $Count; $i++) {
        $target = [IntPtr]([int64]($a + 8 * $i))
        $buf = New-Object byte[] 8
        $got = [IntPtr]::Zero
        $ok = [RbxRpm.K2]::ReadProcessMemory($h, $target, $buf, [IntPtr]8, [ref]$got)
        if (-not $ok) { Write-Output ("{0:X} read failed err={1}" -f ($a + 8 * $i), [System.Runtime.InteropServices.Marshal]::GetLastWin32Error()); continue }
        $v = [BitConverter]::ToUInt64($buf, 0)
        Write-Output ("{0:X} = {1:X16}" -f ($a + 8 * $i), $v)
    }
} finally { [RbxRpm.K2]::CloseHandle($h) | Out-Null }
