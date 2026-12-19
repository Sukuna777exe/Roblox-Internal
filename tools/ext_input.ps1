# tools/ext_input.ps1 - focus the client and drive real mouse input from one process.
#   ext_input.ps1 -Pid <pid> -X <clientX> -Y <clientY> [-Action click|drag] [-DX n] [-DY n]
param(
    [int]$Pid = 0,
    [int]$X = 0,
    [int]$Y = 0,
    [string]$Action = 'click',
    [int]$DX = 0,
    [int]$DY = 0,
    [int]$Steps = 6
)
$ErrorActionPreference = 'Stop'
Add-Type -Namespace RbxIn -Name W -MemberDefinition @'
[DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
[DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
[DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
[DllImport("user32.dll")] public static extern bool AttachThreadInput(uint a, uint b, bool f);
[DllImport("kernel32.dll")] public static extern uint GetCurrentThreadId();
[DllImport("user32.dll")] public static extern bool BringWindowToTop(IntPtr h);
[DllImport("user32.dll")] public static extern bool SetWindowPos(IntPtr h, IntPtr after, int x, int y, int cx, int cy, uint flags);
[DllImport("user32.dll")] public static extern bool GetClientRect(IntPtr h, out RECT r);
[DllImport("user32.dll")] public static extern bool ClientToScreen(IntPtr h, ref POINT p);
[DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y);
[DllImport("user32.dll")] public static extern void mouse_event(uint flags, int dx, int dy, uint data, UIntPtr extra);
[DllImport("user32.dll")] public static extern bool GetCursorPos(out POINT p);
[StructLayout(LayoutKind.Sequential)] public struct RECT { public int L,T,R,B; }
[StructLayout(LayoutKind.Sequential)] public struct POINT { public int X,Y; }
'@
if (-not $Pid) { Write-Output 'no pid'; exit 1 }
$proc = Get-Process -Id $Pid -ErrorAction SilentlyContinue
if (-not $proc) { Write-Output 'proc gone'; exit 2 }
$hwnd = $proc.MainWindowHandle
if ($hwnd -eq [IntPtr]::Zero) { Write-Output 'no hwnd'; exit 3 }

$fg = [RbxIn.W]::GetForegroundWindow()
$fpid = 0
$ft = [RbxIn.W]::GetWindowThreadProcessId($fg, [ref]$fpid)
$ct = [RbxIn.W]::GetCurrentThreadId()
[RbxIn.W]::AttachThreadInput($ct, $ft, $true) | Out-Null
[RbxIn.W]::BringWindowToTop($hwnd) | Out-Null
[RbxIn.W]::SetForegroundWindow($hwnd) | Out-Null
[RbxIn.W]::AttachThreadInput($ct, $ft, $false) | Out-Null
# raise above the terminal for the duration of the input
$HWND_TOPMOST = [IntPtr](-1)
$HWND_NOTOPMOST = [IntPtr](-2)
$SWP = 0x0001 -bor 0x0002 -bor 0x0040
[RbxIn.W]::SetWindowPos($hwnd, $HWND_TOPMOST, 0, 0, 0, 0, $SWP) | Out-Null
Start-Sleep -Milliseconds 150

$pt = New-Object RbxIn.W+POINT
$pt.X = 0; $pt.Y = 0
[RbxIn.W]::ClientToScreen($hwnd, [ref]$pt) | Out-Null
$sx = $pt.X + $X
$sy = $pt.Y + $Y
$fgNow = [RbxIn.W]::GetForegroundWindow()
Write-Output ("focus hwnd={0} fg={1} client=({2},{3}) target=({4},{5}) action={6}" -f $hwnd, $fgNow, $pt.X, $pt.Y, $sx, $sy, $Action)

[RbxIn.W]::SetCursorPos($sx, $sy) | Out-Null
Start-Sleep -Milliseconds 120
$cur = New-Object RbxIn.W+POINT
[RbxIn.W]::GetCursorPos([ref]$cur) | Out-Null
Write-Output ("cursor=({0},{1})" -f $cur.X, $cur.Y)

$MOUSEEVENTF_LEFTDOWN = 0x0002
$MOUSEEVENTF_LEFTUP = 0x0004
$MOUSEEVENTF_MOVE = 0x0001
if ($Action -eq 'drag') {
    [RbxIn.W]::mouse_event($MOUSEEVENTF_LEFTDOWN, 0, 0, 0, [UIntPtr]::Zero)
    Start-Sleep -Milliseconds 90
    for ($i = 1; $i -le $Steps; $i++) {
        $mx = [int]($sx + ($DX * $i / $Steps))
        $my = [int]($sy + ($DY * $i / $Steps))
        [RbxIn.W]::SetCursorPos($mx, $my) | Out-Null
        Start-Sleep -Milliseconds 45
    }
    Start-Sleep -Milliseconds 60
    [RbxIn.W]::mouse_event($MOUSEEVENTF_LEFTUP, 0, 0, 0, [UIntPtr]::Zero)
} else {
    [RbxIn.W]::mouse_event($MOUSEEVENTF_LEFTDOWN, 0, 0, 0, [UIntPtr]::Zero)
    Start-Sleep -Milliseconds 90
    [RbxIn.W]::mouse_event($MOUSEEVENTF_LEFTUP, 0, 0, 0, [UIntPtr]::Zero)
}
Start-Sleep -Milliseconds 250
[RbxIn.W]::SetWindowPos($hwnd, $HWND_NOTOPMOST, 0, 0, 0, 0, $SWP) | Out-Null
Write-Output 'done'
