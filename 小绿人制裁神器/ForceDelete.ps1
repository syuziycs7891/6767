<#
============================================================
 强制删除工具 ForceDelete.ps1
 适用：Windows 文件 / 文件夹 提示“文件正在使用”“被占用”“无权限”删不掉
 用法：
   1) 在下面 ▼ 标记处，把引号里的路径改成你要删除的文件（或文件夹）的完整路径
   2) 双击同目录的“双击运行-强制删除.bat”（或自己用管理员 PowerShell 运行本脚本）
 流程：
   查询并结束占用进程（Windows 重启管理器 API）
   → 清除只读/隐藏/系统属性
   → 接管所有权与权限（takeown / icacls）
   → 强制删除（重试 3 轮）
   → 若仍被系统内核级占用，自动登记“重启后自动删除”（MoveFileEx 待处理重命名）
============================================================
#>

# ▼▼▼▼▼▼▼▼▼▼▼▼ 只改这一行：把引号里的路径换成你的文件/文件夹完整路径 ▼▼▼▼▼▼▼▼▼▼▼▼
$TargetPath = 'C:\Program Files (x86)\360'
# ▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲▲

$ErrorActionPreference = 'Continue'

# ---------------- 管理员权限检查（自动提权） ----------------
#ADMIN-BEGIN
$currentIdentity = [Security.Principal.WindowsIdentity]::GetCurrent()
$currentPrincipal = New-Object Security.Principal.WindowsPrincipal($currentIdentity)
if (-not $currentPrincipal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host '需要管理员权限，正在弹出授权窗口...' -ForegroundColor Yellow
    try {
        $argLine = '-NoProfile -ExecutionPolicy Bypass -NoExit -File "' + $PSCommandPath + '"'
        Start-Process -FilePath 'powershell.exe' -ArgumentList $argLine -Verb RunAs | Out-Null
    } catch {
        Write-Host ('提权失败（你点了“否”或系统限制）：' + $_.Exception.Message) -ForegroundColor Red
        Write-Host '请右键“以管理员身份运行”本脚本或双击运行-强制删除.bat。' -ForegroundColor Red
    }
    exit 1
}
#ADMIN-END

# ---------------- 内嵌 C#：重启管理器查询占用 + 登记重启删除 ----------------
$script:NativeSource = @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;

public static class ForceDeleteNative
{
    [StructLayout(LayoutKind.Sequential)]
    private struct RM_UNIQUE_PROCESS
    {
        public int dwProcessId;
        public System.Runtime.InteropServices.ComTypes.FILETIME ProcessStartTime;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct RM_PROCESS_INFO
    {
        public RM_UNIQUE_PROCESS Process;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
        public string strAppName;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 64)]
        public string strServiceShortName;
        public int ApplicationType;
        public uint AppStatus;
        public uint TSSessionId;
        [MarshalAs(UnmanagedType.Bool)]
        public bool bRestartable;
    }

    [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode)]
    private static extern int RmStartSession(out uint pSessionHandle, int dwSessionFlags, string strSessionKey);

    [DllImport("rstrtmgr.dll")]
    private static extern int RmEndSession(uint pSessionHandle);

    [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode)]
    private static extern int RmRegisterResources(uint pSessionHandle, uint nFiles, string[] rgsFilenames, uint nApplications, IntPtr rgApplications, uint nServices, string[] rgsServiceNames);

    [DllImport("rstrtmgr.dll")]
    private static extern int RmGetList(uint dwSessionHandle, out uint pnProcInfoNeeded, ref uint pnProcInfo, [In, Out] RM_PROCESS_INFO[] rgAffectedApps, ref uint lpdwRebootReasons);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool MoveFileEx(string lpExistingFileName, string lpNewFileName, int dwFlags);

    public static int[] GetLockingProcesses(string[] paths)
    {
        List<int> pids = new List<int>();
        if (paths == null || paths.Length == 0) return pids.ToArray();

        uint handle = 0;
        string key = Guid.NewGuid().ToString();
        int r = RmStartSession(out handle, 0, key);
        if (r != 0) return pids.ToArray();

        try
        {
            r = RmRegisterResources(handle, (uint)paths.Length, paths, 0, IntPtr.Zero, 0, null);
            if (r != 0) return pids.ToArray();

            uint needed = 0;
            uint count = 0;
            uint reasons = 0;
            r = RmGetList(handle, out needed, ref count, null, ref reasons);
            if (r == 234 && needed > 0)
            {
                RM_PROCESS_INFO[] info = new RM_PROCESS_INFO[needed];
                count = needed;
                r = RmGetList(handle, out needed, ref count, info, ref reasons);
                if (r == 0)
                {
                    for (int i = 0; i < info.Length; i++)
                    {
                        int pid = info[i].Process.dwProcessId;
                        if (pid > 4 && !pids.Contains(pid)) pids.Add(pid);
                    }
                }
            }
        }
        finally
        {
            RmEndSession(handle);
        }
        return pids.ToArray();
    }

    public static bool DeleteOnReboot(string path)
    {
        return MoveFileEx(path, null, 4);
    }
}
'@

function Initialize-Native {
    if (-not ('ForceDeleteNative' -as [type])) {
        Add-Type -TypeDefinition $script:NativeSource -Language CSharp
    }
}

function Get-LongPath {
    param([string]$Path)
    if ($Path.StartsWith('\\?\')) { return $Path }
    if ($Path.Length -ge 240) { return '\\?\' + $Path }
    return $Path
}

# 查询占用指定文件/目录内文件的所有进程 PID
function Get-LockingProcessIds {
    param([string]$Path)
    Initialize-Native
    $list = New-Object System.Collections.Generic.List[string]
    if ([IO.Directory]::Exists($Path)) {
        $list.Add($Path)
        try {
            Get-ChildItem -LiteralPath $Path -Recurse -File -Force -ErrorAction SilentlyContinue |
                Select-Object -First 500 |
                ForEach-Object { $list.Add($_.FullName) }
        } catch { }
    } else {
        $list.Add($Path)
    }
    return [ForceDeleteNative]::GetLockingProcesses($list.ToArray())
}

# 结束占用进程（跳过关键系统进程）
function Stop-Lockers {
    param([string]$Path)
    $killed = @()
    $pids = @(Get-LockingProcessIds -Path $Path)
    $skipNames = @('System','Idle','smss','csrss','wininit','winlogon','services','lsass','Registry','Memory Compression','fontdrvhost','dwm')
    foreach ($procId in $pids) {
        if ($procId -eq $PID) { continue }
        $proc = Get-Process -Id $procId -ErrorAction SilentlyContinue
        if ($null -eq $proc) { continue }
        if ($skipNames -contains $proc.ProcessName) { continue }
        try {
            Stop-Process -Id $procId -Force -ErrorAction Stop
            $killed += ($proc.ProcessName + '(' + $procId + ')')
        } catch { }
    }
    if (-not (Get-Process -Name explorer -ErrorAction SilentlyContinue)) {
        try { Start-Process 'explorer.exe' } catch { }
    }
    return $killed
}

# 清除只读/隐藏/系统属性（目录递归处理）
function Clear-Attributes {
    param([string]$Path)
    $lp = Get-LongPath $Path
    try { [IO.File]::SetAttributes($lp, [IO.FileAttributes]::Normal) } catch {
        try { & attrib.exe -R -S -H $Path 2>$null | Out-Null } catch { }
    }
    if ([IO.Directory]::Exists($lp)) {
        try {
            Get-ChildItem -LiteralPath $Path -Recurse -Force -ErrorAction SilentlyContinue | ForEach-Object {
                try { [IO.File]::SetAttributes((Get-LongPath $_.FullName), [IO.FileAttributes]::Normal) } catch { }
            }
        } catch { }
    }
}

# 接管所有权 + 给管理员完全控制
function Grant-FullControl {
    param([string]$Path)
    if ([IO.Directory]::Exists($Path)) {
        try { & takeown.exe /F $Path /A /R /D Y 2>$null | Out-Null } catch { }
        try { & icacls.exe $Path /grant '*S-1-5-32-544:(OI)(CI)F' /T /C /Q 2>$null | Out-Null } catch { }
    } else {
        try { & takeown.exe /F $Path /A 2>$null | Out-Null } catch { }
        try { & icacls.exe $Path /grant '*S-1-5-32-544:F' /C /Q 2>$null | Out-Null } catch { }
    }
}

# 执行一次强制删除
function Invoke-DeleteOnce {
    param([string]$Path)
    Clear-Attributes -Path $Path
    $lp = Get-LongPath $Path

    if ([IO.Directory]::Exists($lp)) {
        try { Remove-Item -LiteralPath $Path -Recurse -Force -ErrorAction SilentlyContinue } catch { }
        if ([IO.Directory]::Exists($lp)) {
            try { & cmd.exe /c ('rd /s /q "' + $Path + '"') 2>$null | Out-Null } catch { }
        }
    } else {
        try { Remove-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue } catch { }
        if ([IO.File]::Exists($lp)) { try { [IO.File]::Delete($lp) } catch { } }
        if ([IO.File]::Exists($lp)) { try { & cmd.exe /c ('del /f /q /a "' + $Path + '"') 2>$null | Out-Null } catch { } }
    }

    return (-not [IO.File]::Exists($lp) -and -not [IO.Directory]::Exists($lp))
}

# 登记“重启后自动删除”（MoveFileEx + PendingFileRenameOperations）
function Register-DeleteOnReboot {
    param([string]$Path)
    Initialize-Native
    $targets = New-Object System.Collections.Generic.List[string]
    if ([IO.Directory]::Exists($Path)) {
        $files = @(Get-ChildItem -LiteralPath $Path -Recurse -File -Force -ErrorAction SilentlyContinue)
        foreach ($f in $files) { $targets.Add($f.FullName) }
        $dirs = @(Get-ChildItem -LiteralPath $Path -Recurse -Directory -Force -ErrorAction SilentlyContinue |
            Sort-Object @{ Expression = { $_.FullName.Length }; Descending = $true })
        foreach ($d in $dirs) { $targets.Add($d.FullName) }
        $targets.Add($Path)
    } else {
        $targets.Add($Path)
    }
    $ok = 0
    $bad = 0
    foreach ($t in $targets) {
        try {
            if ([ForceDeleteNative]::DeleteOnReboot((Get-LongPath $t))) { $ok++ } else { $bad++ }
        } catch { $bad++ }
    }
    return @($ok, $bad)
}

# ======================= 主流程 =======================
Write-Host '============================================' -ForegroundColor Cyan
Write-Host '        强制删除工具 ForceDelete' -ForegroundColor Cyan
Write-Host '============================================' -ForegroundColor Cyan

$TargetPath = $TargetPath.Trim().Trim('"').Trim()
if ($TargetPath -eq '' -or $TargetPath -like '*请把这里替换*') {
    Write-Host '请先把脚本顶部的 $TargetPath 改成你要删除的文件完整路径！' -ForegroundColor Red
    exit 2
}
$TargetPath = [Environment]::ExpandEnvironmentVariables($TargetPath)
$TargetPath = $TargetPath.Replace('/', '\')
while ($TargetPath.Length -gt 3 -and $TargetPath.EndsWith('\')) {
    $TargetPath = $TargetPath.Substring(0, $TargetPath.Length - 1)
}

# 安全护栏：拒绝删磁盘根目录、Windows 目录及用户目录根
$fl = $TargetPath.TrimEnd('\').ToLower()
$wd = $env:SystemRoot.TrimEnd('\').ToLower()
$isDanger = $false
if ($TargetPath -match '^[A-Za-z]:\\?$') { $isDanger = $true }
if ($fl -eq $wd -or $fl.StartsWith($wd + '\')) { $isDanger = $true }
if ($fl -eq $env:USERPROFILE.TrimEnd('\').ToLower()) { $isDanger = $true }
if ($fl -match '^[a-z]:\\(windows|program files|program files \(x86\)|users|programdata)$') { $isDanger = $true }
if ($isDanger) {
    Write-Host '为安全起见，拒绝删除磁盘根目录 / Windows 系统目录 / 用户目录根。请指向具体的文件或文件夹。' -ForegroundColor Red
    exit 3
}

Write-Host ('目标路径: ' + $TargetPath)
if (-not ([IO.File]::Exists((Get-LongPath $TargetPath)) -or [IO.Directory]::Exists((Get-LongPath $TargetPath)))) {
    Write-Host '路径不存在！请检查 $TargetPath 是否写对（注意后缀、空格）。' -ForegroundColor Red
    exit 1
}

$deleted = $false
for ($round = 1; $round -le 3 -and -not $deleted; $round++) {
    Write-Host ('---- 第 ' + $round + ' 轮 ----') -ForegroundColor DarkGray

    $killed = @(Stop-Lockers -Path $TargetPath)
    if ($killed.Count -gt 0) {
        Write-Host ('已结束占用进程: ' + ($killed -join '、')) -ForegroundColor Yellow
    } else {
        Write-Host '未发现可通过系统查询到的占用进程（可能是内核/驱动/安全软件占用）。' -ForegroundColor DarkGray
    }
    Start-Sleep -Milliseconds 600

    $deleted = Invoke-DeleteOnce -Path $TargetPath
    if (-not $deleted) {
        Write-Host '直接删除被拒绝，尝试接管所有权与权限后重试...' -ForegroundColor DarkGray
        Grant-FullControl -Path $TargetPath
        $deleted = Invoke-DeleteOnce -Path $TargetPath
    }
}

if ($deleted) {
    Write-Host ''
    Write-Host '✔ 删除成功，已彻底删掉。' -ForegroundColor Green
    exit 0
}

Write-Host ''
Write-Host '直接删除仍被系统拒绝，改为登记“重启后自动删除”...' -ForegroundColor Yellow
$res = @(Register-DeleteOnReboot -Path $TargetPath)
$ok = 0
$bad = 0
if ($res.Count -ge 2) { $ok = [int]$res[0]; $bad = [int]$res[1] }
Write-Host ('已登记 ' + $ok + ' 项，失败 ' + $bad + ' 项。')
if ($bad -eq 0) {
    Write-Host '请重启电脑；开机时系统会自动把它删掉（重启前不要再次打开占用它的程序）。' -ForegroundColor Green
    exit 0
}
Write-Host '部分项目登记失败：建议先关闭占用它的程序（或临时退出安全软件）后再运行一次本脚本。' -ForegroundColor Red
exit 1
