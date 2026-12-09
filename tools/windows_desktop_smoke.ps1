param(
  [Parameter(Mandatory=$true)][string]$Exe,
  [Parameter(Mandatory=$true)][string]$Scratch,
  [Parameter(Mandatory=$true)][string]$Evidence,
  [switch]$NativeStatus,
  [string]$Installer,
  [string]$InventoryPython,
  [string]$LifecycleEvidence
)
$ErrorActionPreference = 'Stop'
if ($env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or $env:GITHUB_REPOSITORY -ne 'dietrichailabs-oss/Nyx-Sentinel' -or $env:GITHUB_REF -cnotin @('refs/heads/engineering/m0.17-native-ci', 'refs/heads/engineering/release-acceptance') -or $env:GITHUB_EVENT_NAME -ne 'push') { throw 'Hosted engineering push required' }
$exePath = (Resolve-Path -LiteralPath $Exe).Path
if ((Split-Path $exePath -Leaf) -ne 'NyxSentinelPreview.exe' -or (Test-Path -LiteralPath $Scratch) -or (Test-Path -LiteralPath $Evidence)) { throw 'Unexpected smoke inputs' }
$installMode = -not [string]::IsNullOrEmpty($Installer)
if ($installMode -ne (-not [string]::IsNullOrEmpty($InventoryPython)) -or $installMode -ne (-not [string]::IsNullOrEmpty($LifecycleEvidence)) -or ($installMode -and $NativeStatus)) { throw 'Explicit installer lifecycle inputs required' }
if ($installMode) {
    $installerPath = (Resolve-Path -LiteralPath $Installer).Path
    if ((Split-Path $installerPath -Leaf) -notmatch '^NyxSentinelPreview-\d+\.\d+\.\d+-Windows-x64-Setup\.exe$' -or (Test-Path -LiteralPath $LifecycleEvidence)) { throw 'Unexpected installer lifecycle inputs' }
    $registry = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\DietrichAILabs.NyxSentinel.EngineeringPreview_is1'
    $machineRegistry = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\DietrichAILabs.NyxSentinel.EngineeringPreview_is1'
    $group = Join-Path ([Environment]::GetFolderPath('Programs')) 'Nyx Sentinel Preview'
    $commonGroup = Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'Nyx Sentinel Preview'
    if ((Test-Path -LiteralPath $registry) -or (Test-Path -LiteralPath $machineRegistry) -or (Test-Path -LiteralPath $group) -or (Test-Path -LiteralPath $commonGroup)) { throw 'Existing preview registration refused' }
    $bundleRoot = Split-Path $exePath -Parent
    $installerHash = (Get-FileHash -LiteralPath $installerPath -Algorithm SHA256).Hash
}
New-Item -ItemType Directory -Path $Scratch | Out-Null
$scratchPath = (Resolve-Path -LiteralPath $Scratch).Path
$report = Join-Path $scratchPath 'desktop-smoke.json'
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.ComponentModel;
using System.Text;
public static class SentinelRestrictedSmoke {
    [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)]
    public struct Startup {
        public int cb; public string lpReserved,lpDesktop,lpTitle;
        public int dwX,dwY,dwXSize,dwYSize,dwXCountChars,dwYCountChars,dwFillAttribute,dwFlags;
        public short wShowWindow,cbReserved2; public IntPtr lpReserved2,hStdInput,hStdOutput,hStdError;
    }
    [StructLayout(LayoutKind.Sequential)]
    public struct Proc { public IntPtr process,thread; public uint pid,tid; }
    [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll",SetLastError=true)] static extern bool CloseHandle(IntPtr h);
    [DllImport("advapi32.dll",SetLastError=true)] static extern bool OpenProcessToken(IntPtr p,uint access,out IntPtr t);
    [DllImport("advapi32.dll",SetLastError=true)] static extern bool CreateRestrictedToken(IntPtr original,uint flags,uint disable,IntPtr sids,uint delete,IntPtr privileges,uint restrict,IntPtr restrictions,out IntPtr token);
    [DllImport("advapi32.dll",SetLastError=true)] static extern bool GetTokenInformation(IntPtr t,int kind,out uint value,uint size,out uint needed);
    [DllImport("advapi32.dll",SetLastError=true,CharSet=CharSet.Unicode)] static extern bool CreateProcessAsUserW(IntPtr token,string app,StringBuilder cmd,IntPtr pa,IntPtr ta,bool inherit,uint flags,IntPtr env,string cwd,ref Startup si,out Proc pi);
    [DllImport("user32.dll",SetLastError=true,CharSet=CharSet.Unicode)] static extern IntPtr CreateDesktopW(string name,IntPtr device,IntPtr devmode,uint flags,uint access,IntPtr security);
    [DllImport("user32.dll",SetLastError=true)] static extern bool CloseDesktop(IntPtr desktop);
    [DllImport("kernel32.dll",SetLastError=true)] static extern uint WaitForSingleObject(IntPtr h,uint ms);
    [DllImport("kernel32.dll",SetLastError=true)] static extern bool GetExitCodeProcess(IntPtr h,out uint code);
    [DllImport("kernel32.dll",SetLastError=true)] static extern bool TerminateProcess(IntPtr h,uint code);
    static void Check(bool success,string operation) { if(!success) throw new Win32Exception(Marshal.GetLastWin32Error(),operation); }
    [StructLayout(LayoutKind.Sequential)]
    struct BasicLimits {
        public long processTime,jobTime; public uint flags;
        public UIntPtr minimum,maximum; public uint active;
        public UIntPtr affinity; public uint priority,scheduling;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct IoCounts { public ulong read,write,other,readBytes,writeBytes,otherBytes; }
    [StructLayout(LayoutKind.Sequential)]
    struct ExtendedLimits { public BasicLimits basic; public IoCounts io; public UIntPtr processMemory,jobMemory,peakProcess,peakJob; }
    [StructLayout(LayoutKind.Sequential)]
    struct Accounting { public long totalUser,totalKernel,periodUser,periodKernel; public uint faults,total,active,terminated; }
    [DllImport("kernel32.dll",SetLastError=true,CharSet=CharSet.Unicode)] static extern IntPtr CreateJobObjectW(IntPtr sa,string name);
    [DllImport("kernel32.dll",SetLastError=true)] static extern bool SetInformationJobObject(IntPtr job,int kind,ref ExtendedLimits limits,uint size);
    [DllImport("kernel32.dll",SetLastError=true)] static extern bool AssignProcessToJobObject(IntPtr job,IntPtr process);
    [DllImport("kernel32.dll",SetLastError=true)] static extern bool QueryInformationJobObject(IntPtr job,int kind,out Accounting accounting,uint size,IntPtr returned);
    [DllImport("kernel32.dll",SetLastError=true)] static extern uint ResumeThread(IntPtr thread);
    public static uint Run(string exe,string cwd,bool nativeStatus) {
        return RunCommand(exe,cwd,nativeStatus?1:0,null);
    }
    public static uint RunInstaller(string exe,string cwd,string destination,bool uninstall) {
        return RunCommand(exe,cwd,uninstall?3:2,destination);
    }
    static uint RunCommand(string exe,string cwd,int mode,string destination) {
        IntPtr token=IntPtr.Zero, limited=IntPtr.Zero, desktop=IntPtr.Zero, job=IntPtr.Zero;
        Proc child=new Proc();
        try {
            Check(OpenProcessToken(GetCurrentProcess(),0x000B,out token),"open current token");
            // LUA_TOKEN | DISABLE_MAX_PRIVILEGE. No elevation or alternate credentials.
            Check(CreateRestrictedToken(token,5,0,IntPtr.Zero,0,IntPtr.Zero,0,IntPtr.Zero,out limited),"create restricted token");
            uint elevated,needed;
            Check(GetTokenInformation(limited,20,out elevated,4,out needed),"verify restricted elevation");
            if(elevated!=0 || needed!=4) throw new InvalidOperationException("Restricted token still elevated; no launch");
            string name="NyxSentinelSmoke_"+Guid.NewGuid().ToString("N");
            desktop=CreateDesktopW(name,IntPtr.Zero,IntPtr.Zero,0,0x000F01FF,IntPtr.Zero);
            Check(desktop!=IntPtr.Zero,"create private desktop");
            Startup si=new Startup(); si.cb=Marshal.SizeOf(typeof(Startup)); si.lpDesktop=name;
            bool installer=mode>=2;
            string args=mode==0?"--offline-smoke":mode==1?"--native-status-smoke":"/VERYSILENT /SUPPRESSMSGBOXES /NORESTART";
            if(mode==2) args+=" /SP- /DIR=\""+destination+"\"";
            if(installer) {
                job=CreateJobObjectW(IntPtr.Zero,null);
                Check(job!=IntPtr.Zero,"create disposable installer job");
                ExtendedLimits limits=new ExtendedLimits(); limits.basic.flags=0x2000; // KILL_ON_JOB_CLOSE
                Check(SetInformationJobObject(job,9,ref limits,(uint)Marshal.SizeOf(typeof(ExtendedLimits))),"bound installer process tree");
            }
            Check(CreateProcessAsUserW(limited,exe,new StringBuilder("\""+exe+"\" "+args),IntPtr.Zero,IntPtr.Zero,false,installer?4u:0u,IntPtr.Zero,cwd,ref si,out child),"launch restricted process");
            if(installer) {
                if(!AssignProcessToJobObject(job,child.process)) {
                    Check(TerminateProcess(child.process,124),"terminate unassigned installer");
                    if(WaitForSingleObject(child.process,10000)!=0) throw new InvalidOperationException("Unassigned installer cleanup unconfirmed");
                    throw new InvalidOperationException("Installer job assignment refused");
                }
                Check(ResumeThread(child.thread)!=0xffffffff,"resume contained installer");
            }
            uint wait=WaitForSingleObject(child.process,installer?120000u:60000u);
            if(wait!=0) {
                Check(TerminateProcess(child.process,124),"terminate exact timed-out child");
                if(WaitForSingleObject(child.process,10000)!=0) throw new InvalidOperationException("Child cleanup unconfirmed");
                throw new InvalidOperationException("Restricted desktop smoke timed out");
            }
            uint code; Check(GetExitCodeProcess(child.process,out code),"child exit");
            if(installer) {
                var timer=System.Diagnostics.Stopwatch.StartNew();
                while(true) {
                    Accounting accounting;
                    Check(QueryInformationJobObject(job,1,out accounting,(uint)Marshal.SizeOf(typeof(Accounting)),IntPtr.Zero),"inspect installer process tree");
                    if(accounting.active==0) break;
                    if(timer.ElapsedMilliseconds>=15000) throw new InvalidOperationException("Installer descendants did not exit");
                    System.Threading.Thread.Sleep(100);
                }
            }
            return code;
        } finally {
            if(job!=IntPtr.Zero) Check(CloseHandle(job),"close installer job");
            if(child.thread!=IntPtr.Zero) CloseHandle(child.thread);
            if(child.process!=IntPtr.Zero) CloseHandle(child.process);
            if(desktop!=IntPtr.Zero) CloseDesktop(desktop);
            if(limited!=IntPtr.Zero) CloseHandle(limited);
            if(token!=IntPtr.Zero) CloseHandle(token);
        }
    }
}
'@
$installRoot=Join-Path $scratchPath 'installed'
$installAttempted=$false
$installVerified=$false
$cleanupVerified=$false
$oldLocal=$env:LOCALAPPDATA
$oldReport=$env:NYX_SENTINEL_SMOKE_REPORT
try {
    $env:LOCALAPPDATA=$scratchPath
    $env:NYX_SENTINEL_SMOKE_REPORT=$report
    if ($installMode) {
        $installAttempted=$true
        if ([SentinelRestrictedSmoke]::RunInstaller($installerPath,$scratchPath,$installRoot,$false) -ne 0) { throw 'Restricted installer failed' }
        if (-not (Test-Path -LiteralPath $registry) -or (Test-Path -LiteralPath $machineRegistry)) { throw 'Per-user installer registration refused' }
        if ((Get-ItemProperty -LiteralPath $registry).InstallLocation.TrimEnd('\') -ne $installRoot.TrimEnd('\')) { throw 'Unexpected install location' }
        & $InventoryPython -I -c "import runpy,sys; from pathlib import Path; m=runpy.run_path(sys.argv[1]); expected=m['inventory'](Path(sys.argv[2])); actual=m['inventory'](Path(sys.argv[3])); extra=set(actual)-set(expected); allowed={'unins000.exe','unins000.dat','unins000.msg'}; sys.exit(0 if {'unins000.exe','unins000.dat'}<=extra<=allowed and all(actual.get(k)==v for k,v in expected.items()) else 2)" "$PSScriptRoot/../packaging/windows/build_preview.py" $bundleRoot $installRoot
        if ($LASTEXITCODE) { throw 'Installed payload does not match built bundle' }
        $shell = New-Object -ComObject WScript.Shell
        foreach ($link in @(@('Nyx Sentinel Preview.lnk','NyxSentinelPreview.exe'),
                            @('Nyx Sentinel User Guide.lnk','README.txt'))) {
            $shortcutPath = Join-Path $group $link[0]
            if (-not (Test-Path -LiteralPath $shortcutPath -PathType Leaf)) { throw 'Expected Start shortcut missing' }
            $shortcut = $shell.CreateShortcut($shortcutPath)
            if ($shortcut.TargetPath -ne (Join-Path $installRoot $link[1])) { throw 'Incorrect Start shortcut target' }
        }
        if (Test-Path -LiteralPath $commonGroup) { throw 'Unexpected machine-wide Start shortcut' }
        $exePath=Join-Path $installRoot 'NyxSentinelPreview.exe'
        # The frozen smoke refuses any nonempty LOCALAPPDATA before imports.
        # Keep installed payload and installer state outside the fresh child workspace.
        $desktopScratch=Join-Path $scratchPath 'desktop-runtime'
        New-Item -ItemType Directory -Path $desktopScratch | Out-Null
        $report=Join-Path $desktopScratch 'desktop-smoke.json'
        $env:LOCALAPPDATA=$desktopScratch
        $env:NYX_SENTINEL_SMOKE_REPORT=$report
    } else {
        $desktopScratch=$scratchPath
    }
    $code=[SentinelRestrictedSmoke]::Run($exePath,$desktopScratch,$NativeStatus.IsPresent)
    if (Test-Path -LiteralPath $report -PathType Leaf) {
        $diagnostic=Get-Content -LiteralPath $report -Raw | ConvertFrom-Json
        if ($diagnostic.status -eq 'FAIL') {
            $safePhases=@('token_and_frozen','imports','tk_root','dashboard','status_transport','status_spoof_pipe','status_attribute_requirement','status_authenticated_exchange','status_auth_plan','status_auth_wait','status_auth_button','status_auth_response','dashboard_exit','country_planner','report')
            $safeTypes=@('OSError','RuntimeError','ValueError','KeyError','AttributeError','TclError','FileNotFoundError','PermissionError','ImportError','ModuleNotFoundError','TypeError','AssertionError','AdmissionError','Empty','TimeoutError','PipeOpenPermissionError','PipeAclPermissionError','PipeModePermissionError','PipeReadPermissionError','PipeWritePermissionError')
            if ($diagnostic.phase -in $safePhases -and $diagnostic.exception_type -in $safeTypes) {
                [ordered]@{ status='FAIL'; phase=$diagnostic.phase; exception_type=$diagnostic.exception_type; firewall='NOT RUN' } | ConvertTo-Json | Set-Content -LiteralPath $Evidence
                throw "Frozen restricted smoke failed at $($diagnostic.phase): $($diagnostic.exception_type) (exit $code)"
            }
        }
    }
    if ($code -ne 0 -or -not (Test-Path -LiteralPath $report -PathType Leaf)) { throw "Frozen restricted smoke failed (exit $code); no safe child diagnostic" }
    $result=Get-Content -LiteralPath $report -Raw | ConvertFrom-Json
    if ($result.status -ne 'PASS' -or $result.token_elevated -ne $false -or $result.frozen -ne $true -or $result.firewall -ne 'NOT RUN' -or $result.status_default -ne 'DISABLED') { throw 'Unexpected smoke report' }
    if ($NativeStatus) {
        if ($result.status_authenticated_exchange -ne 'PASS' -or $result.status_attribute_requirement -ne 'NOT RUN' -or $result.status_wrong_account -ne 'NOT RUN' -or $result.status_untrusted_pipe -ne 'NOT RUN') { throw 'Unexpected positive status receipt' }
    } else {
        if ($result.status_authenticated_exchange -ne 'NOT RUN' -or $result.status_wrong_account -ne 'REFUSED' -or $result.status_untrusted_pipe -ne 'REFUSED' -or $result.status_attribute_requirement -ne 'PASS') { throw 'Unexpected negative status receipt' }
    }
    $result | Add-Member -NotePropertyName source_commit -NotePropertyValue $env:GITHUB_SHA
    $result | Add-Member -NotePropertyName exe_sha256 -NotePropertyValue (Get-FileHash -LiteralPath $exePath -Algorithm SHA256).Hash
    $result | ConvertTo-Json | Set-Content -LiteralPath $Evidence
    $installVerified=$installMode
    if ($NativeStatus) { Write-Output 'Frozen restricted-token authenticated status exchange PASS; firewall NOT RUN' } else { Write-Output 'Frozen restricted-token desktop widget/import/plan smoke PASS; untrusted local pipe REFUSED; attribute access A/B PASS; firewall NOT RUN' }
} finally {
    try {
        if ($installMode -and $installAttempted) {
            $env:LOCALAPPDATA=$scratchPath
            $env:NYX_SENTINEL_SMOKE_REPORT=Join-Path $scratchPath 'desktop-smoke.json'
            $uninstall=Join-Path $installRoot 'unins000.exe'
            if (Test-Path -LiteralPath $uninstall -PathType Leaf) {
                if (((Get-Item -LiteralPath $installRoot).Attributes -band [IO.FileAttributes]::ReparsePoint) -or ((Get-Item -LiteralPath $uninstall).Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Unexpected uninstaller reparse point' }
                if ([SentinelRestrictedSmoke]::RunInstaller($uninstall,$scratchPath,$installRoot,$true) -ne 0) { throw 'Restricted uninstall failed' }
            }
            $end=[DateTime]::UtcNow.AddSeconds(15)
            while ((Test-Path -LiteralPath $installRoot) -and [DateTime]::UtcNow -lt $end) { Start-Sleep -Milliseconds 100 }
            if ((Test-Path -LiteralPath $installRoot) -or (Test-Path -LiteralPath $registry) -or (Test-Path -LiteralPath $machineRegistry) -or (Test-Path -LiteralPath $group) -or (Test-Path -LiteralPath $commonGroup)) { throw 'Installer lifecycle cleanup unconfirmed' }
            $cleanupVerified=$true
        }
    } finally {
        $env:LOCALAPPDATA=$oldLocal
        $env:NYX_SENTINEL_SMOKE_REPORT=$oldReport
    }
}
if ($installMode) {
    if (-not $installVerified -or -not $cleanupVerified -or (Get-FileHash -LiteralPath $installerPath -Algorithm SHA256).Hash -ne $installerHash) { throw 'Installer lifecycle unconfirmed' }
    [ordered]@{status='PASS';source_commit=$env:GITHUB_SHA;installer_sha256=$installerHash;token='non-elevated';installed_inventory='PASS';start_shortcuts='PASS';desktop='PASS';per_user_uninstall='PASS';firewall='NOT RUN';release='BLOCKED'} | ConvertTo-Json | Set-Content -LiteralPath $LifecycleEvidence
    Write-Output 'Restricted per-user preview install, exact installed inventory, desktop launch and uninstall PASS; firewall NOT RUN'
}
