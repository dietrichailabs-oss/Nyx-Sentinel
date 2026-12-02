param(
  [Parameter(Mandatory=$true)][string]$Exe,
  [Parameter(Mandatory=$true)][string]$Scratch,
  [Parameter(Mandatory=$true)][string]$Evidence,
  [switch]$NativeStatus
)
$ErrorActionPreference = 'Stop'
if ($env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or $env:GITHUB_REPOSITORY -ne 'dietrichailabs-oss/Nyx-Sentinel' -or $env:GITHUB_REF -ne 'refs/heads/engineering/m0.17-native-ci' -or $env:GITHUB_EVENT_NAME -ne 'push') { throw 'Hosted engineering push required' }
$exePath = (Resolve-Path -LiteralPath $Exe).Path
if ((Split-Path $exePath -Leaf) -ne 'NyxSentinelPreview.exe' -or (Test-Path -LiteralPath $Scratch) -or (Test-Path -LiteralPath $Evidence)) { throw 'Unexpected smoke inputs' }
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
    public static uint Run(string exe,string cwd,bool nativeStatus) {
        IntPtr token=IntPtr.Zero, limited=IntPtr.Zero, desktop=IntPtr.Zero;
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
            Check(CreateProcessAsUserW(limited,exe,new StringBuilder("\""+exe+"\" "+(nativeStatus ? "--native-status-smoke" : "--offline-smoke")),IntPtr.Zero,IntPtr.Zero,false,0,IntPtr.Zero,cwd,ref si,out child),"launch restricted frozen bundle");
            uint wait=WaitForSingleObject(child.process,60000);
            if(wait!=0) {
                Check(TerminateProcess(child.process,124),"terminate exact timed-out child");
                if(WaitForSingleObject(child.process,10000)!=0) throw new InvalidOperationException("Child cleanup unconfirmed");
                throw new InvalidOperationException("Restricted desktop smoke timed out");
            }
            uint code; Check(GetExitCodeProcess(child.process,out code),"child exit"); return code;
        } finally {
            if(child.thread!=IntPtr.Zero) CloseHandle(child.thread);
            if(child.process!=IntPtr.Zero) CloseHandle(child.process);
            if(desktop!=IntPtr.Zero) CloseDesktop(desktop);
            if(limited!=IntPtr.Zero) CloseHandle(limited);
            if(token!=IntPtr.Zero) CloseHandle(token);
        }
    }
}
'@
$oldLocal=$env:LOCALAPPDATA
$oldReport=$env:NYX_SENTINEL_SMOKE_REPORT
try {
    $env:LOCALAPPDATA=$scratchPath
    $env:NYX_SENTINEL_SMOKE_REPORT=$report
    $code=[SentinelRestrictedSmoke]::Run($exePath,$scratchPath,$NativeStatus.IsPresent)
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
    if ($NativeStatus) { Write-Output 'Frozen restricted-token authenticated status exchange PASS; firewall NOT RUN' } else { Write-Output 'Frozen restricted-token desktop widget/import/plan smoke PASS; untrusted local pipe REFUSED; attribute access A/B PASS; firewall NOT RUN' }
} finally {
    $env:LOCALAPPDATA=$oldLocal
    $env:NYX_SENTINEL_SMOKE_REPORT=$oldReport
}
