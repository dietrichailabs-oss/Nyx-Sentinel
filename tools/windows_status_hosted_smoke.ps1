param(
  [Parameter(Mandatory=$true)][string]$ServiceBundle,
  [Parameter(Mandatory=$true)][string]$DesktopExe,
  [Parameter(Mandatory=$true)][string]$Scratch,
  [Parameter(Mandatory=$true)][string]$Evidence,
  [Parameter(Mandatory=$true)][string]$ClientEvidence
)
$ErrorActionPreference = 'Stop'
if ($env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or $env:GITHUB_REPOSITORY -ne 'dietrichailabs-oss/Nyx-Sentinel' -or $env:GITHUB_REF -ne 'refs/heads/engineering/m0.17-native-ci' -or $env:GITHUB_EVENT_NAME -ne 'push') { throw 'Hosted engineering push required' }
$source = (Resolve-Path -LiteralPath $ServiceBundle).Path
if ((Split-Path $source -Leaf) -ne 'NyxSentinelStatusFixture' -or (Test-Path -LiteralPath $Evidence) -or (Test-Path -LiteralPath $ClientEvidence)) { throw 'Unexpected fixture inputs' }
if (-not (Test-Path -LiteralPath (Join-Path $source 'NyxSentinelStatusFixture.exe') -PathType Leaf)) { throw 'Exact fixture executable required' }
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$sid = $identity.User.Value
if ($sid -notmatch '^S-1-(5-21|12-1)(-[0-9]{1,10}){4}$' -or -not ([Security.Principal.WindowsPrincipal]::new($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Hosted administrator fixture launcher required' }
$parent = [Environment]::GetFolderPath('ProgramFiles')
if ((Get-Item -LiteralPath $parent).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unsafe fixture parent' }
$name = 'NyxSentinelStatusFixture_' + [Guid]::NewGuid().ToString('N')
$stage = Join-Path $parent $name
$serviceRegistered = $false
$serviceProcess = $null
$stageCreated = $false
$phase = 'stage'
$passed = $false
$serverCategory = 'NOT_OBSERVED'
# Native readiness check never opens a client handle or consumes a session.
Add-Type -TypeDefinition @'
using System.Runtime.InteropServices;
public static class SentinelScmPipeProbe {
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool WaitNamedPipe(string name, uint timeout);
}
'@
$pipe = '\\.\pipe\DietrichAI.NyxSentinel.Review.v1'
function FixtureService { Get-CimInstance Win32_Service -Filter "Name='$name'" }
function Lock-FixtureItem($item) {
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Fixture reparse point refused' }
    if ($item.PSIsContainer) { $acl = [Security.AccessControl.DirectorySecurity]::new(); $sddl = 'O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)' }
    else { $acl = [Security.AccessControl.FileSecurity]::new(); $sddl = 'O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)' }
    $acl.SetSecurityDescriptorSddlForm($sddl)
    Set-Acl -LiteralPath $item.FullName -AclObject $acl
    $actual = Get-Acl -LiteralPath $item.FullName
    $rules = @($actual.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))
    if ($actual.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne 'S-1-5-32-544' -or -not $actual.AreAccessRulesProtected -or $rules.Count -ne 2) { throw 'Fixture custody refused' }
    if (@($rules | Where-Object { $_.IdentityReference.Value -notin @('S-1-5-18','S-1-5-32-544') -or $_.AccessControlType -ne 'Allow' -or $_.FileSystemRights -ne [Security.AccessControl.FileSystemRights]::FullControl }).Count -ne 0 -or @($rules.IdentityReference.Value | Sort-Object -Unique).Count -ne 2) { throw 'Fixture ACL refused' }
}
function Inventory($root) {
    $items = @(Get-Item -LiteralPath $root) + @(Get-ChildItem -LiteralPath $root -Force -Recurse)
    $result = [ordered]@{}
    foreach ($item in ($items | Sort-Object FullName)) {
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Fixture reparse point refused' }
        if (-not $item.PSIsContainer) { $result[[IO.Path]::GetRelativePath($root,$item.FullName)] = (Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256).Hash }
    }
    return ($result | ConvertTo-Json -Compress)
}
try {
    if ((Test-Path -LiteralPath $stage) -or (FixtureService)) { throw 'Fixture collision' }
    $before = Inventory $source
    New-Item -ItemType Directory -Path $stage | Out-Null
    $stageCreated = $true
    Lock-FixtureItem (Get-Item -LiteralPath $stage)
    foreach ($item in (Get-ChildItem -LiteralPath $source -Force)) { Copy-Item -LiteralPath $item.FullName -Destination $stage -Recurse }
    foreach ($item in (Get-ChildItem -LiteralPath $stage -Force -Recurse)) { Lock-FixtureItem $item }
    if ((Inventory $stage) -ne $before) { throw 'Fixture hash mismatch' }
    # Provision the exact synthetic plan separately, after protecting the directory.
    $planFile = Join-Path $stage 'approved-plan.json'
    $digest = & python -I -c "import sys; sys.path.insert(0,sys.argv[1]); from pathlib import Path; from ipaddress import ip_network; from nyx_sentinel import enforcement,ranges; from nyx_sentinel.lab_control import encode_plan; n=ip_network('8.8.8.0/24'); p=enforcement.build_plan([ranges.RangeRecord(int(n.network_address),int(n.broadcast_address),4)],essential=('1.1.1.1/32',),lease_seconds=5); Path(sys.argv[2]).write_bytes(encode_plan(p)); print(p.digest)" "$PSScriptRoot/.." $planFile
    if ($LASTEXITCODE -ne 0 -or $digest -cnotmatch '^[a-f0-9]{64} 'NyxSentinelStatusFixture.exe'
    $hash = (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash
    $phase = 'scm_registration'
    # Unique manual own-process LocalSystem service, never installed on a
    # non-hosted runner; no firewall, recovery restart or boot-start action.
    $binaryPath = '"' + $exe + '" --scm ' + $name + ' ' + $sid + ' ' + $digest
    New-Service -Name $name -BinaryPathName $binaryPath -StartupType Manual | Out-Null
    $serviceRegistered = $true
    $cfg = FixtureService
    if (-not $cfg -or $cfg.StartName -ne 'LocalSystem' -or $cfg.StartMode -ne 'Manual' -or $cfg.ServiceType -ne 'Own Process' -or $cfg.PathName -cne $binaryPath) { throw 'SCM configuration refused' }
    $phase = 'scm_start'
    & sc.exe start $name | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'SCM start refused' }
    $end = [DateTime]::UtcNow.AddSeconds(15)
    do {
        $cfg = FixtureService
        if ($cfg.State -eq 'Running') { break }
        if ($cfg.State -eq 'Stopped') { throw 'SCM startup failed' }
        Start-Sleep -Milliseconds 100
    } while ([DateTime]::UtcNow -lt $end)
    if ($cfg.State -ne 'Running' -or $cfg.ProcessId -le 0) { throw 'SCM running unconfirmed' }
    $serviceProcess = Get-Process -Id $cfg.ProcessId
    $phase = 'restricted_client'
    & "$PSScriptRoot\windows_desktop_smoke.ps1" -Exe $DesktopExe -Scratch $Scratch -Evidence $ClientEvidence -NativeStatus
    & "$PSScriptRoot\windows_desktop_smoke.ps1" -Exe $DesktopExe -Scratch "$Scratch-repeat" -Evidence "$ClientEvidence.repeat.json" -NativeStatus
    $phase = 'scm_stop'
    # Wait until the third actual idle listener is available before SCM STOP.
    $end = [DateTime]::UtcNow.AddSeconds(5)
    $available = $false
    do {
        $available = [SentinelScmPipeProbe]::WaitNamedPipe($pipe,50)
        if ($available) { break }
        Start-Sleep -Milliseconds 50
    } while ([DateTime]::UtcNow -lt $end)
    if (-not $available) { throw 'Idle listener not available' }
    & sc.exe stop $name | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'SCM stop refused' }
    $end = [DateTime]::UtcNow.AddSeconds(10)
    do {
        $cfg = FixtureService
        if ($cfg.State -eq 'Stopped') { break }
        Start-Sleep -Milliseconds 100
    } while ([DateTime]::UtcNow -lt $end)
    if ($cfg.State -ne 'Stopped' -or $cfg.ExitCode -ne 0 -or $cfg.ServiceSpecificExitCode -ne 0 -or -not $serviceProcess.WaitForExit(5000)) { throw 'SCM worker completion refused' }
    if ([SentinelScmPipeProbe]::WaitNamedPipe($pipe,50) -or [Runtime.InteropServices.Marshal]::GetLastWin32Error() -ne 2) { throw 'SCM pipe cleanup unconfirmed' }
    if ((Inventory $stage) -ne $provisioned) { throw 'Fixture payload changed' }
    $phase = 'custody_negative'
    # Same approved bytes, but one unauthorized read ACE: service must refuse
    # before opening the status pipe. Restore the exact protected ACL afterward.
    $bad = Get-Acl -LiteralPath $planFile
    $bad.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
        [Security.Principal.SecurityIdentifier]::new($sid),
        [Security.AccessControl.FileSystemRights]::Read,
        [Security.AccessControl.AccessControlType]::Allow))
    Set-Acl -LiteralPath $planFile -AclObject $bad
    try {
        & sc.exe start $name | Out-Null
        $end = [DateTime]::UtcNow.AddSeconds(15)
        do {
            $cfg = FixtureService
            if ($cfg.State -eq 'Stopped' -and $cfg.ServiceSpecificExitCode -eq 11) { break }
            Start-Sleep -Milliseconds 100
        } while ([DateTime]::UtcNow -lt $end)
        if ($cfg.State -ne 'Stopped' -or $cfg.ExitCode -ne 1066 -or $cfg.ServiceSpecificExitCode -ne 11) { throw 'Protected plan negative test refused' }
        if ([SentinelScmPipeProbe]::WaitNamedPipe($pipe,50) -or [Runtime.InteropServices.Marshal]::GetLastWin32Error() -ne 2) { throw 'Refused plan opened status pipe' }
    } finally { Lock-FixtureItem (Get-Item -LiteralPath $planFile) }
    if ((Inventory $stage) -ne $provisioned) { throw 'Fixture plan changed' }
    $passed = $true
} finally {
    # Remove only the uniquely named fixture; never remove a running payload.
    if ($serviceRegistered) {
        $cfg = FixtureService
        if ($cfg.State -eq 'Stopped') {
            $serverCategory = if ($cfg.ExitCode -eq 0) { 'PASS' } else { 'ServiceExitRefused' }
        } else {
            $serverCategory = 'NOT_COMPLETED'
            & sc.exe stop $name | Out-Null
            $end = [DateTime]::UtcNow.AddSeconds(15)
            do {
                $cfg = FixtureService
                if ($cfg.State -eq 'Stopped') { break }
                Start-Sleep -Milliseconds 100
            } while ([DateTime]::UtcNow -lt $end)
            if ($cfg.State -ne 'Stopped') { throw 'Fixture service cleanup unconfirmed' }
        }
        if ($serviceProcess -and -not $serviceProcess.WaitForExit(5000)) { throw 'Fixture process cleanup unconfirmed' }
        & sc.exe delete $name | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'Fixture service deletion refused' }
        $end = [DateTime]::UtcNow.AddSeconds(10)
        while ((FixtureService) -or (Test-Path -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$name")) {
            if ([DateTime]::UtcNow -ge $end) { throw 'Fixture service deletion unconfirmed' }
            Start-Sleep -Milliseconds 100
        }
    }
    if ($stageCreated) {
        Remove-Item -LiteralPath $stage -Recurse -Force
        if (Test-Path -LiteralPath $stage) { throw 'Fixture payload cleanup unconfirmed' }
    }
    if (-not $passed) {
        [ordered]@{status='FAIL';phase=$phase;exception_type=$serverCategory;firewall='NOT RUN'} | ConvertTo-Json | Set-Content -LiteralPath $Evidence
        Write-Output "Hosted status fixture diagnostic: phase=$phase; exception_type=$serverCategory"
    }
}
[ordered]@{status='PASS';source_commit=$env:GITHUB_SHA;fixture_sha256=$hash;fixture_payload=(ConvertFrom-Json $provisioned);approved_plan_custody='PASS';unauthorized_plan_acl_refusal='PASS';server='SYSTEM synthetic status only';client='restricted private desktop';authenticated_sessions=2;idle_cooperative_stop='PASS';scm_registration='PASS';scm_stop='PASS';service_cleanup='PASS';payload_cleanup='PASS';firewall='NOT RUN';release='BLOCKED'} | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $Evidence
Write-Output 'Hosted SCM SYSTEM status-only fixture: protected approved plan and unauthorized ACL refusal, two restricted GUI exchanges, SCM idle stop and service deletion PASS; payload removed; firewall NOT RUN'
) { throw 'Fixture plan provisioning refused' }
    Lock-FixtureItem (Get-Item -LiteralPath $planFile)
    $provisioned = Inventory $stage
    $exe = Join-Path $stage 'NyxSentinelStatusFixture.exe'
    $hash = (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash
    $phase = 'scm_registration'
    # Unique manual own-process LocalSystem service, never installed on a
    # non-hosted runner; no firewall, recovery restart or boot-start action.
    $binaryPath = '"' + $exe + '" --scm ' + $name + ' ' + $sid
    New-Service -Name $name -BinaryPathName $binaryPath -StartupType Manual | Out-Null
    $serviceRegistered = $true
    $cfg = FixtureService
    if (-not $cfg -or $cfg.StartName -ne 'LocalSystem' -or $cfg.StartMode -ne 'Manual' -or $cfg.ServiceType -ne 'Own Process' -or $cfg.PathName -cne $binaryPath) { throw 'SCM configuration refused' }
    $phase = 'scm_start'
    & sc.exe start $name | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'SCM start refused' }
    $end = [DateTime]::UtcNow.AddSeconds(15)
    do {
        $cfg = FixtureService
        if ($cfg.State -eq 'Running') { break }
        if ($cfg.State -eq 'Stopped') { throw 'SCM startup failed' }
        Start-Sleep -Milliseconds 100
    } while ([DateTime]::UtcNow -lt $end)
    if ($cfg.State -ne 'Running' -or $cfg.ProcessId -le 0) { throw 'SCM running unconfirmed' }
    $serviceProcess = Get-Process -Id $cfg.ProcessId
    $phase = 'restricted_client'
    & "$PSScriptRoot\windows_desktop_smoke.ps1" -Exe $DesktopExe -Scratch $Scratch -Evidence $ClientEvidence -NativeStatus
    & "$PSScriptRoot\windows_desktop_smoke.ps1" -Exe $DesktopExe -Scratch "$Scratch-repeat" -Evidence "$ClientEvidence.repeat.json" -NativeStatus
    $phase = 'scm_stop'
    # Wait until the third actual idle listener is available before SCM STOP.
    $end = [DateTime]::UtcNow.AddSeconds(5)
    $available = $false
    do {
        $available = [SentinelScmPipeProbe]::WaitNamedPipe($pipe,50)
        if ($available) { break }
        Start-Sleep -Milliseconds 50
    } while ([DateTime]::UtcNow -lt $end)
    if (-not $available) { throw 'Idle listener not available' }
    & sc.exe stop $name | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'SCM stop refused' }
    $end = [DateTime]::UtcNow.AddSeconds(10)
    do {
        $cfg = FixtureService
        if ($cfg.State -eq 'Stopped') { break }
        Start-Sleep -Milliseconds 100
    } while ([DateTime]::UtcNow -lt $end)
    if ($cfg.State -ne 'Stopped' -or $cfg.ExitCode -ne 0 -or $cfg.ServiceSpecificExitCode -ne 0 -or -not $serviceProcess.WaitForExit(5000)) { throw 'SCM worker completion refused' }
    if ([SentinelScmPipeProbe]::WaitNamedPipe($pipe,50) -or [Runtime.InteropServices.Marshal]::GetLastWin32Error() -ne 2) { throw 'SCM pipe cleanup unconfirmed' }
    if ((Inventory $stage) -ne $before) { throw 'Fixture payload changed' }
    $passed = $true
} finally {
    # Remove only the uniquely named fixture; never remove a running payload.
    if ($serviceRegistered) {
        $cfg = FixtureService
        if ($cfg.State -eq 'Stopped') {
            $serverCategory = if ($cfg.ExitCode -eq 0) { 'PASS' } else { 'ServiceExitRefused' }
        } else {
            $serverCategory = 'NOT_COMPLETED'
            & sc.exe stop $name | Out-Null
            $end = [DateTime]::UtcNow.AddSeconds(15)
            do {
                $cfg = FixtureService
                if ($cfg.State -eq 'Stopped') { break }
                Start-Sleep -Milliseconds 100
            } while ([DateTime]::UtcNow -lt $end)
            if ($cfg.State -ne 'Stopped') { throw 'Fixture service cleanup unconfirmed' }
        }
        if ($serviceProcess -and -not $serviceProcess.WaitForExit(5000)) { throw 'Fixture process cleanup unconfirmed' }
        & sc.exe delete $name | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'Fixture service deletion refused' }
        $end = [DateTime]::UtcNow.AddSeconds(10)
        while ((FixtureService) -or (Test-Path -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$name")) {
            if ([DateTime]::UtcNow -ge $end) { throw 'Fixture service deletion unconfirmed' }
            Start-Sleep -Milliseconds 100
        }
    }
    if ($stageCreated) {
        Remove-Item -LiteralPath $stage -Recurse -Force
        if (Test-Path -LiteralPath $stage) { throw 'Fixture payload cleanup unconfirmed' }
    }
    if (-not $passed) {
        [ordered]@{status='FAIL';phase=$phase;exception_type=$serverCategory;firewall='NOT RUN'} | ConvertTo-Json | Set-Content -LiteralPath $Evidence
        Write-Output "Hosted status fixture diagnostic: phase=$phase; exception_type=$serverCategory"
    }
}
[ordered]@{status='PASS';source_commit=$env:GITHUB_SHA;fixture_sha256=$hash;fixture_payload=(ConvertFrom-Json $before);server='SYSTEM synthetic status only';client='restricted private desktop';authenticated_sessions=2;idle_cooperative_stop='PASS';scm_registration='PASS';scm_stop='PASS';service_cleanup='PASS';payload_cleanup='PASS';firewall='NOT RUN';release='BLOCKED'} | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $Evidence
Write-Output 'Hosted SCM SYSTEM status-only fixture: two restricted GUI exchanges, SCM idle stop and service deletion PASS; payload removed; firewall NOT RUN'
