param(
  [Parameter(Mandatory=$true)][string]$ServiceBundle,
  [Parameter(Mandatory=$true)][string]$DesktopExe,
  [Parameter(Mandatory=$true)][string]$Scratch,
  [Parameter(Mandatory=$true)][string]$Evidence,
  [Parameter(Mandatory=$true)][string]$ClientEvidence,
  [switch]$ProductionIdentity,
  [string]$ExpectedInventory,
  [string]$AdminBundle
)
$ErrorActionPreference = 'Stop'
if ($env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or $env:GITHUB_REPOSITORY -ne 'dietrichailabs-oss/Nyx-Sentinel' -or $env:GITHUB_REF -ne 'refs/heads/engineering/m0.17-native-ci' -or $env:GITHUB_EVENT_NAME -ne 'push') { throw 'Hosted engineering push required' }
$source = (Resolve-Path -LiteralPath $ServiceBundle).Path
$bundleName = if ($ProductionIdentity) { 'NyxSentinelStatus' } else { 'NyxSentinelStatusFixture' }
$exeName = "$bundleName.exe"
if ((Split-Path $source -Leaf) -cne $bundleName -or (Test-Path -LiteralPath $Evidence) -or (Test-Path -LiteralPath $ClientEvidence)) { throw 'Unexpected fixture inputs' }
if (-not (Test-Path -LiteralPath (Join-Path $source $exeName) -PathType Leaf)) { throw 'Exact status executable required' }
if ($ProductionIdentity -and (-not $ExpectedInventory -or -not $AdminBundle)) { throw 'Production identity requires independent build inventory and administrator bundle' }
if (-not $ProductionIdentity -and ($ExpectedInventory -or $AdminBundle)) { throw 'Unexpected fixture inventory' }
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$sid = $identity.User.Value
if ($sid -notmatch '^S-1-(5-21|12-1)(-[0-9]{1,10}){4}$' -or -not ([Security.Principal.WindowsPrincipal]::new($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Hosted administrator fixture launcher required' }
$parent = [Environment]::GetFolderPath('ProgramFiles')
if ((Get-Item -LiteralPath $parent).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unsafe fixture parent' }
$name = if ($ProductionIdentity) { 'NyxSentinelStatus' } else { 'NyxSentinelStatusFixture_' + [Guid]::NewGuid().ToString('N') }
$stage = Join-Path $parent $(if ($ProductionIdentity) { 'NyxSentinel' } else { $name })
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
# Verify the separately captured build inventory, not merely a fresh hash of
# whatever happens to be present at provisioning time.
function Confirm-BuildInventory($actual) {
    if (-not $ProductionIdentity) { return }
    $expected = Get-Content -LiteralPath $ExpectedInventory -Raw | ConvertFrom-Json -AsHashtable
    if ($expected.source_commit -cne $env:GITHUB_SHA -or $expected.mode -cne 'STATUS_ONLY' -or -not $expected.files) { throw 'Expected exact status build receipt' }
    $files = $actual | ConvertFrom-Json -AsHashtable
    if ($files.Count -ne $expected.files.Count) { throw 'Status bundle count mismatch' }
    foreach ($key in $files.Keys) {
        $normalized = $key.Replace('\','/')
        if (-not $expected.files.Contains($normalized) -or $expected.files[$normalized] -cnotmatch '^[a-f0-9]{64}$' -or $files[$key].ToLowerInvariant() -cne $expected.files[$normalized]) { throw 'Status bundle identity mismatch' }
    }
}
function Invoke-WithStatusNameFixture([scriptblock]$body) {
    # A disposable same-name process tests the guard without running any held
    # status or WFP executable. The copied OS command interpreter only waits
    # on a private stdin pipe; it makes no network or firewall changes.
    $folder = "$Scratch-live-image-" + [Guid]::NewGuid().ToString('N')
    if (Test-Path -LiteralPath $folder) { throw 'Live image fixture collision' }
    New-Item -ItemType Directory -Path $folder | Out-Null
    $process = $null
    $fixture = Join-Path $folder 'NyxSentinelStatus.exe'
    try {
        Copy-Item -LiteralPath (Join-Path ([Environment]::SystemDirectory) 'cmd.exe') -Destination $fixture
        $info = [Diagnostics.ProcessStartInfo]::new()
        $info.FileName = $fixture
        $info.Arguments = '/d /q /c "set /p sentinel_fixture="'
        $info.WorkingDirectory = $folder
        $info.UseShellExecute = $false
        $info.CreateNoWindow = $true
        $info.RedirectStandardInput = $true
        $process = [Diagnostics.Process]::Start($info)
        $end = [DateTime]::UtcNow.AddSeconds(5)
        do {
            if ($process.HasExited) { throw 'Live image fixture exited early' }
            $observed = Get-CimInstance Win32_Process -Filter "ProcessId=$($process.Id) AND Name='NyxSentinelStatus.exe'"
            if ($observed) { break }
            Start-Sleep -Milliseconds 50
        } while ([DateTime]::UtcNow -lt $end)
        if (-not $observed) { throw 'Live image fixture not observed' }
        & $body
        if ($process.HasExited) { throw 'Live image fixture was unexpectedly stopped' }
    } finally {
        if ($process) {
            if (-not $process.HasExited) {
                $process.StandardInput.Close()
                if (-not $process.WaitForExit(5000)) {
                    $process.Kill()
                    if (-not $process.WaitForExit(5000)) { throw 'Live image fixture cleanup unconfirmed' }
                }
            }
            $process.Dispose()
        }
        if (Test-Path -LiteralPath $fixture -PathType Leaf) { Remove-Item -LiteralPath $fixture -Force }
        Remove-Item -LiteralPath $folder
    }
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
if ($ProductionIdentity) {
    $admin = (Resolve-Path -LiteralPath $AdminBundle).Path
    if ((Split-Path $admin -Leaf) -cne 'status-admin') { throw 'Unexpected administrator bundle' }
    $receipt = Get-Content -LiteralPath $ExpectedInventory -Raw | ConvertFrom-Json -AsHashtable
    $actualAdmin = (Inventory $admin) | ConvertFrom-Json -AsHashtable
    $requiredAdmin = @('status_provision.ps1','INSTALL.md','LICENSE')
    if ($receipt.source_commit -cne $env:GITHUB_SHA -or $receipt.mode -cne 'STATUS_ONLY' -or $receipt.release -cne 'BLOCKED' -or $receipt.administrator_files.Count -ne 3 -or $actualAdmin.Count -ne 3) { throw 'Exact administrator inventory required' }
    foreach ($key in $requiredAdmin) {
        if (-not $actualAdmin.Contains($key) -or -not $receipt.administrator_files.Contains($key) -or $receipt.administrator_files[$key] -cnotmatch '^[a-f0-9]{64}$' -or $actualAdmin[$key].ToLowerInvariant() -cne $receipt.administrator_files[$key]) { throw 'Administrator bundle identity mismatch' }
    }
    Write-Output 'Exact packaged administrator tooling inventory PASS'
}
try {
    if ((Test-Path -LiteralPath $stage) -or (FixtureService)) { throw 'Fixture collision' }
    if ($ProductionIdentity) {
        # Use the actual explicit administrator provisioning candidate; the
        # hosted test generates only a synthetic plan in its own scratch.
        $phase = 'production_provision'
        $planFile = "$Scratch-provision-plan.json"
        if (Test-Path -LiteralPath $planFile) { throw 'Provisioning input collision' }
    $digest = & python -I -c "import sys; sys.path.insert(0,sys.argv[1]); from pathlib import Path; from ipaddress import ip_network; from nyx_sentinel import enforcement,ranges; from nyx_sentinel.lab_control import encode_plan; n=ip_network('8.8.8.0/24'); p=enforcement.build_plan([ranges.RangeRecord(int(n.network_address),int(n.broadcast_address),4)],essential=('1.1.1.1/32',),lease_seconds=5); Path(sys.argv[2]).write_bytes(encode_plan(p)); print(p.digest)" "$PSScriptRoot/.." $planFile
        if ($LASTEXITCODE -ne 0 -or $digest -cnotmatch '^[a-f0-9]{64}$') { throw 'Fixture plan provisioning refused' }
        $receiptHash = (Get-FileHash -LiteralPath $ExpectedInventory -Algorithm SHA256).Hash.ToLowerInvariant()
        $provision = Join-Path $admin "status_provision.ps1"
        try {
            $refused = $false
            try {
                & $provision -ServiceBundle $source -BuildReceipt $ExpectedInventory -ReceiptSha256 ('0' * 64) -SourceCommit $env:GITHUB_SHA -PlanFile $planFile -ApprovedDigest $digest -ClientSid $sid -Approval 'PROVISION INACTIVE STATUS ONLY'
            } catch { $refused = $_.Exception.Message -eq 'Independent receipt hash mismatch' }
            if (-not $refused -or (Test-Path -LiteralPath $stage) -or (FixtureService)) { throw 'Wrong receipt pin negative refused' }
            $refused = $false
            # Deliberately change a non-executable packaged member; do not
            # execute altered code. The actual provisioning entry must refuse.
            $adminLicense = Join-Path $admin 'LICENSE'
            $licenseBytes = [IO.File]::ReadAllBytes($adminLicense)
            try {
                [IO.File]::AppendAllText($adminLicense, 'fixture mismatch')
                try {
                    & $provision -ServiceBundle $source -BuildReceipt $ExpectedInventory -ReceiptSha256 $receiptHash -SourceCommit $env:GITHUB_SHA -PlanFile $planFile -ApprovedDigest $digest -ClientSid $sid -Approval 'PROVISION INACTIVE STATUS ONLY'
                } catch { $refused = $_.Exception.Message -eq 'Administrator package hash mismatch' }
                if (-not $refused -or (Test-Path -LiteralPath $stage) -or (FixtureService) -or
                    (Test-Path -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$name")) { throw 'Altered administrator package negative refused' }
            } finally { [IO.File]::WriteAllBytes($adminLicense,$licenseBytes) }
            Write-Output 'Altered administrator package refused before provisioning PASS'
            $refused = $false
            $wrongPlanDigest = if ($digest -ceq ('0' * 64)) { '1' * 64 } else { '0' * 64 }
            try {
                & $provision -ServiceBundle $source -BuildReceipt $ExpectedInventory -ReceiptSha256 $receiptHash -SourceCommit $env:GITHUB_SHA -PlanFile $planFile -ApprovedDigest $wrongPlanDigest -ClientSid $sid -Approval 'PROVISION INACTIVE STATUS ONLY'
            } catch { $refused = $_.Exception.Message -eq 'Provisioning approved plan preflight refused' }
            if (-not $refused -or (Test-Path -LiteralPath $stage) -or (FixtureService) -or
                (Test-Path -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$name")) { throw 'Wrong plan preflight rollback unconfirmed' }
            Write-Output 'Production provisioning: wrong semantic plan digest refused before SCM registration; protected staging rolled back PASS'
            # Inject only an incorrect post-registration identity read in a child
            # scope. The actual SCM entry remains exact and inactive. No service
            # configuration, network or firewall change is made by this injection.
            $refused = $false
            try {
                & {
                    function Get-CimInstance {
                        param([string]$ClassName,[string]$Filter)
                        $actual = CimCmdlets\Get-CimInstance -ClassName $ClassName -Filter $Filter
                        if ($ClassName -eq 'Win32_Service' -and $Filter -ceq "Name='NyxSentinelStatus'" -and $actual) {
                            $view = $actual | Select-Object StartName,StartMode,ServiceType,PathName,State,ProcessId
                            $view.PathName = 'synthetic identity read mismatch'
                            return $view
                        }
                        return $actual
                    }
                    & $provision -ServiceBundle $source -BuildReceipt $ExpectedInventory -ReceiptSha256 $receiptHash -SourceCommit $env:GITHUB_SHA -PlanFile $planFile -ApprovedDigest $digest -ClientSid $sid -Approval 'PROVISION INACTIVE STATUS ONLY'
                }
            } catch { $refused = $_.Exception.Message -eq 'Provisioning post-registration failure; service and payload retained for administrator inspection' }
            $cfg = FixtureService
            $serviceRegistered = [bool]$cfg
            $stageCreated = Test-Path -LiteralPath $stage
            $expectedExe = Join-Path $stage 'NyxSentinelStatus.exe'
            $expectedPath = '"' + $expectedExe + '" --scm ' + $name + ' ' + $sid + ' ' + $digest
            if (-not $refused -or -not $stageCreated -or -not $cfg -or $cfg.PathName -cne $expectedPath -or
                $cfg.State -ne 'Stopped' -or $cfg.ProcessId -ne 0 -or $cfg.StartMode -ne 'Manual' -or
                $cfg.StartName -ne 'LocalSystem' -or $cfg.ServiceType -ne 'Own Process') {
                throw 'Post-registration identity read mismatch retention failed'
            }
            $retained = (Inventory $stage) | ConvertFrom-Json -AsHashtable
            if ($retained.Count -ne ($receipt.files.Count + 1) -or
                $retained['approved-plan.json'] -cne (Get-FileHash -LiteralPath $planFile -Algorithm SHA256).Hash) {
                throw 'Post-registration retained plan mismatch'
            }
            foreach ($key in $receipt.files.Keys) {
                if ($retained[$key.Replace('/','\')].ToLowerInvariant() -cne $receipt.files[$key]) { throw 'Post-registration retained inventory mismatch' }
            }
            Write-Output 'Post-registration identity read mismatch retained actual stopped service and payload PASS'
            & $provision -RemoveStopped -ServiceBundle $source -BuildReceipt $ExpectedInventory -ReceiptSha256 $receiptHash -SourceCommit $env:GITHUB_SHA -PlanFile $planFile -ApprovedDigest $digest -ClientSid $sid -Approval 'REMOVE STOPPED STATUS ONLY'
            if ((FixtureService) -or (Test-Path -LiteralPath $stage) -or (Test-Path -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$name")) { throw 'Post-registration explicit removal unconfirmed' }
            $serviceRegistered = $false
            $stageCreated = $false
            Write-Output 'Explicit removal after injected read mismatch PASS'
            & $provision -ServiceBundle $source -BuildReceipt $ExpectedInventory -ReceiptSha256 $receiptHash -SourceCommit $env:GITHUB_SHA -PlanFile $planFile -ApprovedDigest $digest -ClientSid $sid -Approval 'PROVISION INACTIVE STATUS ONLY'
            $stageCreated = $true
            $serviceRegistered = $true
        } finally { Remove-Item -LiteralPath $planFile -Force }
        $planFile = Join-Path $stage 'approved-plan.json'
        $provisioned = Inventory $stage
        $exe = Join-Path $stage $exeName
        $hash = (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash
        $cfg = FixtureService
        if ($cfg.State -ne 'Stopped' -or $cfg.ProcessId -ne 0) { throw 'Provisioning started service unexpectedly' }
        if ([SentinelScmPipeProbe]::WaitNamedPipe($pipe,50) -or [Runtime.InteropServices.Marshal]::GetLastWin32Error() -ne 2) { throw 'Provisioning opened status pipe unexpectedly' }
        Write-Output 'Explicit production provisioning: wrong receipt pin refused before mutation; exact manual stopped service and absent pipe PASS'
    } else {
        $before = Inventory $source
        Confirm-BuildInventory $before
        New-Item -ItemType Directory -Path $stage | Out-Null
        $stageCreated = $true
        Lock-FixtureItem (Get-Item -LiteralPath $stage)
        foreach ($item in (Get-ChildItem -LiteralPath $source -Force)) { Copy-Item -LiteralPath $item.FullName -Destination $stage -Recurse }
        foreach ($item in (Get-ChildItem -LiteralPath $stage -Force -Recurse)) { Lock-FixtureItem $item }
        $staged = Inventory $stage
        if ($staged -cne $before) { throw 'Fixture hash mismatch' }
        Confirm-BuildInventory $staged
        # Provision the exact synthetic plan separately, after protecting the directory.
        $planFile = Join-Path $stage 'approved-plan.json'
        $digest = & python -I -c "import sys; sys.path.insert(0,sys.argv[1]); from pathlib import Path; from ipaddress import ip_network; from nyx_sentinel import enforcement,ranges; from nyx_sentinel.lab_control import encode_plan; n=ip_network('8.8.8.0/24'); p=enforcement.build_plan([ranges.RangeRecord(int(n.network_address),int(n.broadcast_address),4)],essential=('1.1.1.1/32',),lease_seconds=5); Path(sys.argv[2]).write_bytes(encode_plan(p)); print(p.digest)" "$PSScriptRoot/.." $planFile
        if ($LASTEXITCODE -ne 0 -or $digest -cnotmatch '^[a-f0-9]{64}$') { throw 'Fixture plan provisioning refused' }
        Lock-FixtureItem (Get-Item -LiteralPath $planFile)
        $provisioned = Inventory $stage
        $exe = Join-Path $stage $exeName
        $hash = (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash
        $phase = 'scm_registration'
        # Unique manual own-process LocalSystem service, never installed on a
        # non-hosted runner; no firewall, recovery restart or boot-start action.
        $binaryPath = '"' + $exe + '" --scm ' + $name + ' ' + $sid + ' ' + $digest
        New-Service -Name $name -BinaryPathName $binaryPath -StartupType Manual | Out-Null
        $serviceRegistered = $true
        $cfg = FixtureService
        if (-not $cfg -or $cfg.StartName -ne 'LocalSystem' -or $cfg.StartMode -ne 'Manual' -or $cfg.ServiceType -ne 'Own Process' -or $cfg.PathName -cne $binaryPath) { throw 'SCM configuration refused' }
    }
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
    $phase = 'idle_before_client'
    # Prove the service is still usable beyond the old 30-second accept limit.
    $end = [DateTime]::UtcNow.AddSeconds(10)
    do {
        $available = [SentinelScmPipeProbe]::WaitNamedPipe($pipe,50)
        if ($available) { break }
        Start-Sleep -Milliseconds 50
    } while ([DateTime]::UtcNow -lt $end)
    if (-not $available) { throw 'Initial idle listener not available' }
    Start-Sleep -Seconds 32
    if ((FixtureService).State -ne 'Running' -or -not [SentinelScmPipeProbe]::WaitNamedPipe($pipe,50)) { throw 'Service lost idle availability' }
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
    $phase = 'digest_negative'
    # Keep the protected ACL intact but substitute a different valid plan.
    # An independently pinned digest must refuse before any pipe is opened.
    $approvedBytes = [IO.File]::ReadAllBytes($planFile)
    try {
        $otherDigest = & python -I -c "import sys; sys.path.insert(0,sys.argv[1]); from pathlib import Path; from ipaddress import ip_network; from nyx_sentinel import enforcement,ranges; from nyx_sentinel.lab_control import encode_plan; n=ip_network('9.9.9.0/24'); p=enforcement.build_plan([ranges.RangeRecord(int(n.network_address),int(n.broadcast_address),4)],essential=('1.1.1.1/32',),lease_seconds=5); Path(sys.argv[2]).write_bytes(encode_plan(p)); print(p.digest)" "$PSScriptRoot/.." $planFile
        if ($LASTEXITCODE -ne 0 -or $otherDigest -cnotmatch '^[a-f0-9]{64}$' -or $otherDigest -ceq $digest) { throw 'Alternate valid plan not generated' }
        Lock-FixtureItem (Get-Item -LiteralPath $planFile)
        & sc.exe start $name | Out-Null
        $end = [DateTime]::UtcNow.AddSeconds(15)
        do {
            $cfg = FixtureService
            if ($cfg.State -eq 'Stopped' -and $cfg.ServiceSpecificExitCode -eq 11) { break }
            Start-Sleep -Milliseconds 100
        } while ([DateTime]::UtcNow -lt $end)
        if ($cfg.State -ne 'Stopped' -or $cfg.ExitCode -ne 1066 -or $cfg.ServiceSpecificExitCode -ne 11) { throw 'Protected plan digest negative refused' }
        if ([SentinelScmPipeProbe]::WaitNamedPipe($pipe,50) -or [Runtime.InteropServices.Marshal]::GetLastWin32Error() -ne 2) { throw 'Wrong digest opened status pipe' }
    } finally {
        [IO.File]::WriteAllBytes($planFile,$approvedBytes)
        Lock-FixtureItem (Get-Item -LiteralPath $planFile)
    }
    if ((Inventory $stage) -ne $provisioned) { throw 'Restored plan changed' }
    $phase = 'manual_recovery'
    # Only the administrator explicitly restarts after restoring the approved ACL.
    & sc.exe start $name | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'SCM recovery start refused' }
    $end = [DateTime]::UtcNow.AddSeconds(15)
    do {
        $cfg = FixtureService
        if ($cfg.State -eq 'Running' -and [SentinelScmPipeProbe]::WaitNamedPipe($pipe,50)) { break }
        Start-Sleep -Milliseconds 100
    } while ([DateTime]::UtcNow -lt $end)
    if ($cfg.State -ne 'Running' -or $cfg.ProcessId -le 0 -or -not [SentinelScmPipeProbe]::WaitNamedPipe($pipe,50)) { throw 'SCM recovery unavailable' }
    $serviceProcess = Get-Process -Id $cfg.ProcessId
    & "$PSScriptRoot\windows_desktop_smoke.ps1" -Exe $DesktopExe -Scratch "$Scratch-recovery" -Evidence "$ClientEvidence.recovery.json" -NativeStatus
    $end = [DateTime]::UtcNow.AddSeconds(5)
    do {
        $available = [SentinelScmPipeProbe]::WaitNamedPipe($pipe,50)
        if ($available) { break }
        Start-Sleep -Milliseconds 50
    } while ([DateTime]::UtcNow -lt $end)
    if (-not $available) { throw 'Recovery idle listener unavailable' }
    & sc.exe stop $name | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Recovery stop refused' }
    $end = [DateTime]::UtcNow.AddSeconds(10)
    do {
        $cfg = FixtureService
        if ($cfg.State -eq 'Stopped') { break }
        Start-Sleep -Milliseconds 100
    } while ([DateTime]::UtcNow -lt $end)
    if ($cfg.State -ne 'Stopped' -or $cfg.ExitCode -ne 0 -or $cfg.ServiceSpecificExitCode -ne 0 -or -not $serviceProcess.WaitForExit(5000)) { throw 'Recovery completion refused' }
    if ([SentinelScmPipeProbe]::WaitNamedPipe($pipe,50) -or [Runtime.InteropServices.Marshal]::GetLastWin32Error() -ne 2) { throw 'Recovery pipe cleanup unconfirmed' }
    if ((Inventory $stage) -ne $provisioned) { throw 'Recovery payload changed' }
    if ($ProductionIdentity) {
        $phase = 'production_remove'
        $removePlan = "$Scratch-remove-plan.json"
        if (Test-Path -LiteralPath $removePlan) { throw 'Removal input collision' }
        [IO.File]::WriteAllBytes($removePlan,$approvedBytes)
        try {
            $refused = $false
            try {
                & $provision -RemoveStopped -ServiceBundle $source -BuildReceipt $ExpectedInventory -ReceiptSha256 $receiptHash -SourceCommit $env:GITHUB_SHA -PlanFile $removePlan -ApprovedDigest $otherDigest -ClientSid $sid -Approval 'REMOVE STOPPED STATUS ONLY'
            } catch { $refused = $_.Exception.Message -eq 'Exact stopped status service required for removal' }
            if (-not $refused -or -not (FixtureService) -or (Inventory $stage) -ne $provisioned) { throw 'Wrong removal identity negative refused' }
            $refused = $false
            try {
                & $provision -RemoveOrphaned -ServiceBundle $source -BuildReceipt $ExpectedInventory -ReceiptSha256 $receiptHash -SourceCommit $env:GITHUB_SHA -PlanFile $removePlan -ApprovedDigest $digest -ClientSid $sid -Approval 'REMOVE ORPHANED STATUS PAYLOAD ONLY'
            } catch { $refused = $_.Exception.Message -eq 'Orphan recovery requires absent service and process' }
            if (-not $refused -or -not (FixtureService) -or (Inventory $stage) -ne $provisioned) { throw 'Orphan recovery registered service negative failed' }
            Invoke-WithStatusNameFixture {
                $refused = $false
                try {
                    & $provision -RemoveStopped -ServiceBundle $source -BuildReceipt $ExpectedInventory -ReceiptSha256 $receiptHash -SourceCommit $env:GITHUB_SHA -PlanFile $removePlan -ApprovedDigest $digest -ClientSid $sid -Approval 'REMOVE STOPPED STATUS ONLY'
                } catch { $refused = $_.Exception.Message -eq 'Status process present; payload retained' }
                $cfg = FixtureService
                if (-not $refused -or -not $cfg -or $cfg.State -ne 'Stopped' -or (Inventory $stage) -ne $provisioned) { throw 'RemoveStopped live image negative failed' }
                Write-Output 'RemoveStopped live image refused without mutation PASS'
            }
            # A file-only inventory cannot authorize deletion of an extra empty directory.
            $extra = Join-Path $stage 'unexpected-empty-fixture'
            if (Test-Path -LiteralPath $extra) { throw 'Empty directory fixture collision' }
            New-Item -ItemType Directory -Path $extra | Out-Null
            try {
                Lock-FixtureItem (Get-Item -LiteralPath $extra)
                $refused = $false
                try {
                    & $provision -RemoveStopped -ServiceBundle $source -BuildReceipt $ExpectedInventory -ReceiptSha256 $receiptHash -SourceCommit $env:GITHUB_SHA -PlanFile $removePlan -ApprovedDigest $digest -ClientSid $sid -Approval 'REMOVE STOPPED STATUS ONLY'
                } catch { $refused = $_.Exception.Message -eq 'Unexpected empty status directory' }
                if (-not $refused -or -not (FixtureService) -or -not (Test-Path -LiteralPath $extra -PathType Container) -or (Inventory $stage) -ne $provisioned) { throw 'RemoveStopped extra directory negative failed' }
                Write-Output 'RemoveStopped extra directory refused without mutation PASS'
            } finally { if (Test-Path -LiteralPath $extra -PathType Container) { Remove-Item -LiteralPath $extra } }
            & $provision -RemoveStopped -ServiceBundle $source -BuildReceipt $ExpectedInventory -ReceiptSha256 $receiptHash -SourceCommit $env:GITHUB_SHA -PlanFile $removePlan -ApprovedDigest $digest -ClientSid $sid -Approval 'REMOVE STOPPED STATUS ONLY'
            if ((FixtureService) -or (Test-Path -LiteralPath $stage) -or (Test-Path -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$name")) { throw 'Production removal unconfirmed' }
            $serviceRegistered = $false
            $stageCreated = $false
            $serverCategory = 'PASS'
            Write-Output 'Explicit production removal: wrong identity refused without mutation; exact stopped service and payload deletion PASS'
            # New recovery fixture: leave protected payload after deleting the
            # inactive service, without starting it.
            $phase = 'orphan_recovery'
            Invoke-WithStatusNameFixture {
                $refused = $false
                try {
                    & $provision -ServiceBundle $source -BuildReceipt $ExpectedInventory -ReceiptSha256 $receiptHash -SourceCommit $env:GITHUB_SHA -PlanFile $removePlan -ApprovedDigest $digest -ClientSid $sid -Approval 'PROVISION INACTIVE STATUS ONLY'
                } catch { $refused = $_.Exception.Message -eq 'Status process present; payload retained' }
                if (-not $refused -or (FixtureService) -or (Test-Path -LiteralPath $stage) -or (Test-Path -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$name")) { throw 'Provision live image negative failed' }
                Write-Output 'Provision live image refused without mutation PASS'
            }
            & $provision -ServiceBundle $source -BuildReceipt $ExpectedInventory -ReceiptSha256 $receiptHash -SourceCommit $env:GITHUB_SHA -PlanFile $removePlan -ApprovedDigest $digest -ClientSid $sid -Approval 'PROVISION INACTIVE STATUS ONLY'
            $stageCreated = $true
            $serviceRegistered = $true
            $cfg = FixtureService
            if (-not $cfg -or $cfg.State -ne 'Stopped' -or $cfg.ProcessId -ne 0 -or (Inventory $stage) -ne $provisioned) { throw 'Orphan fixture identity refused' }
            & sc.exe delete $name | Out-Null
            if ($LASTEXITCODE -ne 0) { throw 'Orphan fixture deletion refused' }
            $end = [DateTime]::UtcNow.AddSeconds(10)
            while ((FixtureService) -or (Test-Path -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$name")) {
                if ([DateTime]::UtcNow -ge $end) { throw 'Orphan fixture deletion unconfirmed' }
                Start-Sleep -Milliseconds 100
            }
            $serviceRegistered = $false
            $wrongPlan = "$Scratch-orphan-wrong-plan.json"
            if (Test-Path -LiteralPath $wrongPlan) { throw 'Orphan plan fixture collision' }
            try {
                [IO.File]::WriteAllBytes($wrongPlan,[byte[]]@(123,125))
                $refused = $false
                try {
                    & $provision -RemoveOrphaned -ServiceBundle $source -BuildReceipt $ExpectedInventory -ReceiptSha256 $receiptHash -SourceCommit $env:GITHUB_SHA -PlanFile $wrongPlan -ApprovedDigest $digest -ClientSid $sid -Approval 'REMOVE ORPHANED STATUS PAYLOAD ONLY'
                } catch { $refused = $_.Exception.Message -eq 'Exact approved plan required for orphan recovery' }
                if (-not $refused -or (Inventory $stage) -ne $provisioned) { throw 'Orphan recovery changed plan negative failed' }
            } finally { Remove-Item -LiteralPath $wrongPlan -Force }
            # A file-only inventory cannot authorize deletion of an extra empty directory.
            $extra = Join-Path $stage 'unexpected-empty-fixture'
            if (Test-Path -LiteralPath $extra) { throw 'Empty directory fixture collision' }
            New-Item -ItemType Directory -Path $extra | Out-Null
            try {
                Lock-FixtureItem (Get-Item -LiteralPath $extra)
                $refused = $false
                try {
                    & $provision -RemoveOrphaned -ServiceBundle $source -BuildReceipt $ExpectedInventory -ReceiptSha256 $receiptHash -SourceCommit $env:GITHUB_SHA -PlanFile $removePlan -ApprovedDigest $digest -ClientSid $sid -Approval 'REMOVE ORPHANED STATUS PAYLOAD ONLY'
                } catch { $refused = $_.Exception.Message -eq 'Unexpected empty status directory' }
                if (-not $refused -or (FixtureService) -or -not (Test-Path -LiteralPath $extra -PathType Container) -or (Inventory $stage) -ne $provisioned) { throw 'RemoveOrphaned extra directory negative failed' }
                Write-Output 'RemoveOrphaned extra directory refused without mutation PASS'
            } finally { if (Test-Path -LiteralPath $extra -PathType Container) { Remove-Item -LiteralPath $extra } }
            & $provision -RemoveOrphaned -ServiceBundle $source -BuildReceipt $ExpectedInventory -ReceiptSha256 $receiptHash -SourceCommit $env:GITHUB_SHA -PlanFile $removePlan -ApprovedDigest $digest -ClientSid $sid -Approval 'REMOVE ORPHANED STATUS PAYLOAD ONLY'
            if ((FixtureService) -or (Test-Path -LiteralPath $stage) -or (Test-Path -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$name")) { throw 'Orphan recovery cleanup unconfirmed' }
            $stageCreated = $false
            Write-Output 'Orphan recovery: existing service and changed plan refused; exact inactive orphan payload removed PASS'
        } finally { Remove-Item -LiteralPath $removePlan -Force }
    }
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
[ordered]@{status='PASS';source_commit=$env:GITHUB_SHA;service_identity=$bundleName;fixture_sha256=$hash;fixture_payload=(ConvertFrom-Json $provisioned);approved_plan_custody='PASS';unauthorized_plan_acl_refusal='PASS';wrong_approved_digest_refusal='PASS';server='SYSTEM synthetic status only';client='restricted private desktop';authenticated_sessions=3;idle_beyond_30_seconds='PASS';manual_recovery='PASS';idle_cooperative_stop='PASS';scm_registration='PASS';scm_stop='PASS';service_cleanup='PASS';payload_cleanup='PASS';orphan_recovery=$(if ($ProductionIdentity) {'PASS'} else {'NOT RUN'});firewall='NOT RUN';release='BLOCKED'} | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $Evidence
Write-Output "Hosted SCM SYSTEM status-only ${bundleName}: protected approved plan, unauthorized ACL and wrong approved digest refusal, idle beyond 30 seconds, three restricted GUI exchanges including manual recovery, SCM idle stop and service deletion PASS; payload removed; firewall NOT RUN"
