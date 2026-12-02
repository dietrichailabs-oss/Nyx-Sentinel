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
$taskRegistered = $false
$stageCreated = $false
$phase = 'stage'
$passed = $false
$serverCategory = 'NOT_OBSERVED'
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
    if ((Test-Path -LiteralPath $stage) -or (Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue)) { throw 'Fixture collision' }
    $before = Inventory $source
    New-Item -ItemType Directory -Path $stage | Out-Null
    $stageCreated = $true
    Lock-FixtureItem (Get-Item -LiteralPath $stage)
    foreach ($item in (Get-ChildItem -LiteralPath $source -Force)) { Copy-Item -LiteralPath $item.FullName -Destination $stage -Recurse }
    foreach ($item in (Get-ChildItem -LiteralPath $stage -Force -Recurse)) { Lock-FixtureItem $item }
    if ((Inventory $stage) -ne $before) { throw 'Fixture hash mismatch' }
    $exe = Join-Path $stage 'NyxSentinelStatusFixture.exe'
    $hash = (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash
    $phase = 'task'
    # Manual one-shot task, no trigger, fixed protected executable, synthetic plan,
    # no elevation of the desktop and no changes to any firewall.
    $action = New-ScheduledTaskAction -Execute $exe -Argument $sid -WorkingDirectory $stage
    $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 2) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    Register-ScheduledTask -TaskName $name -Action $action -Principal $principal -Settings $settings | Out-Null
    $taskRegistered = $true
    Start-ScheduledTask -TaskName $name
    $phase = 'restricted_client'
    & "$PSScriptRoot\windows_desktop_smoke.ps1" -Exe $DesktopExe -Scratch $Scratch -Evidence $ClientEvidence -NativeStatus
    & "$PSScriptRoot\windows_desktop_smoke.ps1" -Exe $DesktopExe -Scratch "$Scratch-repeat" -Evidence "$ClientEvidence.repeat.json" -NativeStatus
    $phase = 'server_exit'
    $end = [DateTime]::UtcNow.AddSeconds(10)
    do {
        $state = (Get-ScheduledTask -TaskName $name).State
        if ($state -ne 'Running' -and $state -ne 'Queued') { break }
        Start-Sleep -Milliseconds 100
    } while ([DateTime]::UtcNow -lt $end)
    if ($state -ne 'Ready' -or (Get-ScheduledTaskInfo -TaskName $name).LastTaskResult -ne 0) { throw 'Fixture server completion refused' }
    if ((Inventory $stage) -ne $before) { throw 'Fixture payload changed' }
    $passed = $true
} finally {
    # Never leave a registered task or privileged fixture on a runner.
    if ($taskRegistered) {
        # Sample only a completed task before stopping it; never print arbitrary
        # exit values, command lines, account identifiers or paths.
        if ((Get-ScheduledTask -TaskName $name).State -eq 'Ready') {
            $code = (Get-ScheduledTaskInfo -TaskName $name).LastTaskResult
            $serverCategory = switch ($code) {
                0 {'PASS'} 2 {'FixtureGuard'} 10 {'IdentityRefused'} 11 {'PlanRefused'}
                12 {'AdmissionError'} 13 {'TimeoutError'} 14 {'PermissionError'}
                15 {'OSError'} 16 {'UnexpectedError'} default {'OtherExit'}
            }
        } else { $serverCategory = 'NOT_COMPLETED' }
        if ((Get-ScheduledTask -TaskName $name).State -in @('Running','Queued')) {
            Stop-ScheduledTask -TaskName $name
            $end = [DateTime]::UtcNow.AddSeconds(10)
            while ((Get-ScheduledTask -TaskName $name).State -in @('Running','Queued')) {
                if ([DateTime]::UtcNow -ge $end) { throw 'Fixture process cleanup unconfirmed' }
                Start-Sleep -Milliseconds 100
            }
        }
        Unregister-ScheduledTask -TaskName $name -Confirm:$false
        if (Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue) { throw 'Fixture task cleanup unconfirmed' }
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
[ordered]@{status='PASS';source_commit=$env:GITHUB_SHA;fixture_sha256=$hash;fixture_payload=(ConvertFrom-Json $before);server='SYSTEM synthetic status only';client='restricted private desktop';authenticated_sessions=2;idle_cooperative_stop='PASS';task_cleanup='PASS';payload_cleanup='PASS';firewall='NOT RUN';release='BLOCKED'} | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $Evidence
Write-Output 'Hosted SYSTEM status-only fixture: two restricted GUI exchanges and idle cooperative stop PASS; task and payload removed; firewall NOT RUN'
