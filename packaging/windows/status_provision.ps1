# Engineering status-only provisioning candidate. No firewall or automatic start.
# Run from independently reviewed, administrator-controlled staging using PowerShell 7.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ServiceBundle,
    [Parameter(Mandatory)][string]$BuildReceipt,
    [Parameter(Mandatory)][string]$ReceiptSha256,
    [Parameter(Mandatory)][string]$SourceCommit,
    [Parameter(Mandatory)][string]$PlanFile,
    [Parameter(Mandatory)][string]$ApprovedDigest,
    [Parameter(Mandatory)][string]$ClientSid,
    [Parameter(Mandatory)][string]$Approval,
    [switch]$RemoveStopped
)
$ErrorActionPreference = 'Stop'
$requiredApproval = if ($RemoveStopped) { 'REMOVE STOPPED STATUS ONLY' } else { 'PROVISION INACTIVE STATUS ONLY' }
if (-not $IsWindows -or $Approval -cne $requiredApproval -or
    $ReceiptSha256 -cnotmatch '^[a-f0-9]{64}$' -or $ApprovedDigest -cnotmatch '^[a-f0-9]{64}$' -or
    $SourceCommit -cnotmatch '^[a-f0-9]{40}$' -or $ClientSid -cnotmatch '^S-1-(5-21|12-1)(-[0-9]{1,10}){4}$') {
    throw 'Explicit status-only provisioning approval required'
}
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not ([Security.Principal.WindowsPrincipal]::new($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Administrator provisioning required'
}
$name = 'NyxSentinelStatus'
$parent = [Environment]::GetFolderPath('ProgramFiles')
$stage = Join-Path $parent 'NyxSentinel'
$created = $false
$registered = $false
function Get-StatusService { Get-CimInstance Win32_Service -Filter "Name='NyxSentinelStatus'" }
function Assert-PlainPath([string]$path) {
    $item = Get-Item -LiteralPath $path -Force
    $current = $item
    while ($null -ne $current) {
        if ($current.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Reparse path refused' }
        $current = if ($current.PSIsContainer) { $current.Parent } else { $current.Directory }
    }
    return $item
}
function Read-BoundedFile([string]$path,[int]$limit) {
    $item = Assert-PlainPath $path
    if ($item.PSIsContainer) { throw 'Expected regular file' }
    $stream = [IO.File]::Open($item.FullName,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try {
        if ($stream.Length -le 0 -or $stream.Length -gt $limit) { throw 'Input size refused' }
        $bytes = [byte[]]::new([int]$stream.Length)
        $stream.ReadExactly($bytes,0,$bytes.Length)
        return ,$bytes
    } finally { $stream.Dispose() }
}
function Lock-StatusItem($item) {
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Reparse object refused' }
    if ($item.PSIsContainer) {
        $acl = [Security.AccessControl.DirectorySecurity]::new()
        $sddl = 'O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'
    } else {
        $acl = [Security.AccessControl.FileSecurity]::new()
        $sddl = 'O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)'
    }
    $acl.SetSecurityDescriptorSddlForm($sddl)
    Set-Acl -LiteralPath $item.FullName -AclObject $acl
    Confirm-StatusItem $item
}
function Confirm-StatusItem($item) {
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Reparse object refused' }
    $actual = Get-Acl -LiteralPath $item.FullName
    $rules = @($actual.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))
    if ($actual.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne 'S-1-5-32-544' -or
        -not $actual.AreAccessRulesProtected -or $rules.Count -ne 2 -or
        @($rules.IdentityReference.Value | Sort-Object -Unique).Count -ne 2 -or
        @($rules | Where-Object { $_.IdentityReference.Value -notin @('S-1-5-18','S-1-5-32-544') -or
            $_.AccessControlType -ne 'Allow' -or $_.FileSystemRights -ne [Security.AccessControl.FileSystemRights]::FullControl }).Count -ne 0) {
        throw 'Status custody refused'
    }
}
function Get-StatusInventory([string]$root) {
    $base = Assert-PlainPath $root
    if (-not $base.PSIsContainer) { throw 'Expected bundle directory' }
    $pending = [Collections.Generic.Stack[IO.DirectoryInfo]]::new()
    $pending.Push($base)
    $files = [Collections.Generic.Dictionary[string,string]]::new([StringComparer]::Ordinal)
    $count = 0
    while ($pending.Count) {
        foreach ($item in (Get-ChildItem -LiteralPath ($pending.Pop().FullName) -Force)) {
            if (++$count -gt 10000 -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Bundle object refused' }
            if ($item.PSIsContainer) { $pending.Push($item); continue }
            $key = [IO.Path]::GetRelativePath($base.FullName,$item.FullName).Replace('\','/')
            $files.Add($key,(Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256).Hash.ToLowerInvariant())
        }
    }
    return ,$files
}
function Confirm-StatusInventory($actual,$expected) {
    if ($actual.Count -ne $expected.Count -or -not $actual.ContainsKey('NyxSentinelStatus.exe') -or
        $actual.ContainsKey('approved-plan.json')) { throw 'Status bundle count or identity mismatch' }
    foreach ($key in $actual.Keys) {
        if (-not $expected.Contains($key) -or $expected[$key] -cnotmatch '^[a-f0-9]{64}$' -or
            $actual[$key] -cne $expected[$key]) { throw 'Status bundle hash mismatch' }
    }
}
# Check all supplied inputs before creating a directory or SCM entry.
$null = Assert-PlainPath $parent
if (-not $RemoveStopped -and ((Test-Path -LiteralPath $stage) -or (Get-StatusService) -or
    (Test-Path -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$name"))) { throw 'Existing status installation refused' }
$source = Assert-PlainPath $ServiceBundle
if (-not $source.PSIsContainer -or $source.Name -cne 'NyxSentinelStatus') { throw 'Exact status bundle required' }
$receiptBytes = Read-BoundedFile $BuildReceipt (4MB)
if ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($receiptBytes)).ToLowerInvariant() -cne $ReceiptSha256) {
    throw 'Independent receipt hash mismatch'
}
$receipt = [Text.Encoding]::UTF8.GetString($receiptBytes) | ConvertFrom-Json -AsHashtable
if ($receipt.mode -cne 'STATUS_ONLY' -or $receipt.source_commit -cne $SourceCommit -or
    $receipt.release -cne 'BLOCKED' -or -not $receipt.files) { throw 'Exact status build receipt required' }
# The administrator must authenticate the script before invoking it. This
# additional check catches an accidentally mixed or altered package before
# either provisioning or removal; it is not a script-signature substitute.
$adminRoot = Assert-PlainPath $PSScriptRoot
$requiredAdmin = @('status_provision.ps1','INSTALL.md','LICENSE')
$adminInventory = Get-StatusInventory $adminRoot.FullName
if ($adminRoot.Name -cne 'status-admin' -or
    -not $receipt.administrator_files -or
    $receipt.administrator_files.Count -ne 3 -or $adminInventory.Count -ne 3) {
    throw 'Exact administrator package required'
}
foreach ($key in $requiredAdmin) {
    if (-not $adminInventory.ContainsKey($key) -or -not $receipt.administrator_files.Contains($key) -or
        $receipt.administrator_files[$key] -cnotmatch '^[a-f0-9]{64}
$inventory = Get-StatusInventory $source.FullName
Confirm-StatusInventory $inventory $receipt.files
if ($RemoveStopped) {
    # Explicit removal of only the exact, stopped, independently pinned installation.
    # No automatic stop, recovery, firewall operation or arbitrary path deletion.
    $exe = Join-Path $stage 'NyxSentinelStatus.exe'
    $binaryPath = '"' + $exe + '" --scm ' + $name + ' ' + $ClientSid + ' ' + $ApprovedDigest
    $cfg = Get-StatusService
    if (-not $cfg -or $cfg.StartName -ne 'LocalSystem' -or $cfg.StartMode -ne 'Manual' -or
        $cfg.ServiceType -ne 'Own Process' -or $cfg.PathName -cne $binaryPath -or
        $cfg.State -ne 'Stopped' -or $cfg.ProcessId -ne 0) { throw 'Exact stopped status service required for removal' }
    $base = Assert-PlainPath $stage
    Confirm-StatusItem $base
    $installed = Get-StatusInventory $stage
    $planHash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($planBytes)).ToLowerInvariant()
    if (-not $installed.ContainsKey('approved-plan.json') -or $installed['approved-plan.json'] -cne $planHash) {
        throw 'Exact approved plan required for removal'
    }
    $null = $installed.Remove('approved-plan.json')
    Confirm-StatusInventory $installed $receipt.files
    # Inventory traversal above refused all reparse objects before recursive enumeration.
    foreach ($item in (Get-ChildItem -LiteralPath $stage -Force -Recurse)) { Confirm-StatusItem $item }
    $cfg = Get-StatusService
    if (-not $cfg -or $cfg.PathName -cne $binaryPath -or $cfg.State -ne 'Stopped' -or $cfg.ProcessId -ne 0) {
        throw 'Status service changed before removal'
    }
    & sc.exe delete $name | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Status service deletion refused' }
    $end = [DateTime]::UtcNow.AddSeconds(10)
    while ((Get-StatusService) -or (Test-Path -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$name")) {
        if ([DateTime]::UtcNow -ge $end) { throw 'Status service deletion unconfirmed; payload retained' }
        Start-Sleep -Milliseconds 100
    }
    Remove-Item -LiteralPath $stage -Recurse -Force
    if (Test-Path -LiteralPath $stage) { throw 'Status payload removal unconfirmed' }
    Write-Output 'REMOVED STOPPED STATUS ONLY; firewall NOT RUN'
    return
}
try {
    New-Item -ItemType Directory -Path $stage | Out-Null
    $created = $true
    Lock-StatusItem (Get-Item -LiteralPath $stage)
    # Copy only admitted inventory entries, never recursively copy a source tree.
    foreach ($key in ($inventory.Keys | Sort-Object)) {
        $from = Assert-PlainPath (Join-Path $source.FullName $key)
        if ($from.PSIsContainer) { throw 'Bundle file replaced' }
        $target = Join-Path $stage $key
        $dir = Split-Path $target -Parent
        if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
        Copy-Item -LiteralPath $from.FullName -Destination $target
    }
    foreach ($item in (Get-ChildItem -LiteralPath $stage -Force -Recurse)) { Lock-StatusItem $item }
    Confirm-StatusInventory (Get-StatusInventory $stage) $receipt.files
    $plan = Join-Path $stage 'approved-plan.json'
    [IO.File]::WriteAllBytes($plan,$planBytes)
    Lock-StatusItem (Get-Item -LiteralPath $plan)
    if ((Get-FileHash -LiteralPath $plan -Algorithm SHA256).Hash -cne [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($planBytes))) {
        throw 'Plan copy mismatch'
    }
    $exe = Join-Path $stage 'NyxSentinelStatus.exe'
    # Validate semantic approval using the exact frozen production decoder, as
    # administrator, before creating any SCM entry. No listener or WFP operation.
    $check = Start-Process -FilePath $exe -ArgumentList @('--check-plan',$name,$ClientSid,$ApprovedDigest) -WorkingDirectory $stage -PassThru
    try {
        if (-not $check.WaitForExit(15000)) {
            $check.Kill()
            if (-not $check.WaitForExit(5000)) { throw 'Provisioning preflight cleanup unconfirmed' }
            throw 'Provisioning plan preflight timed out'
        }
        if ($check.ExitCode -ne 0) { throw 'Provisioning approved plan preflight refused' }
    } finally { $check.Dispose() }
    $binaryPath = '"' + $exe + '" --scm ' + $name + ' ' + $ClientSid + ' ' + $ApprovedDigest
    New-Service -Name $name -BinaryPathName $binaryPath -StartupType Manual | Out-Null
    $registered = $true
    $cfg = Get-StatusService
    if (-not $cfg -or $cfg.StartName -ne 'LocalSystem' -or $cfg.StartMode -ne 'Manual' -or
        $cfg.ServiceType -ne 'Own Process' -or $cfg.PathName -cne $binaryPath -or
        $cfg.State -ne 'Stopped' -or $cfg.ProcessId -ne 0) { throw 'Inactive SCM configuration refused' }
    # The service independently validates plan custody and semantic digest under
    # SYSTEM on explicit SCM start. Provisioning never starts it or opens a pipe.
    Write-Output 'PROVISIONED INACTIVE STATUS ONLY; explicit service start required; firewall NOT RUN'
} catch {
    if ($registered) {
        $cfg = Get-StatusService
        if (-not $cfg -or $cfg.State -ne 'Stopped' -or $cfg.ProcessId -ne 0) { throw 'Provisioning rollback requires administrator inspection' }
        & sc.exe delete $name | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'Provisioning service rollback refused' }
        $end = [DateTime]::UtcNow.AddSeconds(10)
        while ((Get-StatusService) -or (Test-Path -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$name")) {
            if ([DateTime]::UtcNow -ge $end) { throw 'Provisioning service rollback unconfirmed' }
            Start-Sleep -Milliseconds 100
        }
    }
    if ($created) {
        Remove-Item -LiteralPath $stage -Recurse -Force
        if (Test-Path -LiteralPath $stage) { throw 'Provisioning payload rollback unconfirmed' }
    }
    throw
}
 -or
        $adminInventory[$key] -cne $receipt.administrator_files[$key]) {
        throw 'Administrator package hash mismatch'
    }
}
$planBytes = Read-BoundedFile $PlanFile (32MB)
$inventory = Get-StatusInventory $source.FullName
Confirm-StatusInventory $inventory $receipt.files
if ($RemoveStopped) {
    # Explicit removal of only the exact, stopped, independently pinned installation.
    # No automatic stop, recovery, firewall operation or arbitrary path deletion.
    $exe = Join-Path $stage 'NyxSentinelStatus.exe'
    $binaryPath = '"' + $exe + '" --scm ' + $name + ' ' + $ClientSid + ' ' + $ApprovedDigest
    $cfg = Get-StatusService
    if (-not $cfg -or $cfg.StartName -ne 'LocalSystem' -or $cfg.StartMode -ne 'Manual' -or
        $cfg.ServiceType -ne 'Own Process' -or $cfg.PathName -cne $binaryPath -or
        $cfg.State -ne 'Stopped' -or $cfg.ProcessId -ne 0) { throw 'Exact stopped status service required for removal' }
    $base = Assert-PlainPath $stage
    Confirm-StatusItem $base
    $installed = Get-StatusInventory $stage
    $planHash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($planBytes)).ToLowerInvariant()
    if (-not $installed.ContainsKey('approved-plan.json') -or $installed['approved-plan.json'] -cne $planHash) {
        throw 'Exact approved plan required for removal'
    }
    $null = $installed.Remove('approved-plan.json')
    Confirm-StatusInventory $installed $receipt.files
    # Inventory traversal above refused all reparse objects before recursive enumeration.
    foreach ($item in (Get-ChildItem -LiteralPath $stage -Force -Recurse)) { Confirm-StatusItem $item }
    $cfg = Get-StatusService
    if (-not $cfg -or $cfg.PathName -cne $binaryPath -or $cfg.State -ne 'Stopped' -or $cfg.ProcessId -ne 0) {
        throw 'Status service changed before removal'
    }
    & sc.exe delete $name | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Status service deletion refused' }
    $end = [DateTime]::UtcNow.AddSeconds(10)
    while ((Get-StatusService) -or (Test-Path -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$name")) {
        if ([DateTime]::UtcNow -ge $end) { throw 'Status service deletion unconfirmed; payload retained' }
        Start-Sleep -Milliseconds 100
    }
    Remove-Item -LiteralPath $stage -Recurse -Force
    if (Test-Path -LiteralPath $stage) { throw 'Status payload removal unconfirmed' }
    Write-Output 'REMOVED STOPPED STATUS ONLY; firewall NOT RUN'
    return
}
try {
    New-Item -ItemType Directory -Path $stage | Out-Null
    $created = $true
    Lock-StatusItem (Get-Item -LiteralPath $stage)
    # Copy only admitted inventory entries, never recursively copy a source tree.
    foreach ($key in ($inventory.Keys | Sort-Object)) {
        $from = Assert-PlainPath (Join-Path $source.FullName $key)
        if ($from.PSIsContainer) { throw 'Bundle file replaced' }
        $target = Join-Path $stage $key
        $dir = Split-Path $target -Parent
        if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
        Copy-Item -LiteralPath $from.FullName -Destination $target
    }
    foreach ($item in (Get-ChildItem -LiteralPath $stage -Force -Recurse)) { Lock-StatusItem $item }
    Confirm-StatusInventory (Get-StatusInventory $stage) $receipt.files
    $plan = Join-Path $stage 'approved-plan.json'
    [IO.File]::WriteAllBytes($plan,$planBytes)
    Lock-StatusItem (Get-Item -LiteralPath $plan)
    if ((Get-FileHash -LiteralPath $plan -Algorithm SHA256).Hash -cne [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($planBytes))) {
        throw 'Plan copy mismatch'
    }
    $exe = Join-Path $stage 'NyxSentinelStatus.exe'
    # Validate semantic approval using the exact frozen production decoder, as
    # administrator, before creating any SCM entry. No listener or WFP operation.
    $check = Start-Process -FilePath $exe -ArgumentList @('--check-plan',$name,$ClientSid,$ApprovedDigest) -WorkingDirectory $stage -PassThru
    try {
        if (-not $check.WaitForExit(15000)) {
            $check.Kill()
            if (-not $check.WaitForExit(5000)) { throw 'Provisioning preflight cleanup unconfirmed' }
            throw 'Provisioning plan preflight timed out'
        }
        if ($check.ExitCode -ne 0) { throw 'Provisioning approved plan preflight refused' }
    } finally { $check.Dispose() }
    $binaryPath = '"' + $exe + '" --scm ' + $name + ' ' + $ClientSid + ' ' + $ApprovedDigest
    New-Service -Name $name -BinaryPathName $binaryPath -StartupType Manual | Out-Null
    $registered = $true
    $cfg = Get-StatusService
    if (-not $cfg -or $cfg.StartName -ne 'LocalSystem' -or $cfg.StartMode -ne 'Manual' -or
        $cfg.ServiceType -ne 'Own Process' -or $cfg.PathName -cne $binaryPath -or
        $cfg.State -ne 'Stopped' -or $cfg.ProcessId -ne 0) { throw 'Inactive SCM configuration refused' }
    # The service independently validates plan custody and semantic digest under
    # SYSTEM on explicit SCM start. Provisioning never starts it or opens a pipe.
    Write-Output 'PROVISIONED INACTIVE STATUS ONLY; explicit service start required; firewall NOT RUN'
} catch {
    if ($registered) {
        $cfg = Get-StatusService
        if (-not $cfg -or $cfg.State -ne 'Stopped' -or $cfg.ProcessId -ne 0) { throw 'Provisioning rollback requires administrator inspection' }
        & sc.exe delete $name | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'Provisioning service rollback refused' }
        $end = [DateTime]::UtcNow.AddSeconds(10)
        while ((Get-StatusService) -or (Test-Path -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$name")) {
            if ([DateTime]::UtcNow -ge $end) { throw 'Provisioning service rollback unconfirmed' }
            Start-Sleep -Milliseconds 100
        }
    }
    if ($created) {
        Remove-Item -LiteralPath $stage -Recurse -Force
        if (Test-Path -LiteralPath $stage) { throw 'Provisioning payload rollback unconfirmed' }
    }
    throw
}
