param(
    [Parameter(Mandatory)][string]$Fixture,
    [Parameter(Mandatory)][string]$Observed
)
$ErrorActionPreference = 'Stop'
if ($env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or
    $env:GITHUB_REPOSITORY -cne 'dietrichailabs-oss/Nyx-Sentinel' -or
    $env:GITHUB_REF -cne 'refs/heads/engineering/windows-address-set-probe') {
    throw 'Dedicated hosted probe only'
}
$cases = @( (Get-Content -LiteralPath $Fixture -Raw | ConvertFrom-Json).buckets )
if ($cases.Count -lt 1 -or $cases.Count -gt 4096 -or (Test-Path -LiteralPath $Observed)) {
    throw 'Unexpected detached fixture or destination'
}
$observedCases = [System.Collections.Generic.List[object]]::new()
foreach ($case in $cases) {
    $text = $case.remote
    if ($case.family -cnotin @(4,6) -or $case.direction -cnotin @('in','out') -or
        $text -cnotmatch '^[0-9A-Fa-f.:,-]{1,8192}$' -or $text.Split(',').Count -gt 256) {
        throw 'Detached address set refused before COM construction'
    }
    # Create a standalone rule object. No policy object or rule collection is opened.
    $rule = New-Object -ComObject HNetCfg.FWRule
    try {
        $direction = if ($case.direction -ceq 'in') { 1 } else { 2 }
        $rule.Enabled = $false
        $rule.Direction = $direction
        $rule.Action = 0  # Block
        $rule.RemoteAddresses = $text
        if ($rule.Enabled -or $rule.Action -ne 0 -or $rule.Direction -ne $direction) {
            throw 'Unexpected detached rule properties'
        }
        $observedCases.Add(@{family=$case.family; direction=$case.direction; remote=$rule.RemoteAddresses})
    } catch {
        throw "Detached Windows rule rejected case $($observedCases.Count + 1). No policy was installed."
    } finally {
        [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($rule)
    }
}
ConvertTo-Json -InputObject @($observedCases.ToArray()) -Depth 4 -Compress |
    Set-Content -LiteralPath $Observed -Encoding utf8 -NoNewline
