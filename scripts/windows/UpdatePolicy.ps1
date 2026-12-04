# Pure policy helpers shared by Packer's update filter and the final audit.
# LastDeploymentChangeTime is the LAST published date, not the original release.
function Get-MoxpackUpdateDisposition($Update, [string]$ProfileId, $Manifest) {
    $upgrades = @($Update.Categories | Where-Object { $_.Name -eq 'Upgrades' -or $_.CategoryID -eq '3689bdc8-b205-4af4-8d4a-a63924c5e9d5' })
    if ($upgrades.Count -ne 0) { return @{action='exclude'; reason='operating_system_upgrade_not_current_release_patch'} }
    if ($ProfileId -notin @('server2008r2','server2012r2')) { return @{action='include'; reason='applicable_software_update'} }
    $publicKbs = if ($ProfileId -eq 'server2012r2') { @('KB2919355','KB5030329','KB5031419') } else { @() }
    $lastPublicMonth = if ($ProfileId -eq 'server2008r2') { '2020-01' } else { '2023-10' }
    $publicCutoff = if ($ProfileId -eq 'server2008r2') { '2020-01-15T00:00:00Z' } else { '2023-10-11T00:00:00Z' }
    if ($Manifest) {
        $publicKbs += @($Manifest.required_kbs)
        $publicKbs += @($Manifest.public_exception_kbs)
        $publicKbs += @($Manifest.packages | ForEach-Object { $_.kb })
    }
    foreach ($number in @($Update.KBArticleIDs)) {
        $kb = 'KB' + ([string]$number -replace '^KB','')
        if ($kb -in $publicKbs) { return @{action='include'; reason='explicit_public_package'} }
    }
    if ($Update.Title -match '(?i)Extended Security Updates|\bESU\b') { return @{action='exclude'; reason='extended_security_update_entitlement'} }
    # These independently serviced tools/definitions do not enroll Windows in ESU,
    # including updates whose titles happen to start with a recent release month.
    if ($Update.Title -match '(?i)Security Intelligence|Definition Update|Malicious Software Removal Tool') {
        return @{action='include'; reason='independently_serviced_public_tool_or_definitions'}
    }
    if ($Update.Title -match '^(20\d{2})-(0[1-9]|1[0-2])\b') {
        $releaseMonth = '{0}-{1}' -f $Matches[1],$Matches[2]
        if ($releaseMonth -le $lastPublicMonth) { return @{action='include'; reason='ordinary_public_release_month'} }
        return @{action='exclude'; reason='release_month_after_ordinary_public_support'}
    }
    if ($Update.LastDeploymentChangeTime.ToUniversalTime() -lt [DateTime]::Parse($publicCutoff).ToUniversalTime()) {
        return @{action='include'; reason='published_before_end_of_public_support'}
    }
    # A republished undated KB needs a source-backed allowlist entry. Do not turn
    # ambiguity into a false "fully patched" result or attempt an unknown ESU.
    return @{action='review'; reason='undated_post_eos_public_applicability_requires_review'}
}

function Test-MoxpackUpdateIncluded($Update, [string]$ProfileId, [string]$ManifestPath) {
    $manifest = $null
    if ($ManifestPath) { $manifest = Get-Content -LiteralPath $ManifestPath -Raw | ConvertFrom-Json }
    $decision = Get-MoxpackUpdateDisposition $Update $ProfileId $manifest
    if ($decision.action -eq 'review') {
        throw ('Public patch applicability must be reviewed for: ' + $Update.Title + '. Add a verified KB to public_exception_kbs in the patch manifest.')
    }
    return ($decision.action -eq 'include')
}
