# Exercise the catalog trust policy without touching a certificate store or VM.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$root = Split-Path -Parent $PSScriptRoot
$tokens = $null
$errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'windows/seed/Bootstrap.ps1'), [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw ($errors -join '; ') }
$policy = $ast.Find({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Get-MoxpackVerifiedDriverSigner' }, $true)
. ([scriptblock]::Create($policy.Extent.Text))
function Signature([string]$Status='Valid', [string]$Publisher='Red Hat, Inc.', [bool]$IsCA=$false) {
    $certificate = [pscustomobject]@{
        Publisher=$Publisher; Thumbprint='AABBCC';
        Extensions=@([pscustomobject]@{Oid=[pscustomobject]@{Value='2.5.29.19'};CertificateAuthority=$IsCA})
    }
    $certificate | Add-Member ScriptMethod GetNameInfo { param($Kind,$Issuer) return $this.Publisher }
    return [pscustomobject]@{Status=$Status;SignerCertificate=$certificate}
}
$redhat = Signature
$result = Get-MoxpackVerifiedDriverSigner $redhat
if (-not $result.requires_explicit_trust -or $result.certificate -ne $redhat.SignerCertificate) { throw 'Expected only the verified Red Hat leaf to be selected' }
$microsoft = Get-MoxpackVerifiedDriverSigner (Signature 'Valid' 'Microsoft Windows Hardware Compatibility Publisher')
if ($microsoft.requires_explicit_trust) { throw 'Microsoft WHQL publisher should use existing Windows trust' }
$cases = @($null, [pscustomobject]@{Status='Valid';SignerCertificate=$null}, (Signature 'Valid' 'Unrelated Publisher'), (Signature 'Valid' 'Red Hat, Inc.' $true))
foreach ($status in @('UnknownError','NotSigned','HashMismatch','NotTrusted','NotSupportedFileFormat','Incompatible')) { $cases += Signature $status }
foreach ($case in $cases) {
    $failed = $false
    try { Get-MoxpackVerifiedDriverSigner $case | Out-Null } catch { $failed = $true }
    if (-not $failed) { throw 'Unverified, unexpected or CA signing certificate was accepted' }
}
$legacyEvidence = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'fixtures/server2008r2-virtio-catalogs.json') -Raw | ConvertFrom-Json
$legacyCatalogs = @($legacyEvidence.catalogs | ForEach-Object { $_.sha256 })
foreach ($catalog in $legacyEvidence.catalogs) {
    $legacy = Signature 'Valid' $catalog.publisher
    $result = Get-MoxpackVerifiedDriverSigner $legacy -ProfileId server2008r2 -CatalogSha256 $catalog.sha256
    if (-not $result.requires_explicit_trust -or $result.certificate -ne $legacy.SignerCertificate -or $result.publisher -ne 'Red Hat, Inc') {
        throw 'The exact verified legacy catalog must retain its publisher and select only its signing leaf'
    }
}
$legacyRejections = @(
    @{profile='server2008r2'; hash=''; signature=(Signature 'Valid' 'Red Hat, Inc')},
    @{profile='server2008r2'; hash=('f' * 64); signature=(Signature 'Valid' 'Red Hat, Inc')},
    @{profile='server2008r2'; hash=$legacyCatalogs[0]; signature=(Signature 'NotTrusted' 'Red Hat, Inc')},
    @{profile='server2008r2'; hash=$legacyCatalogs[0]; signature=(Signature 'HashMismatch' 'Red Hat, Inc')},
    @{profile='server2008r2'; hash=$legacyCatalogs[0]; signature=(Signature 'Valid' 'Red Hat, Inc' $true)},
    @{profile='server2008r2'; hash=$legacyCatalogs[0]; signature=(Signature 'Valid' 'Unrelated Publisher')}
)
foreach ($profile in @('', 'server2012r2', 'server2016', 'server2019', 'server2022', 'server2025', 'windows11', 'windows11-insider', 'server2003r2')) {
    $legacyRejections += @{profile=$profile; hash=$legacyCatalogs[0]; signature=(Signature 'Valid' 'Red Hat, Inc')}
}
foreach ($case in $legacyRejections) {
    $failed = $false
    try { Get-MoxpackVerifiedDriverSigner $case.signature -ProfileId $case.profile -CatalogSha256 $case.hash | Out-Null } catch { $failed = $true }
    if (-not $failed) { throw 'An unpinned legacy publisher alias or invalid signing certificate was accepted' }
}
Write-Output ('Passed modern and exact legacy publisher cases plus {0} rejection cases.' -f ($cases.Count + $legacyRejections.Count))
