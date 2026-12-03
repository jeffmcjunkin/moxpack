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
Write-Output ('Passed two supported publisher cases and {0} rejection cases.' -f $cases.Count)
