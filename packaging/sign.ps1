param(
    [Parameter(Mandatory)]
    [string] $Path,

    [ValidateSet('Release', 'Snapshot', 'Unsigned')]
    [string] $Mode = 'Release'
)

if ($Mode -ne 'Release') {
    return
}

$ErrorActionPreference = 'Stop'
if (-not (& "$PSScriptRoot/check-signing-configuration.ps1")) {
    throw 'Azure Artifact Signing requires all six signing settings in Release mode.'
}
$binary = (Resolve-Path -LiteralPath $Path).ProviderPath

Import-Module ArtifactSigning
$signing = @{
    Endpoint = $env:AZURE_SIGNING_ENDPOINT
    CodeSigningAccountName = $env:AZURE_SIGNING_ACCOUNT
    CertificateProfileName = $env:AZURE_SIGNING_PROFILE
    Files = $binary
    FileDigest = 'SHA256'
    TimestampRfc3161 = 'http://timestamp.acs.microsoft.com'
    TimestampDigest = 'SHA256'
}
Invoke-ArtifactSigning @signing

& "$PSScriptRoot/verify-authenticode.ps1" -Path $binary
