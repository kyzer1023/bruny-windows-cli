param(
    [Parameter(Mandatory)]
    [string] $Path,

    [ValidateSet('Release', 'Snapshot')]
    [string] $Mode = 'Release'
)

if ($Mode -eq 'Snapshot') {
    return
}

$ErrorActionPreference = 'Stop'
& "$PSScriptRoot/check-signing-configuration.ps1"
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
