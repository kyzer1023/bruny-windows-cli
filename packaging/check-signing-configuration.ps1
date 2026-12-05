$settings = @(
    'AZURE_TENANT_ID'
    'AZURE_CLIENT_ID'
    'AZURE_CLIENT_SECRET'
    'AZURE_SIGNING_ENDPOINT'
    'AZURE_SIGNING_ACCOUNT'
    'AZURE_SIGNING_PROFILE'
)
$missing = @($settings | Where-Object { [string]::IsNullOrWhiteSpace([Environment]::GetEnvironmentVariable($_)) })

if ($missing.Count -notin 0, $settings.Count) {
    throw "Azure Artifact Signing requires all six signing settings. Missing: $($missing -join ', ')."
}

$missing.Count -eq 0
