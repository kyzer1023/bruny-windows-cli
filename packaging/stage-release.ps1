param(
    [Parameter(Mandatory)]
    [ValidatePattern('\Av[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?\z')]
    [string] $Tag,

    [Parameter(Mandatory)]
    [ValidatePattern('\A[0-9A-Za-z-]+/[0-9A-Za-z_.-]+\z')]
    [string] $Repository
)

$ErrorActionPreference = 'Stop'
$metadata = Get-Content -LiteralPath 'dist/metadata.json' -Raw | ConvertFrom-Json
if ("v$($metadata.version)" -cne $Tag) {
    throw "Expected artifacts built for $Tag. GoReleaser reports v$($metadata.version)."
}
$artifacts = Get-Content -LiteralPath 'dist/artifacts.json' -Raw | ConvertFrom-Json
$checksums = Get-Content -LiteralPath 'dist/SHA256SUMS'
$null = New-Item -ItemType Directory -Force -Path 'dist/release', 'dist/manifests/scoop', 'dist/manifests/winget'

$values = @{
    VERSION = $Tag.Substring(1)
    REPOSITORY = $Repository
    RELEASE_URL = "https://github.com/$Repository/releases/download/$([uri]::EscapeDataString($Tag))"
}
foreach ($arch in 'amd64', 'arm64') {
    foreach ($extension in 'exe', 'zip') {
        $name = "bruny-windows-$arch.$extension"
        $entry = @($artifacts | Where-Object { $_.name -ceq $name })
        if ($entry.Count -ne 1) {
            throw "Expected one GoReleaser artifact named $name. Found $($entry.Count)."
        }
        $hash = (Get-FileHash -LiteralPath $entry[0].path -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($checksums -cnotcontains "$hash  $name") {
            throw "SHA256SUMS is missing the expected checksum for $name."
        }
        Copy-Item -LiteralPath $entry[0].path -Destination "dist/release/$name"
        if ($extension -eq 'zip') {
            $values[$arch.ToUpperInvariant() + '_SHA256'] = $hash
        }
    }
}

$installer = if ($env:BRUNY_SIGN_RELEASE -ceq 'true') { 'installer/install.ps1' } else { 'install.ps1' }
Copy-Item -LiteralPath 'dist/SHA256SUMS', $installer -Destination 'dist/release'
[IO.File]::WriteAllText((Join-Path $PWD 'dist/release/VERSION'), "$Tag`n")

foreach ($manager in 'scoop', 'winget') {
    foreach ($file in Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot $manager) -File) {
        $content = Get-Content -LiteralPath $file.FullName -Raw
        foreach ($name in $values.Keys) {
            $content = $content.Replace("{{$name}}", $values[$name])
        }
        [IO.File]::WriteAllText((Join-Path $PWD "dist/manifests/$manager/$($file.Name)"), $content)
    }
}
