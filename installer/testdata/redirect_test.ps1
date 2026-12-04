param([string] $ExpectedPSVersion)

$ErrorActionPreference = 'Stop'
$actualPSVersion = $PSVersionTable.PSVersion.ToString()
if ($ExpectedPSVersion -and -not $actualPSVersion.StartsWith("$ExpectedPSVersion.")) {
    throw "Expected PowerShell $ExpectedPSVersion, found $actualPSVersion."
}

# Load the production fetch loop to run it with a mock HTTP handler.
$installer = Join-Path $PSScriptRoot '../install.ps1'
$tokens = $null
$errors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile($installer, [ref] $tokens, [ref] $errors)
if ($errors.Count) {
    throw ($errors | Out-String)
}
foreach ($name in 'Assert-BrunyDownloadUri', 'Test-BrunyGitHubReleaseBase', 'Save-BrunyReleaseAsset') {
    $definition = $ast.Find({
        param($node)
        $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq $name
    }, $true)
    if ($null -eq $definition) {
        throw "Missing installer function $name."
    }
    . ([scriptblock]::Create($definition.Extent.Text))
}

Add-Type -AssemblyName System.Net.Http
$handler = @'
using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;

public sealed class ReleaseRedirectHandler : HttpMessageHandler {
    private readonly string[] redirects;
    public readonly List<Uri> Requested = new List<Uri>();

    public ReleaseRedirectHandler(string[] redirects) {
        this.redirects = redirects;
    }

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) {
        int hop = Requested.Count;
        Requested.Add(request.RequestUri);
        var response = new HttpResponseMessage(HttpStatusCode.OK);
        if (hop < redirects.Length) {
            response.StatusCode = HttpStatusCode.Found;
            response.Headers.Location = new Uri(redirects[hop], UriKind.RelativeOrAbsolute);
        } else {
            response.Content = new StringContent("fixture");
        }
        return Task.FromResult(response);
    }
}
'@
if ($PSVersionTable.PSEdition -eq 'Desktop') {
    Add-Type -TypeDefinition $handler -ReferencedAssemblies System.Net.Http
} else {
    Add-Type -TypeDefinition $handler
}

function Assert-Redirect([string] $Base, [string[]] $Locations, [bool] $Allowed) {
    $handler = [ReleaseRedirectHandler]::new($Locations)
    $client = [System.Net.Http.HttpClient]::new($handler)
    $destination = [IO.MemoryStream]::new()
    try {
        $failure = $null
        try {
            $result = Save-BrunyReleaseAsset $client ([Uri]::new($Base)) 'VERSION' $destination 1024
        } catch {
            $failure = $_
        }
        $expectedRequests = $Locations.Length
        if ($Allowed) {
            $expectedRequests++
            if ($failure -or $result -ne $handler.Requested[$handler.Requested.Count - 1] -or
                [Text.Encoding]::ASCII.GetString($destination.ToArray()) -cne 'fixture') {
                throw "Download from '$Base' via '$Locations' should succeed. Found '$failure'. $($failure.ScriptStackTrace)"
            }
        } elseif ($failure.Exception.Message -notmatch 'outside the configured release origin') {
            throw "Download from '$Base' via '$Locations' should reject the redirect. Found '$failure'."
        }
        if ($handler.Requested.Count -ne $expectedRequests) {
            throw "Download from '$Base' via '$Locations' should make $expectedRequests requests. Made: $($handler.Requested -join ', ')."
        }
    } finally {
        $destination.Dispose()
        $client.Dispose()
    }
}

$github = 'https://github.com/owner/repo'
$latest = "$github/releases/latest/download"
$tagged = "$github/releases/download"
$raw = "$github/raw/main"
$objects = 'https://objects.githubusercontent.com/VERSION'
$releaseAssets = 'https://release-assets.githubusercontent.com:443/VERSION'
Assert-Redirect $latest @($objects, $releaseAssets, "$latest/VERSION") $true
Assert-Redirect 'https://GITHUB.COM:0443/owner/repo/releases/latest/download/' @($releaseAssets) $true
Assert-Redirect "$tagged/v1.2.3-rc.1+build" @($objects) $true
Assert-Redirect "$tagged/v1/" @($objects) $true

Assert-Redirect $raw @('/owner/repo/raw/stable/VERSION') $true
Assert-Redirect $raw @($objects) $false
Assert-Redirect $raw @("$latest/VERSION", $objects) $false
foreach ($base in @(
    "$latest//",
    "$latest/extra",
    "$github/Releases/latest/download",
    "$tagged/",
    "$tagged/..",
    "$tagged/v1%2fbranch",
    "$tagged/v1%5Cbranch",
    "$tagged/v1%252fbranch",
    "$github/%72eleases/latest/download",
    'https://github.com/owner//releases/latest/download',
    'https://github.com/owner/./releases/latest/download',
    'https://github.com/owner/%2e/releases/latest/download',
    'https://github.com/owner/discard/../repo/releases/latest/download',
    'https://github.com/owner/discard/%2e%2E/repo/releases/latest/download',
    'https://github.com/owner\repo/releases/latest/download',
    'https://github.com:/owner/repo/releases/latest/download',
    'https://github.com:444/owner/repo/releases/latest/download',
    'https://mirror.example/cli'
)) {
    Assert-Redirect $base @($objects) $false
}

Assert-Redirect 'https://mirror.example/cli' @('https://MIRROR.example:443/VERSION') $true
Assert-Redirect 'http://localhost:80/cli' @('http://LOCALHOST/VERSION') $true
Assert-Redirect 'http://localhost:443/cli' @('https://localhost/VERSION') $false
Assert-Redirect $latest @('https://objects.githubusercontent.com:444/VERSION') $false
Assert-Redirect $latest @('https://objects.githubusercontent.com.example/VERSION') $false
Assert-Redirect $latest @($objects, 'https://other.example/VERSION') $false
Write-Host "PowerShell $actualPSVersion release redirect policy passed."
