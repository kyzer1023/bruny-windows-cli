param(
    [Parameter(Mandatory)]
    [ValidatePattern('\Av[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?\z')]
    [string] $Tag,

    [Parameter(Mandatory)]
    [ValidatePattern('\A[0-9A-Za-z-]+/[0-9A-Za-z_.-]+\z')]
    [string] $Repository,

    [Parameter(Mandatory)]
    [ValidatePattern('\A[0-9a-f]{40}\z')]
    [string] $EventSha
)

$ErrorActionPreference = 'Stop'
$apiRoot = "https://api.github.com/repos/$Repository"
$escapedTag = [uri]::EscapeDataString($Tag)

function Confirm-TagProtection {
    $approvedScopes = @('refs/tags/v*', 'refs/tags/*', 'refs/tags/**', "refs/tags/$Tag", '~ALL')
    $protectedOperations = @()
    $pages = Invoke-RestMethod @rulesApi "$apiRoot/rulesets?includes_parents=false&targets=tag&per_page=100" -FollowRelLink
    foreach ($page in $pages) {
        foreach ($summary in $page) {
            if ($summary.id -cnotmatch '\A[1-9][0-9]*\z') { throw 'GitHub returned an invalid tag ruleset ID.' }

            $ruleSet = Invoke-RestMethod @rulesApi "$apiRoot/rulesets/$($summary.id)?includes_parents=false"
            $refNames = $ruleSet.conditions.ref_name
            if ($ruleSet.id -ne $summary.id -or $ruleSet.target -cne 'tag' -or $ruleSet.enforcement -cne 'active' -or
                $ruleSet.source_type -cne 'Repository' -or $ruleSet.source -ne $Repository -or
                $ruleSet.bypass_actors -isnot [array] -or $ruleSet.bypass_actors.Count -ne 0 -or
                $refNames.include -isnot [array] -or $refNames.exclude -isnot [array] -or $refNames.exclude.Count -ne 0) {
                continue
            }
            if (-not ($refNames.include | Where-Object { $approvedScopes -ccontains $_ })) { continue }

            foreach ($rule in $ruleSet.rules) {
                if ($rule.type -ceq 'deletion' -or ($rule.type -ceq 'update' -and
                    ($null -eq $rule.parameters -or ($rule.parameters.update_allows_fetch_and_merge -is [bool] -and
                    -not $rule.parameters.update_allows_fetch_and_merge)))) {
                    $protectedOperations += $rule.type
                }
            }
        }
    }
    if ($protectedOperations -cnotcontains 'update' -or $protectedOperations -cnotcontains 'deletion') {
        Write-Warning "Tag protection for $Tag could not be confirmed. Active repository rulesets must restrict updates and deletions with no exclusions or bypass actors."
    }
}

function Assert-ReleaseTarget {
    $metadata = Get-Content -LiteralPath 'dist/metadata.json' -Raw | ConvertFrom-Json
    if ($metadata.commit -cne $commit -or $metadata.tag -cne $Tag -or "v$($metadata.version)" -cne $Tag) {
        throw "Expected a release for $Tag built from tested commit $commit."
    }
    if ($rulesApi) {
        try {
            Confirm-TagProtection
        } catch {
            Write-Warning "Tag protection for $Tag could not be checked through the GitHub rulesets API. Check the rulesets credential and configuration."
        }
    }
    try {
        $remote = Invoke-RestMethod @releaseApi "$apiRoot/commits/tags/$escapedTag"
    } catch {
        throw "Remote tag $Tag could not be resolved. $($_.Exception.Message)"
    }
    if ($remote.sha -cne $commit) {
        throw "Remote tag $Tag must still point to tested commit $commit."
    }
}

if ([string]::IsNullOrWhiteSpace($env:GH_TOKEN)) {
    throw 'GH_TOKEN must have Contents write permission for release publication.'
}
$releaseApi = @{
    Authentication = 'Bearer'
    Token = ConvertTo-SecureString $env:GH_TOKEN -AsPlainText -Force
    MaximumRedirection = 0
    Headers = @{ Accept = 'application/vnd.github+json'; 'X-GitHub-Api-Version' = '2022-11-28' }
}
$rulesApi = $null
if ([string]::IsNullOrWhiteSpace($env:BRUNY_RELEASE_RULESETS_TOKEN)) {
    Write-Warning "Tag protection for $Tag was not checked because BRUNY_RELEASE_RULESETS_TOKEN is unset."
} else {
    $rulesApi = $releaseApi.Clone()
    $rulesApi.Token = ConvertTo-SecureString $env:BRUNY_RELEASE_RULESETS_TOKEN -AsPlainText -Force
}

$eventRef = "$EventSha^{commit}"
$commit = git rev-parse --verify $eventRef
if ($LASTEXITCODE -ne 0 -or $commit -cnotmatch '\A[0-9a-f]{40}\z') {
    throw "Could not resolve event commit $EventSha."
}

$binaries = @('dist/release/bruny-windows-amd64.exe', 'dist/release/bruny-windows-arm64.exe')
$assets = $binaries + @(
    'dist/release/bruny-windows-amd64.zip'
    'dist/release/bruny-windows-arm64.zip'
    'dist/release/SHA256SUMS'
    'dist/release/VERSION'
    'dist/release/install.ps1'
)
$draftBody = @{
    tag_name = $Tag
    target_commitish = $commit
    draft = $true
    prerelease = ($Tag -split '\+', 2)[0].Contains('-')
    generate_release_notes = $true
}

if ($env:BRUNY_SIGN_RELEASE -ceq 'true') {
    & "$PSScriptRoot/verify-authenticode.ps1" -Path $binaries
} else {
    $draftBody.body = "Unsigned build: Windows SmartScreen may warn on manual downloads`n`n"
}
$draftBody = $draftBody | ConvertTo-Json -Compress
$pages = Invoke-RestMethod @releaseApi "$apiRoot/releases?per_page=100" -FollowRelLink
foreach ($page in $pages) {
    foreach ($release in $page) {
        if ($release.tag_name -ceq $Tag) {
            throw "A release already exists for $Tag (ID $($release.id)). Check the existing release before rerunning."
        }
    }
}

Assert-ReleaseTarget
$draft = Invoke-RestMethod @releaseApi "$apiRoot/releases" -Method Post -ContentType 'application/json' -Body $draftBody
if ($draft.id -cnotmatch '\A[1-9][0-9]*\z' -or $draft.draft -isnot [bool] -or -not $draft.draft -or
    $draft.tag_name -cne $Tag) {
    throw "GitHub did not return a draft release for $Tag."
}
$draftId = $draft.id
$uploadedIds = foreach ($path in $assets) {
    $asset = Get-Item -LiteralPath $path
    $name = [uri]::EscapeDataString($asset.Name)
    $uploaded = Invoke-RestMethod @releaseApi "https://uploads.github.com/repos/$Repository/releases/$draftId/assets?name=$name" `
        -Method Post -ContentType 'application/octet-stream' -InFile $asset.FullName
    if ($uploaded.id -cnotmatch '\A[1-9][0-9]*\z' -or $uploaded.name -cne $asset.Name -or
        $uploaded.state -cne 'uploaded' -or $uploaded.size -ne $asset.Length) {
        throw "GitHub did not confirm upload of $($asset.Name) to draft $draftId."
    }
    $uploaded.id
}

Assert-ReleaseTarget
$draft = Invoke-RestMethod @releaseApi "$apiRoot/releases/$draftId"
if ($draft.id -ne $draftId -or $draft.draft -isnot [bool] -or -not $draft.draft -or
    $draft.tag_name -cne $Tag -or
    $draft.assets.Count -ne $assets.Count -or @($draft.assets | Where-Object {
        $_.state -cne 'uploaded' -or $uploadedIds -notcontains $_.id
    }).Count -ne 0) {
    throw "Draft release $draftId or its uploaded assets changed before publication."
}
Assert-ReleaseTarget
$published = Invoke-RestMethod @releaseApi "$apiRoot/releases/$draftId" -Method Patch -ContentType 'application/json' -Body '{"draft":false}'
if ($published.id -ne $draftId -or $published.tag_name -cne $Tag -or $published.draft -isnot [bool] -or $published.draft) {
    throw "GitHub did not confirm publication of release $draftId for $Tag."
}
