$ErrorActionPreference = 'Stop'
$packaging = Split-Path -Parent $PSScriptRoot
$repo = Split-Path -Parent $packaging
$settings = @(
    'AZURE_TENANT_ID', 'AZURE_CLIENT_ID', 'AZURE_CLIENT_SECRET',
    'AZURE_SIGNING_ENDPOINT', 'AZURE_SIGNING_ACCOUNT', 'AZURE_SIGNING_PROFILE'
)

function Assert-Blocked([scriptblock] $Action, [string] $Message) {
    try {
        & $Action
    } catch {
        if ($_.Exception.Message -like "*$Message*") { return }
        throw
    }
    throw "Expected failure containing '$Message'."
}

foreach ($name in $settings) { [Environment]::SetEnvironmentVariable($name, $null) }
& "$packaging/sign.ps1" -Path 'missing.exe' -Mode Snapshot
Assert-Blocked { & "$packaging/sign.ps1" -Path 'missing.exe' } 'AZURE_CLIENT_SECRET'
foreach ($name in $settings) { [Environment]::SetEnvironmentVariable($name, 'fixture') }
& "$packaging/check-signing-configuration.ps1"
foreach ($name in $settings) {
    [Environment]::SetEnvironmentVariable($name, '  ')
    Assert-Blocked { & "$packaging/check-signing-configuration.ps1" } $name
    [Environment]::SetEnvironmentVariable($name, 'fixture')
}

$commit = 'a' * 40
$movedCommit = 'b' * 40
$tag = 'v1.2.3-rc.1+build.2'
$target = 'fixture/bruny'
$api = "https://api.github.com/repos/$target"
$draftId = 42
$expectedAssetNames = @('bruny-windows-amd64.exe', 'bruny-windows-arm64.exe', 'bruny-windows-amd64.zip', 'bruny-windows-arm64.zip', 'SHA256SUMS', 'VERSION', 'install.ps1')
$fixture = @{}
$env:GH_TOKEN = 'fixture-release-token'
$env:BRUNY_RELEASE_RULESETS_TOKEN = 'fixture-rulesets-token'
$null = New-Item -ItemType Directory 'dist/release'
foreach ($asset in $expectedAssetNames) { Set-Content -LiteralPath "dist/release/$asset" 'fixture' }

function Write-Metadata([string] $BuildCommit) {
    @{ commit = $BuildCommit; tag = $tag; version = $tag.Substring(1) } | ConvertTo-Json | Set-Content 'dist/metadata.json'
}

function Reset-ReleaseFixture {
    $fixture.Clear()
    $fixture.trace = @()
    $fixture.checked = @()
    $fixture.releasePages = @()
    $fixture.draft = $null
    $fixture.publishAttempts = 0
    $fixture.ruleset = @{
        id = 7
        target = 'tag'
        enforcement = 'active'
        source_type = 'Repository'
        source = $target
        bypass_actors = @()
        conditions = @{ ref_name = @{ include = @('refs/tags/v*'); exclude = @() } }
        rules = @(@{ type = 'update'; parameters = @{ update_allows_fetch_and_merge = $false } }, @{ type = 'deletion' })
    }
    $fixture.signature = @{ Status = 'NotSigned'; TimeStamperCertificate = $true; SignatureType = 'Authenticode' }
    Write-Metadata $commit
}

function git {
    if (($args -join ' ') -ne "rev-parse --verify $commit^{commit}") { throw "Unexpected git arguments: $args" }
    $global:LASTEXITCODE = 0
    $commit
}

function Invoke-RestMethod {
    param(
        [string] $Uri, [securestring] $Token, [string] $Authentication, [int] $MaximumRedirection, [hashtable] $Headers,
        [string] $Method = 'Get', [string] $ContentType, [string] $Body, [string] $InFile, [switch] $FollowRelLink
    )
    $isRulesetQuery = $Uri.StartsWith("$api/rulesets")
    $expectedToken = $env:GH_TOKEN
    if ($isRulesetQuery -and $env:BRUNY_RELEASE_RULESETS_TOKEN) { $expectedToken = $env:BRUNY_RELEASE_RULESETS_TOKEN }
    $actualToken = [pscredential]::new('fixture', $Token).GetNetworkCredential().Password
    if ($actualToken -cne $expectedToken -or $Authentication -cne 'Bearer' -or $MaximumRedirection -ne 0 -or
        $Headers['X-GitHub-Api-Version'] -cne '2022-11-28') {
        throw "Unexpected GitHub API authentication or headers for $Uri."
    }

    switch -Regex ("$Method $Uri") {
        ('^Get ' + [regex]::Escape("$api/releases?per_page=100") + '$') {
            if (-not $FollowRelLink) { throw 'Expected a paginated release lookup.' }
            $fixture.trace += 'list releases'
            if ($fixture.failList) { throw 'Release list API unavailable.' }
            return ,$fixture.releasePages
        }
        ('^Get ' + [regex]::Escape("$api/rulesets?includes_parents=false&targets=tag&per_page=100") + '$') {
            if (-not $FollowRelLink) { throw 'Expected a paginated repository tag ruleset lookup.' }
            $fixture.trace += 'list rulesets'
            $check = @($fixture.trace | Where-Object { $_ -ceq 'list rulesets' }).Count
            if ($fixture.failRulesetAt -eq $check) { throw 'Rulesets API unavailable.' }
            if ($fixture.noRulesets) { return ,@() }
            return ,@(@{ id = 7 })
        }
        ('^Get ' + [regex]::Escape("$api/rulesets/7?includes_parents=false") + '$') {
            $fixture.trace += 'read ruleset'
            if ($fixture.failRulesetDetail) { throw 'Ruleset detail API unavailable.' }
            return $fixture.ruleset
        }
        ('^Get ' + [regex]::Escape("$api/commits/tags/v1.2.3-rc.1%2Bbuild.2") + '$') {
            $fixture.trace += 'check tag'
            $check = @($fixture.trace | Where-Object { $_ -ceq 'check tag' }).Count
            if ($fixture.failRemoteAt -eq $check) { throw 'Tag API unavailable.' }
            if ($fixture.movedAt -eq $check) { return @{ sha = $movedCommit } }
            return @{ sha = $commit }
        }
        ('^Post ' + [regex]::Escape("$api/releases") + '$') {
            $fixture.trace += 'create draft'
            $data = ConvertFrom-Json -InputObject $Body
            if ($ContentType -cne 'application/json' -or $data.tag_name -cne $tag -or $data.target_commitish -cne $commit -or
                $data.draft -ne $true -or $data.prerelease -ne $true -or $data.generate_release_notes -ne $true) {
                throw 'Expected a draft prerelease with generated notes for the tested commit.'
            }
            if ($fixture.failCreate) { throw 'Draft creation failed.' }
            $fixture.draft = @{ id = $draftId; tag_name = $tag; draft = $true; target_commitish = $commit; assets = @() }
            $fixture.releasePages = @($fixture.draft)
            return $fixture.draft
        }
        ('^Post ' + [regex]::Escape("https://uploads.github.com/repos/$target/releases/$draftId/assets?name=") + '(?<asset>[^&]+)$') {
            $name = $Matches.asset
            $fixture.trace += "upload $name"
            if (-not $fixture.draft.draft -or $name -cnotin $expectedAssetNames -or $ContentType -cne 'application/octet-stream' -or
                $InFile -cne (Get-Item -LiteralPath "dist/release/$name").FullName) {
                throw "Unexpected draft upload for $name."
            }
            if ($fixture.failUpload -ceq $name) { throw 'Asset upload failed.' }
            $asset = @{ id = $fixture.draft.assets.Count + 1; name = $name; size = (Get-Item -LiteralPath $InFile).Length; state = 'uploaded' }
            $fixture.draft.assets += $asset
            if ($fixture.mutateMetadataAt -eq 2 -and $fixture.draft.assets.Count -eq $expectedAssetNames.Count) { Write-Metadata $movedCommit }
            return $asset
        }
        ('^Get ' + [regex]::Escape("$api/releases/$draftId") + '$') {
            $fixture.trace += 'read draft'
            if ($fixture.failDraftLookup) { throw 'Draft lookup failed.' }
            if ($fixture.mutateDraft) { $fixture.draft.draft = $false }
            if ($fixture.mutateAssets) { $fixture.draft.assets[0].id = 999 }
            if ($fixture.mutateMetadataAt -eq 3) { Write-Metadata $movedCommit }
            return $fixture.draft
        }
        ('^Patch ' + [regex]::Escape("$api/releases/$draftId") + '$') {
            $fixture.trace += 'publish draft'
            $fixture.publishAttempts++
            if (-not $fixture.draft.draft -or $ContentType -cne 'application/json' -or $Body -cne '{"draft":false}') {
                throw 'Expected to publish the uploaded draft without other changes.'
            }
            if ($fixture.stillDraft) { return $fixture.draft }
            $fixture.draft.draft = $false
            return $fixture.draft
        }
        default { throw "Unexpected GitHub API request $Method $Uri." }
    }
}

function Get-AuthenticodeSignature([string] $LiteralPath) {
    if (-not (Test-Path -LiteralPath $LiteralPath -PathType Leaf)) { throw "Missing $LiteralPath" }
    $fixture.checked += $LiteralPath
    if ($fixture.badBinary -and $LiteralPath.EndsWith("$($fixture.badBinary).exe")) {
        return $fixture.signature
    }
    @{ Status = 'Valid'; TimeStamperCertificate = $true; SignatureType = 'Authenticode' }
}

$publish = { & "$packaging/publish-release.ps1" -Tag $tag -Repository $target -EventSha $commit }

function Assert-ReleaseBlocked([string] $Message, [bool] $ExpectedDraft = $false) {
    Assert-Blocked $publish $Message
    if ($fixture.publishAttempts -ne 0 -or $ExpectedDraft -ne ($null -ne $fixture.draft)) {
        throw "Unexpected publication attempt or draft after failure: $Message. API calls: $($fixture.trace -join ', ')"
    }
}

Reset-ReleaseFixture
$fixture.badBinary = 'amd64'
Assert-ReleaseBlocked 'bruny-windows-amd64.exe'
$fixture.badBinary = 'arm64'
Assert-ReleaseBlocked 'bruny-windows-arm64.exe'
$fixture.signature.Status = 'Valid'
$fixture.signature.TimeStamperCertificate = $false
Assert-ReleaseBlocked 'bruny-windows-arm64.exe'
$fixture.signature.TimeStamperCertificate = $true
$fixture.signature.SignatureType = 'Catalog'
Assert-ReleaseBlocked 'bruny-windows-arm64.exe'
if ($fixture.trace.Count -ne 0) { throw 'A failed signature check called GitHub.' }

foreach ($boundary in 1..3) {
    Reset-ReleaseFixture
    $fixture.mutateMetadataAt = $boundary
    if ($boundary -eq 1) { Write-Metadata $movedCommit }
    Assert-ReleaseBlocked 'built from tested commit' ($boundary -gt 1)

    Reset-ReleaseFixture
    $fixture.movedAt = $boundary
    Assert-ReleaseBlocked 'Remote tag' ($boundary -gt 1)

    Reset-ReleaseFixture
    $fixture.failRemoteAt = $boundary
    Assert-ReleaseBlocked 'Tag API unavailable' ($boundary -gt 1)

    Reset-ReleaseFixture
    $fixture.failRulesetAt = $boundary
    Assert-ReleaseBlocked 'Rulesets API unavailable' ($boundary -gt 1)
}

Reset-ReleaseFixture
$fixture.noRulesets = $true
Assert-ReleaseBlocked 'Tag protection'
Reset-ReleaseFixture
$fixture.failRulesetDetail = $true
Assert-ReleaseBlocked 'Ruleset detail API unavailable'
Reset-ReleaseFixture
$fixture.ruleset.enforcement = 'disabled'
Assert-ReleaseBlocked 'Tag protection'
Reset-ReleaseFixture
$fixture.ruleset.Remove('bypass_actors')
Assert-ReleaseBlocked 'Tag protection'
$fixture.ruleset.bypass_actors = @(@{ actor_type = 'RepositoryRole'; bypass_mode = 'always' })
Assert-ReleaseBlocked 'Tag protection'
Reset-ReleaseFixture
$fixture.ruleset.conditions.ref_name.include = @('refs/tags/v1.2.4', 'refs/heads/v*')
Assert-ReleaseBlocked 'Tag protection'
$fixture.ruleset.conditions.ref_name.include = @('refs/tags/v*')
$fixture.ruleset.conditions.ref_name.exclude = @("refs/tags/$tag")
Assert-ReleaseBlocked 'Tag protection'
Reset-ReleaseFixture
$fixture.ruleset.rules[0].parameters.update_allows_fetch_and_merge = $true
Assert-ReleaseBlocked 'Tag protection'
$fixture.ruleset.rules = @(@{ type = 'non_fast_forward' }, @{ type = 'update' })
Assert-ReleaseBlocked 'Tag protection'

foreach ($case in @(
    @{ flag = 'failList'; value = $true; message = 'Release list API unavailable'; draft = $false }
    @{ flag = 'failCreate'; value = $true; message = 'Draft creation failed'; draft = $false }
    @{ flag = 'failUpload'; value = 'VERSION'; message = 'Asset upload failed'; draft = $true }
    @{ flag = 'failDraftLookup'; value = $true; message = 'Draft lookup failed'; draft = $true }
    @{ flag = 'mutateDraft'; value = $true; message = 'changed before publication'; draft = $true }
    @{ flag = 'mutateAssets'; value = $true; message = 'changed before publication'; draft = $true }
)) {
    Reset-ReleaseFixture
    $fixture[$case.flag] = $case.value
    Assert-ReleaseBlocked $case.message $case.draft
}

Reset-ReleaseFixture
$fixture.failUpload = 'VERSION'
Assert-ReleaseBlocked 'Asset upload failed' $true
$fixture.failUpload = $null
$fixture.trace = @()
Assert-ReleaseBlocked 'A release already exists' $true
if (($fixture.trace -join ',') -cne 'list releases') { throw 'A rerun modified an existing draft.' }

Reset-ReleaseFixture
$fixture.releasePages = @(@(@{ id = 99; tag_name = 'v1.2.2'; draft = $false }), @(@{ id = 100; tag_name = $tag; draft = $false }))
Assert-ReleaseBlocked 'A release already exists'
if (($fixture.trace -join ',') -cne 'list releases') { throw 'A rerun modified a foreign public release.' }

$binaries = @('dist/release/bruny-windows-amd64.exe', 'dist/release/bruny-windows-arm64.exe')
$gate = @('list rulesets', 'read ruleset', 'check tag')
$expected = @('list releases') + $gate + @('create draft') + @($expectedAssetNames | ForEach-Object { "upload $_" }) + $gate + @('read draft') + $gate + @('publish draft')
foreach ($rulesetsToken in 'fixture-rulesets-token', '') {
    Reset-ReleaseFixture
    $env:BRUNY_RELEASE_RULESETS_TOKEN = $rulesetsToken
    & $publish
    if (($fixture.checked -join ' ') -cne ($binaries -join ' ')) { throw 'Expected both staged executables to be checked.' }
    if ($fixture.publishAttempts -ne 1 -or $fixture.draft.draft -or ($fixture.trace -join ',') -cne ($expected -join ',')) {
        throw "Unexpected GitHub release lifecycle: $($fixture.trace -join ', ')"
    }
}

foreach ($scope in 'refs/tags/*', 'refs/tags/**', "refs/tags/$tag", '~ALL') {
    Reset-ReleaseFixture
    $fixture.ruleset.conditions.ref_name.include = @($scope)
    & $publish
    if ($fixture.publishAttempts -ne 1 -or $fixture.draft.draft) { throw "Expected scope $scope to protect the release tag." }
}

Reset-ReleaseFixture
$fixture.stillDraft = $true
Assert-Blocked $publish 'did not confirm publication'
if ($fixture.publishAttempts -ne 1 -or -not $fixture.draft.draft) { throw 'Expected one publication attempt and an unchanged draft.' }

$ci = Get-Content -LiteralPath "$repo/.github/workflows/ci.yml" -Raw
$release = Get-Content -LiteralPath "$repo/.github/workflows/release.yml" -Raw
$goreleaser = Get-Content -LiteralPath "$repo/.goreleaser.yaml" -Raw
if ($ci -cnotmatch '(?m)^  workflow_call:\r?$' -or $ci -cnotmatch '(?m)^permissions:\r?\n  contents: read\r?$' -or
    $ci -cnotmatch '(?m)^          - os: windows-2025\r?\n            arch: amd64\r?$' -or
    $ci -cnotmatch '(?m)^          - os: windows-11-arm\r?\n            arch: arm64\r?$' -or
    $ci -cnotmatch '(?m)^          ref: \$\{\{ github\.sha \}\}\r?$' -or
    $ci -cnotmatch '(?m)^      - name: T1.T4 Windows tests\r?\n        run: go test -count=1 \./\.\.\.\r?$') {
    throw 'Reusable read-only CI must test the event SHA on both native Windows architectures.'
}
if ($release -cnotmatch '(?m)^permissions:\r?\n  contents: read\r?$' -or
    $release -cnotmatch '(?m)^    uses: \./\.github/workflows/ci\.yml\r?$' -or
    $release -cnotmatch '(?m)^  windows:\r?\n    needs: ci\r?$' -or
    $release -cnotmatch '(?m)^          ref: \$\{\{ github\.sha \}\}\r?$' -or
    $release -cnotmatch '(?s)run: \./packaging/check-signing-configuration\.ps1.*?args: release --clean --skip=publish.*?run: \./packaging/stage-release\.ps1.*?run: \./packaging/publish-release\.ps1 .*?-EventSha \$env:GITHUB_SHA') {
    throw 'Publication must wait for native CI of the same event SHA and run each signing and staging gate in order.'
}
if ($goreleaser -cnotmatch '\{\{ if not \.IsSnapshot \}\} -X github\.com/kyzer1023/bruny-windows-cli/internal/update\.requireUpdateSignature=true' -or
    $goreleaser -cnotmatch '(?m)^release:\r?\n  disable: true\r?$') {
    throw 'Public builds must require signed updates and publish exclusively via the release workflow.'
}
