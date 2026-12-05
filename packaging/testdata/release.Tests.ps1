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
if ((& "$packaging/check-signing-configuration.ps1") -ne $false) { throw 'Expected unsigned mode without Azure settings.' }
& "$packaging/sign.ps1" -Path 'missing.exe' -Mode Snapshot
& "$packaging/sign.ps1" -Path 'missing.exe' -Mode Unsigned
Assert-Blocked { & "$packaging/sign.ps1" -Path 'missing.exe' } 'all six signing settings'
[Environment]::SetEnvironmentVariable($settings[0], 'fixture')
Assert-Blocked { & "$packaging/check-signing-configuration.ps1" } 'AZURE_CLIENT_SECRET'
foreach ($name in $settings) { [Environment]::SetEnvironmentVariable($name, 'fixture') }
if ((& "$packaging/check-signing-configuration.ps1") -ne $true) { throw 'Expected signed mode with all Azure settings.' }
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
    $env:BRUNY_SIGN_RELEASE = 'true'
    $env:BRUNY_RELEASE_RULESETS_TOKEN = 'fixture-rulesets-token'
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
            if ($fixture.unsigned) {
                if ($data.body -cne "Unsigned build: Windows SmartScreen may warn on manual downloads`n`n") {
                    throw 'Expected the SmartScreen notice ahead of the generated release notes.'
                }
            } elseif ($null -ne $data.body) {
                throw 'Expected signed release notes to contain only the GitHub-generated content.'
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
}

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
function Assert-ReleasePublished([string[]] $Gate, [string] $Warning) {
    $expected = @('list releases') + $Gate + @('create draft') + @($expectedAssetNames | ForEach-Object { "upload $_" }) + $Gate + @('read draft') + $Gate + @('publish draft')
    $output = @(& $publish 3>&1)
    if ($Warning) {
        if (-not ($output | Where-Object { $_ -is [System.Management.Automation.WarningRecord] -and $_.Message -like "*$Warning*" })) {
            throw "Expected a warning containing '$Warning'."
        }
    } elseif ($output.Count -ne 0) {
        throw "Unexpected publication output: $output"
    }
    $expectedChecks = if (-not $fixture.unsigned) { $binaries }
    if (($fixture.checked -join ' ') -cne ($expectedChecks -join ' ')) { throw 'Unexpected Authenticode checks.' }
    if ($fixture.publishAttempts -ne 1 -or $fixture.draft.draft -or ($fixture.trace -join ',') -cne ($expected -join ',')) {
        throw "Unexpected GitHub release lifecycle: $($fixture.trace -join ', ')"
    }
}

$gate = @('list rulesets', 'read ruleset', 'check tag')
Reset-ReleaseFixture
Assert-ReleasePublished $gate

Reset-ReleaseFixture
$env:BRUNY_SIGN_RELEASE = 'false'
$fixture.unsigned = $true
$fixture.badBinary = 'amd64'
$fixture.noRulesets = $true
Assert-ReleasePublished @('list rulesets', 'check tag') 'could not be confirmed'

Reset-ReleaseFixture
$env:BRUNY_SIGN_RELEASE = 'false'
$env:BRUNY_RELEASE_RULESETS_TOKEN = ''
$fixture.unsigned = $true
Assert-ReleasePublished @('check tag') 'BRUNY_RELEASE_RULESETS_TOKEN is unset'

Reset-ReleaseFixture
$fixture.failRulesetDetail = $true
Assert-ReleasePublished $gate 'could not be checked through the GitHub rulesets API'

foreach ($change in @(
    { $fixture.ruleset.enforcement = 'disabled' }
    { $fixture.ruleset.Remove('bypass_actors') }
    { $fixture.ruleset.bypass_actors = @(@{ actor_type = 'RepositoryRole'; bypass_mode = 'always' }) }
    { $fixture.ruleset.conditions.ref_name.include = @('refs/tags/v1.2.4', 'refs/heads/v*') }
    { $fixture.ruleset.conditions.ref_name.exclude = @("refs/tags/$tag") }
    { $fixture.ruleset.rules[0].parameters.update_allows_fetch_and_merge = $true }
    { $fixture.ruleset.rules = @(@{ type = 'non_fast_forward' }, @{ type = 'update' }) }
)) {
    Reset-ReleaseFixture
    & $change
    Assert-ReleasePublished $gate 'could not be confirmed'
}

foreach ($scope in 'refs/tags/*', 'refs/tags/**', "refs/tags/$tag", '~ALL') {
    Reset-ReleaseFixture
    $fixture.ruleset.conditions.ref_name.include = @($scope)
    Assert-ReleasePublished $gate
}

Reset-ReleaseFixture
$fixture.stillDraft = $true
Assert-Blocked $publish 'did not confirm publication'
if ($fixture.publishAttempts -ne 1 -or -not $fixture.draft.draft) { throw 'Expected one publication attempt and an unchanged draft.' }

$null = New-Item -ItemType Directory 'installer'
Copy-Item -LiteralPath "$repo/installer/install.ps1" -Destination 'installer/install.ps1'
Copy-Item -LiteralPath "$repo/install.ps1" -Destination 'install.ps1'
$checksums = @()
$artifacts = foreach ($name in $expectedAssetNames | Where-Object { $_ -match '\.(exe|zip)$' }) {
    $path = "dist/$name"
    Set-Content -LiteralPath $path $name
    $checksums += "$((Get-FileHash -LiteralPath $path).Hash.ToLowerInvariant())  $name"
    @{ name = $name; path = $path }
}
$checksums | Set-Content 'dist/SHA256SUMS'
$artifacts | ConvertTo-Json | Set-Content 'dist/artifacts.json'
foreach ($mode in @(
    @{ sign = 'true'; installer = 'installer/install.ps1' }
    @{ sign = 'false'; installer = 'install.ps1' }
)) {
    $env:BRUNY_SIGN_RELEASE = $mode.sign
    & "$packaging/stage-release.ps1" -Tag $tag -Repository $target
    if ((Get-FileHash -LiteralPath 'dist/release/install.ps1').Hash -cne (Get-FileHash -LiteralPath $mode.installer).Hash) {
        throw "Expected to stage $($mode.installer) with BRUNY_SIGN_RELEASE=$($mode.sign)."
    }
}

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
    $release -cnotmatch '(?s)\$signRelease = \./packaging/check-signing-configuration\.ps1.*?BRUNY_SIGN_RELEASE=.*?\$env:GITHUB_ENV.*?args: release --clean --skip=publish.*?run: \./packaging/stage-release\.ps1.*?run: \./packaging/publish-release\.ps1 .*?-EventSha \$env:GITHUB_SHA') {
    throw 'Publication must wait for native CI of the same event SHA and run each signing and staging gate in order.'
}
if ($goreleaser -cnotmatch '\{\{ if and \(not \.IsSnapshot\) \(eq \(index \.Env "BRUNY_SIGN_RELEASE"\) "true"\) \}\} -X github\.com/kyzer1023/bruny-windows-cli/internal/update\.requireUpdateSignature=true' -or
    $goreleaser -cnotmatch '(?m)^release:\r?\n  disable: true\r?$') {
    throw 'Signed releases must require signed updates. Publication must run exclusively via the release workflow.'
}
