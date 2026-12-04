# Windows releases

Pushing a new `vX.Y.Z` tag runs the [release workflow](../.github/workflows/release.yml). Native Windows x64 and Arm64 CI must pass at the tag's commit, including the T4 installer and self-update tests. GoReleaser then builds and signs the executables for that commit and packages a bare `.exe` and a ZIP containing `bruny.exe` for each architecture. The release also includes `SHA256SUMS`, `VERSION`, and `install.ps1`. The published CLI requires an Authenticode signature on downloaded self-updates.

The workflow checks the GoReleaser build commit against the CI event commit and checks the remote tag before creating a draft, after uploading its assets, and immediately before publishing it. It uploads and publishes by draft release ID. If the workflow finds an existing release for the tag, it stops. To retry after a failed upload, inspect the draft and remove it if it belongs to the failed run, then rerun the workflow.

## Protect release tags

1. In repository settings, create an active tag ruleset. Add `v*` under **Target tags** with no exclusions. The API reports this pattern as `refs/tags/v*`.
2. Enable **Restrict updates** and **Restrict deletions**. Leave the bypass list empty.
3. If the workflow token cannot read the bypass list, set the `BRUNY_RELEASE_RULESETS_TOKEN` Actions secret. Use a fine-grained token scoped to this repository with **Administration: Read and write**, issued by an account that can edit repository rules. The workflow uses this token only for ruleset queries. Release operations use the workflow token with **Contents: Write**. [GitHub ruleset API permissions](https://docs.github.com/en/rest/repos/rules#get-a-repository-ruleset)

The workflow checks rulesets defined on the repository. It accepts `v*`, the exact tag name, or an all-tags scope. It requires an explicit empty bypass list and no exclusions. Missing permissions, unavailable rules, and API errors stop publication. Private repositories require GitHub Pro, Team, or Enterprise Cloud for rulesets. You can still build local snapshots on a private repository without ruleset support. [GitHub ruleset availability](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/about-rulesets)

To exercise packaging locally, run these commands from the repository root with GoReleaser v2.20.3 and PowerShell 7 on Windows. Snapshots are unsigned local artifacts marked `0.0.0-dev.snapshot-<commit>`. The resource generator rewrites the two checked-in `.syso` files with the snapshot version. Use a disposable checkout to preserve your working copy.

```powershell
goreleaser release --snapshot --clean
$metadata = Get-Content dist/metadata.json -Raw | ConvertFrom-Json
./packaging/stage-release.ps1 -Tag "v$($metadata.version)" -Repository kyzer1023/bruny-windows-cli
```

The workflow publishes the assets in `dist/release` and uploads the rendered Scoop and WinGet manifests as the `bruny-package-manifests-<tag>` Actions artifact. For a stable release, copy `scoop/bruny.json` into the Scoop bucket’s `bucket` directory. Submit the three `winget` files together under `manifests/b/Bruny/Bruny/<version>` in `microsoft/winget-pkgs`. Update the manifests’ license fields when the project adopts a license.

## Azure Artifact Signing

Configure all six repository secrets before tagging a release. The Azure application needs the Artifact Signing Certificate Profile Signer role for the profile.

- `AZURE_TENANT_ID`
- `AZURE_CLIENT_ID`
- `AZURE_CLIENT_SECRET`
- `AZURE_SIGNING_ENDPOINT`
- `AZURE_SIGNING_ACCOUNT`
- `AZURE_SIGNING_PROFILE`

The release job fails if any setting is empty or missing. Signing and timestamp verification must succeed before GoReleaser archives or hashes the executables. The publish step verifies the embedded, timestamped Authenticode signatures of both staged `.exe` files again immediately before calling GitHub.
