param(
    [Parameter(Mandatory)]
    [string] $Version
)

$env:BRUNY_VERSION = $Version
go generate ./cmd/bruny
exit $LASTEXITCODE
