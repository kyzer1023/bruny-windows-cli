package main

// Set BRUNY_VERSION to the release tag (vX.Y.Z) before running go generate.
// An unset BRUNY_VERSION uses the development version in winres.json.
//go:generate go run github.com/tc-hib/go-winres@v0.3.3 make --arch=amd64,arm64 --file-version=$BRUNY_VERSION --product-version=$BRUNY_VERSION
