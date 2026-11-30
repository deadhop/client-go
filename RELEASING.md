# Releasing the deadhop client for Go

A Go module has no registry to upload to: a version is a git tag, and the
[Go module proxy](https://proxy.golang.org) serves it from this public repository. No
credentials or accounts are needed beyond push access to `deadhop/client-go`.

## Each release

1. Set `Version` in `client.go` (`const Version = "X.Y.Z"`). The client sends it to the service
   in the handshake. Update `testdata/vectors.json` first if the JavaScript client's rules
   changed (`node testdata/gen-vectors.mjs <deadhop/js>/packages/client/dist`).
2. `just check`, and the end-to-end tests against the regtest stack (README, *Develop*).
3. Commit, push to `main`, wait for CI.
4. Tag and push: `git tag vX.Y.Z && git push origin vX.Y.Z`.

`.github/workflows/release.yml` checks that the tag matches `Version`, runs gofmt, vet and the
tests, creates the GitHub Release with generated notes, and asks the module proxy for the new
version. pkg.go.dev picks it up from the proxy within minutes.

A published version is permanent: the proxy and the checksum database keep it even if the tag
is deleted. Never move or reuse a tag. To withdraw a bad version, release a new one with a
`retract` directive in `go.mod`.

## Major versions

From v2 on, the module path must end in `/v2` (`github.com/deadhop/client-go/v2`), in `go.mod`
and in every import. Stay on v0 or v1 until the API needs a breaking change.
