# Releasing the deadhop client for Go

A Go module has no registry to upload to. A version is a git tag, and the
[Go module proxy](https://proxy.golang.org) serves it from this public repository. No
credentials or accounts are needed beyond push access to `deadhop/client-go`.

## Each release

Set `Version` in `client.go` (`const Version = "X.Y.Z"`). The client sends it to the service in
the handshake. If the JavaScript client's rules changed, update `testdata/vectors.json` first
(`node testdata/gen-vectors.mjs <deadhop/js>/packages/client/dist`).

Run `just check`, and the end-to-end tests against the regtest stack (README, *Develop*). Commit,
push to `main` and wait for CI. Then tag and push with `git tag vX.Y.Z && git push origin vX.Y.Z`.

`.github/workflows/release.yml` checks that the tag matches `Version`, runs gofmt, vet and the
tests, creates the GitHub Release with generated notes, and asks the module proxy for the new
version. pkg.go.dev picks it up from the proxy within minutes.

A published version is permanent. The proxy and the checksum database keep it even if the tag
is deleted. Never move or reuse a tag. To withdraw a bad version, release a new one with a
`retract` directive in `go.mod`.

## Major versions

From v2 on, the module path must end in `/v2` (`github.com/deadhop/client-go/v2`), in `go.mod`
and in every import. Stay on v0 or v1 until the API needs a breaking change.
