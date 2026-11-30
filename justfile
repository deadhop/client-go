# deadhop client for Go. `just check` is what CI runs.

default:
    @just --list

# gofmt, vet, staticcheck, tidy go.mod, tests with the race detector
check:
    test -z "$(gofmt -l .)" || { gofmt -l .; exit 1; }
    go vet ./...
    go run honnef.co/go/tools/cmd/staticcheck@v0.7.0 ./...
    go mod tidy -diff
    go test -race ./...

# Unit tests only
test:
    go test ./...

# End to end against a running service (see e2e_test.go for the variables)
e2e:
    go test -run E2E -count=1 -v ./...
