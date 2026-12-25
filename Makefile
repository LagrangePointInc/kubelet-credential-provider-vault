default: build

build:
	@CGO_ENABLED=0 go build -trimpath -o ./bin/kubelet-credential-provider-vault .

test:
	@go vet ./...
	@go test -race -count=1 ./...
	@scripts/trade-copy.sh same
	@scripts/release-draft-test.sh

# The test on a real Kubernetes machine: tests/machine/machine_test.py says what it needs.
