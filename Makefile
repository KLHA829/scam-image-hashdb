.PHONY: build test check eval

build:
	CGO_ENABLED=0 go build -trimpath -o bin/hashdb-cli ./cmd/hashdb-cli

test:
	CGO_ENABLED=0 go test ./...

eval: build
	bin/hashdb-cli validate
	bin/hashdb-cli eval

check: test eval
	go vet ./...
	go mod verify
	go mod tidy -diff
	test -z "$$(gofmt -l cmd internal pkg)"
	bash scripts/check-tree.sh
