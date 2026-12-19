.PHONY: all build test vet lint clean

BINARY := zncp

all: vet test build

build:
	go build -o bin/$(BINARY) ./cmd/zncp

test:
	go test -race -count=1 ./...

vet:
	go vet ./...

lint:
	@test -x $$(go env GOPATH)/bin/golangci-lint && golangci-lint run ./... || \
		echo "golangci-lint not installed; skipping (see CONTRIBUTING.md)"

clean:
	rm -rf bin/
