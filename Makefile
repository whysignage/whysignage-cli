.PHONY: build test test-race clean

BINARY := bin/whysignage-cli

build:
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o $(BINARY) ./cmd/whysignage-cli

test:
	go test -count=1 -v ./...

test-race:
	go test -race -count=1 -v ./...

clean:
	rm -rf bin/
