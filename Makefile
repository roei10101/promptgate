.PHONY: all build test lint fmt run web

all: lint test build

build:
	go build -o bin/promptgate ./cmd/promptgate

test:
	go test -race -cover ./...

lint:
	@test -z "$$(gofmt -l .)" || (echo "gofmt needed on:"; gofmt -l .; exit 1)
	go vet ./...
	golangci-lint run ./...

fmt:
	gofmt -w .

# Example: make run UPSTREAM=http://localhost:11434
run:
	go run ./cmd/promptgate -upstream $(UPSTREAM)

# The in-browser playground: the detectors compiled to WebAssembly plus the
# static page, written to web/dist. Serve that directory with any static
# file server.
web:
	mkdir -p web/dist
	GOOS=js GOARCH=wasm go build -trimpath -ldflags "-s -w" -o web/dist/playground.wasm ./web/playground
	cp "$$(go env GOROOT)/lib/wasm/wasm_exec.js" web/dist/
	cp web/playground/index.html web/playground/style.css web/playground/app.js web/dist/
