.PHONY: all build test bench lint fmt run web

all: lint test build

build:
	go build -o bin/promptgate ./cmd/promptgate

test:
	go test -race -cover ./...

# Benchmarks only, no tests. Compare runs with benchstat:
#   make bench > old.txt; (change); make bench > new.txt; benchstat old.txt new.txt
bench:
	go test -run '^$$' -bench . -benchmem -count 6 ./...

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
	cp web/playground/index.html web/playground/style.css web/playground/app.js web/playground/theme.js web/playground/favicon.svg web/dist/
	cp -R web/playground/fonts web/dist/
