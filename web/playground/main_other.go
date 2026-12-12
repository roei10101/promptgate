//go:build !(js && wasm)

// Command playground is the in-browser demo of promptgate's detectors. It
// only does something useful when compiled to WebAssembly; see the README in
// this directory.
package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "playground: build with GOOS=js GOARCH=wasm (make web)")
	os.Exit(2)
}
