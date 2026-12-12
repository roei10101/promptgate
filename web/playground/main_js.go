//go:build js && wasm

// Command playground is the in-browser demo of promptgate's detectors,
// compiled to WebAssembly. It registers one JavaScript function and then
// blocks forever so the Go runtime stays alive to serve calls.
package main

import (
	"encoding/json"
	"syscall/js"
)

func main() {
	js.Global().Set("promptgateAnalyze", js.FuncOf(func(_ js.Value, args []js.Value) any {
		if len(args) < 1 || args[0].Type() != js.TypeString {
			return js.Null()
		}
		pii := len(args) > 1 && args[1].Truthy()
		out, err := json.Marshal(analyze(args[0].String(), pii))
		if err != nil {
			return js.Null()
		}
		return string(out)
	}))
	js.Global().Call("dispatchEvent", js.Global().Get("Event").New("promptgate-ready"))
	select {}
}
