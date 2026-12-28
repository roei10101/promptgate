package proxy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
)

// ParseAllowedModels parses a comma-separated model allow-list, e.g.
// "gpt-4o-mini,mistral-large-*". An entry ending in "*" matches every
// model with that prefix, which covers dated snapshots of one model. An
// empty string yields nil: every model is allowed.
func ParseAllowedModels(s string) ([]string, error) {
	if strings.TrimSpace(s) == "" {
		return nil, nil
	}
	var models []string
	for _, m := range strings.Split(s, ",") {
		m = strings.TrimSpace(m)
		if m == "" || m == "*" {
			return nil, fmt.Errorf("invalid model %q in allow-list (want a name or a prefix ending in *)", m)
		}
		if strings.Contains(strings.TrimSuffix(m, "*"), "*") {
			return nil, fmt.Errorf("invalid model %q in allow-list: * is only allowed at the end", m)
		}
		models = append(models, m)
	}
	return models, nil
}

// modelAllowed reports whether model matches an allow-list entry.
func modelAllowed(allowed []string, model string) bool {
	for _, a := range allowed {
		if prefix, ok := strings.CutSuffix(a, "*"); ok {
			if strings.HasPrefix(model, prefix) {
				return true
			}
		} else if a == model {
			return true
		}
	}
	return false
}

// requestModels returns every value of the top-level "model" field of a JSON
// request body, which the common chat and completion APIs use. It returns
// nothing when the body has no such field or is not a JSON object; a model
// that is not a string is returned as its raw JSON so it never matches.
//
// A body can name more than one model, by repeating the key or by spelling it
// "Model". Which of them counts depends on the upstream's JSON parser (Go's
// ignores case, most others don't), so the caller has to check them all.
func requestModels(body []byte) []string {
	dec := json.NewDecoder(bytes.NewReader(body))
	if start, err := dec.Token(); err != nil || start != json.Delim('{') {
		return nil
	}
	var models []string
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			break
		}
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			break
		}
		if name, ok := key.(string); !ok || !strings.EqualFold(name, "model") {
			continue
		}
		var model string
		if err := json.Unmarshal(value, &model); err != nil {
			model = string(value)
		}
		models = append(models, model)
	}
	return models
}
