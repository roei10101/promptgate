package proxy

import (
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

// requestModel returns the top-level "model" field of a JSON request
// body, which the common chat and completion APIs use. present is
// false when the body has no such field or is not a JSON object; a model
// that is not a string is returned as its raw JSON so it never matches.
func requestModel(body []byte) (model string, present bool) {
	var req struct {
		Model json.RawMessage `json:"model"`
	}
	if err := json.Unmarshal(body, &req); err != nil || req.Model == nil {
		return "", false
	}
	if err := json.Unmarshal(req.Model, &model); err != nil {
		return string(req.Model), true
	}
	return model, true
}
