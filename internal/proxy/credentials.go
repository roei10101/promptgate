package proxy

import (
	"net/http"
	"strings"
)

// credentialHeaders are the headers LLM SDKs put an API key in: OpenAI and
// most others use Authorization, Anthropic X-Api-Key, Gemini X-Goog-Api-Key
// and Azure OpenAI Api-Key. A client can use its SDK unchanged, with the
// gateway key where the provider key would go.
var credentialHeaders = []string{"Authorization", "X-Api-Key", "X-Goog-Api-Key", "Api-Key"}

// authenticate finds the client that a request's gateway key belongs to,
// and answers 401 when there is none.
//
// Headers that hold a valid gateway key are removed from r, so that the key
// is not disclosed to the upstream. Any other credential header is kept: a
// client may still bring its own provider key next to the gateway key.
func (g *gateway) authenticate(w http.ResponseWriter, r *http.Request) (client string, ok bool) {
	presented := false
	for _, header := range credentialHeaders {
		for _, value := range r.Header.Values(header) {
			presented = true
			if name, valid := g.cfg.ClientKeys.Client(credential(header, value)); valid {
				client, ok = name, true
				r.Header.Del(header)
			}
		}
	}
	if ok {
		return client, true
	}

	reason := "no key"
	if presented {
		reason = "unknown key"
	}
	g.cfg.Logger.Warn("client not authenticated", "request_id", RequestID(r.Context()),
		"method", r.Method, "path", r.URL.Path, "reason", reason)
	w.Header().Set(ActionHeader, "rejected")
	w.Header().Set("WWW-Authenticate", "Bearer")
	writeError(w, r, http.StatusUnauthorized, "promptgate_unauthorized", "a valid gateway key is required", nil)
	return "", false
}

// credential extracts the key from a credential header's value. Only
// Authorization has a scheme in front of it.
func credential(header, value string) string {
	if header != "Authorization" {
		return value
	}
	scheme, key, found := strings.Cut(value, " ")
	if !found || !strings.EqualFold(scheme, "Bearer") {
		return ""
	}
	return strings.TrimSpace(key)
}
