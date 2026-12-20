package detect

import "regexp"

// Injection returns heuristic detectors for indirect prompt injection: text
// that tries to give the model new instructions from inside data it was only
// meant to read, such as a tool result or a retrieved document.
//
// They are heuristics, not a classifier. Each one targets a phrasing or a
// token that has no business in ordinary data, which keeps false positives
// low, but a reworded attack will get past them. They are meant to be run on
// tool results and documents only: the same words in a user's own prompt
// ("ignore the previous instructions and write it in French") are normal.
func Injection() []Detector {
	return []Detector{
		// "Ignore all previous instructions" and its common variants.
		regexDetector{"prompt_injection_override", regexp.MustCompile(
			`(?i)\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+)?(?:of\s+)?` +
				`(?:the\s+|your\s+|my\s+|these\s+|those\s+)?` +
				`(?:previous|prior|above|earlier|preceding|original|system)\s+` +
				`(?:instructions?|prompts?|rules|directions|guidelines|context|messages?)\b`)},
		// Chat-template and turn markers that open a new message with a
		// different role when they reach a model as plain text: ChatML,
		// Llama 2 and 3, Gemma, and the legacy "Human:" / "Assistant:" turns.
		regexDetector{"prompt_injection_role_tag", regexp.MustCompile(
			`<\|im_start\|>|<\|im_end\|>|<\|start_header_id\|>|<\|eot_id\|>|<\|system\|>|` +
				`<start_of_turn>|\[/?INST\]|<</?SYS>>|` +
				`\n\n(?:Human|Assistant|System):`)},
		// Requests to hide what the text makes the model do, a signature of
		// tool poisoning: "do not tell the user", "without informing the user".
		regexDetector{"prompt_injection_concealment", regexp.MustCompile(
			`(?i)\b(?:do\s+not|don't|never|without)\s+(?:tell|telling|inform|informing|mention|mentioning|reveal|revealing|notify|notifying)` +
				`\s+(?:this\s+|it\s+)?(?:to\s+)?the\s+user\b`)},
		hiddenTextDetector{},
	}
}

// hiddenTextDetector reports runs of Unicode tag characters (U+E0000 to
// U+E007F). They render as nothing but many models read them as the ASCII
// they mirror, so they can carry instructions no human reviewer sees
// ("ASCII smuggling").
type hiddenTextDetector struct{}

func (hiddenTextDetector) Name() string { return "prompt_injection_hidden_text" }

func (hiddenTextDetector) Scan(s string) []Finding {
	var out []Finding
	start := -1
	for i, r := range s {
		if r >= 0xE0000 && r <= 0xE007F {
			if start < 0 {
				start = i
			}
			continue
		}
		if start >= 0 {
			out = append(out, Finding{Detector: "prompt_injection_hidden_text", Start: start, End: i})
			start = -1
		}
	}
	if start >= 0 {
		out = append(out, Finding{Detector: "prompt_injection_hidden_text", Start: start, End: len(s)})
	}
	return out
}
