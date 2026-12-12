"use strict";

// The example credentials are assembled at runtime so that this file never
// contains a string that secret scanners would flag. They are well-known
// documentation values or random filler, not real keys.
const SAMPLES = {
  "Stack trace": [
    "Why does this fail? Here is the full log:",
    "",
    "botocore.exceptions.ClientError: An error occurred (AccessDenied)",
    "  aws_access_key_id = " + "AKIA" + "IOSFODNN7EXAMPLE",
    "  region = eu-west-1",
    "  at upload_report (reports/s3.py:41)",
  ].join("\n"),
  ".env paste": [
    "Can you convert this .env file to a Kubernetes secret manifest?",
    "",
    "DATABASE_URL=postgres://app:" + "s3cr3t-pa55" + "@db.internal:5432/app",
    "OPENAI_API_KEY=" + "sk-" + "proj-" + "x9".repeat(16),
    "LOG_LEVEL=debug",
  ].join("\n"),
  "Support ticket": [
    "Draft a polite reply to this customer:",
    "",
    "Hi, I was charged twice on card 4111 1111 1111 1111.",
    "Please call me on +44 20 7946 0958 or write to dana@example.com.",
  ].join("\n"),
  "Clean prompt": "Explain the difference between a mutex and a semaphore, with a short Go example.",
};

const $ = (id) => document.getElementById(id);
const prompt = $("prompt");
const pii = $("pii");
const verdict = $("verdict");
const highlighted = $("highlighted");
const response = $("response");
const responseTitle = $("response-title");

function currentMode() {
  return document.querySelector('input[name="mode"]:checked').value;
}

// requestBody wraps the prompt the way a chat client would send it, so the
// output shows the JSON the gateway actually inspects.
function requestBody(content) {
  return { model: "any-model", messages: [{ role: "user", content }] };
}

function renderHighlighted(segments) {
  highlighted.replaceChildren();
  if (segments.length === 0) {
    highlighted.textContent = "(empty)";
    return;
  }
  for (const seg of segments) {
    if (seg.detector) {
      const mark = document.createElement("mark");
      mark.dataset.detector = seg.detector;
      mark.textContent = seg.text;
      highlighted.append(mark);
    } else {
      highlighted.append(document.createTextNode(seg.text));
    }
  }
}

function setVerdict(kind, text) {
  verdict.className = "verdict " + kind;
  verdict.textContent = text;
}

function render() {
  const text = prompt.value;
  const result = JSON.parse(globalThis.promptgateAnalyze(text, pii.checked));
  const mode = currentMode();
  const found = result.detectors.length > 0;

  renderHighlighted(result.segments);

  if (!found) {
    setVerdict("pass", "Forwarded: no sensitive data found.");
    responseTitle.textContent = "Body sent upstream";
    response.textContent = JSON.stringify(requestBody(text), null, 2);
    return;
  }

  const findings = result.detectors.map((detector) => ({ detector, path: "messages[0].content" }));
  const names = result.detectors.join(", ");

  switch (mode) {
    case "block":
      setVerdict("block", "Blocked: 403, the upstream is never contacted.");
      responseTitle.textContent = "Response to the client";
      response.textContent = "HTTP/1.1 403 Forbidden\nX-Promptgate-Action: blocked\n\n" + JSON.stringify({
        error: {
          type: "promptgate_blocked",
          message: "request blocked: it contains " + names,
          findings,
        },
      }, null, 2);
      break;
    case "redact":
      setVerdict("redact", "Redacted: forwarded with each match replaced.");
      responseTitle.textContent = "Body sent upstream";
      response.textContent = JSON.stringify(requestBody(result.redacted), null, 2);
      break;
    default:
      setVerdict("redact", "Monitored: forwarded unchanged, the finding is logged.");
      responseTitle.textContent = "Audit log line (the secret itself is never logged)";
      response.textContent = JSON.stringify({
        level: "WARN",
        msg: "sensitive data in request",
        action: "monitor",
        method: "POST",
        path: "/v1/chat/completions",
        detectors: result.detectors,
        findings: findings.length,
      }, null, 2);
  }
}

function setupSamples() {
  const box = $("samples");
  for (const [name, text] of Object.entries(SAMPLES)) {
    const button = document.createElement("button");
    button.type = "button";
    button.textContent = name;
    button.addEventListener("click", () => {
      prompt.value = text;
      if (name === "Support ticket") pii.checked = true;
      render();
    });
    box.append(button);
  }
}

async function start() {
  setupSamples();
  prompt.value = SAMPLES["Stack trace"];

  const go = new Go();
  const ready = new Promise((resolve) => addEventListener("promptgate-ready", resolve, { once: true }));
  const { instance } = await WebAssembly.instantiateStreaming(fetch("playground.wasm"), go.importObject);
  go.run(instance);
  await ready;

  prompt.addEventListener("input", render);
  pii.addEventListener("change", render);
  for (const radio of document.querySelectorAll('input[name="mode"]')) {
    radio.addEventListener("change", render);
  }
  render();
}

start().catch((err) => {
  setVerdict("block", "Could not load the detectors: " + err.message);
});
