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
const status = $("status");
const verdictText = $("verdict-text");
const chips = $("chips");
const findingsCount = $("findings-count");
const highlighted = $("highlighted");
const response = $("response");
const responseTitle = $("response-title");
const responseKind = $("response-kind");
const count = $("count");

function currentMode() {
  return document.querySelector('input[name="mode"]:checked').value;
}

// requestBody wraps the prompt the way a chat client would send it, so the
// output shows the JSON the gateway actually inspects.
function requestBody(content) {
  return { model: "any-model", messages: [{ role: "user", content }] };
}

function span(className, text) {
  const node = document.createElement("span");
  node.className = className;
  node.textContent = text;
  return node;
}

// renderCode prints text as numbered lines and colours JSON keys, strings
// and numbers. Lines before the first blank one are treated as HTTP headers
// when the text starts with a status line.
const TOKEN = /("(?:[^"\\]|\\.)*")(\s*:)?|(?<![\w.])(-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)\b|\b(true|false|null)\b/g;

function renderCode(pre, text) {
  pre.replaceChildren();
  let inHeaders = text.startsWith("HTTP/");
  for (const line of text.split("\n")) {
    const row = span("line", "");
    if (inHeaders) {
      if (line === "") inHeaders = false;
      else row.append(span("tk-head", line));
      pre.append(row);
      continue;
    }
    let last = 0;
    for (const m of line.matchAll(TOKEN)) {
      row.append(line.slice(last, m.index));
      if (m[1] !== undefined) {
        row.append(span(m[2] ? "tk-key" : "tk-str", m[1]));
        if (m[2]) row.append(m[2]);
      } else {
        row.append(span("tk-num", m[0]));
      }
      last = m.index + m[0].length;
    }
    row.append(line.slice(last));
    pre.append(row);
  }
}

function renderHighlighted(segments) {
  highlighted.replaceChildren();
  highlighted.classList.toggle("empty", segments.length === 0);
  if (segments.length === 0) {
    highlighted.textContent = "Nothing to scan yet.";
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

function setVerdict(kind, code, text) {
  verdict.className = "verdict " + kind;
  status.textContent = code;
  verdictText.textContent = text;
}

function setResponse(title, kind, text) {
  responseTitle.textContent = title;
  responseKind.textContent = kind;
  renderCode(response, text);
}

function renderChips(detectors) {
  chips.replaceChildren(...detectors.map((name) => span("chip", name)));
}

function render() {
  const text = prompt.value;
  const result = JSON.parse(globalThis.promptgateAnalyze(text, pii.checked));
  const mode = currentMode();
  const found = result.detectors.length > 0;
  const matches = result.segments.filter((seg) => seg.detector).length;

  count.textContent = text.length.toLocaleString("en") + " chars";
  findingsCount.textContent = matches === 1 ? "1 match" : matches + " matches";
  renderHighlighted(result.segments);
  renderChips(result.detectors);

  if (!found) {
    setVerdict("pass", "200", "Forwarded. No sensitive data found.");
    setResponse("Body sent upstream", "POST /v1/chat/completions", JSON.stringify(requestBody(text), null, 2));
    return;
  }

  const findings = result.detectors.map((detector) => ({ detector, path: "messages[0].content" }));
  const names = result.detectors.join(", ");

  switch (mode) {
    case "block":
      setVerdict("block", "403", "Blocked. The upstream API is never contacted.");
      setResponse("Response to the client", "HTTP", "HTTP/1.1 403 Forbidden\nX-Promptgate-Action: blocked\n\n" + JSON.stringify({
        error: {
          type: "promptgate_blocked",
          message: "request blocked: it contains " + names,
          findings,
        },
      }, null, 2));
      break;
    case "redact":
      setVerdict("redact", "200", "Redacted. Forwarded with each match replaced.");
      setResponse("Body sent upstream", "POST /v1/chat/completions", JSON.stringify(requestBody(result.redacted), null, 2));
      break;
    default:
      setVerdict("redact", "200", "Monitored. Forwarded unchanged and the finding is logged.");
      setResponse("Audit log line", "the secret itself is never logged", JSON.stringify({
        level: "WARN",
        msg: "sensitive data in request",
        action: "monitor",
        method: "POST",
        path: "/v1/chat/completions",
        detectors: result.detectors,
        findings: findings.length,
      }, null, 2));
  }
}

function setupSamples() {
  const box = $("samples");
  const buttons = [];
  const select = (active) => {
    for (const b of buttons) b.setAttribute("aria-pressed", String(b === active));
  };
  for (const [name, text] of Object.entries(SAMPLES)) {
    const button = document.createElement("button");
    button.type = "button";
    button.textContent = name;
    button.setAttribute("aria-pressed", String(name === "Stack trace"));
    button.addEventListener("click", () => {
      prompt.value = text;
      if (name === "Support ticket") pii.checked = true;
      select(button);
      render();
    });
    buttons.push(button);
    box.append(button);
  }
  // Editing the text by hand means no example is selected any more.
  prompt.addEventListener("input", () => select(null));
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
  setVerdict("block", "error", "Could not load the detectors: " + err.message);
});
