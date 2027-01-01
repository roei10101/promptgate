# promptgate

[![CI](https://github.com/roei10101/promptgate/actions/workflows/ci.yml/badge.svg)](https://github.com/roei10101/promptgate/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/roei10101/promptgate)](https://github.com/roei10101/promptgate/releases/latest)
[![Go](https://img.shields.io/badge/go-1.24+-00ADD8?logo=go)](go.mod)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

A small security gateway for LLM APIs. promptgate is a reverse proxy that sits
between your applications (or coding agents) and an LLM provider, inspects
every JSON request on the way out, and **blocks or redacts requests that carry
credentials** — before they leave your network.

```
 app / agent ──▶ promptgate ──▶ LLM API
                   │
                   ├─ scan every string in the JSON body
                   ├─ block (403) · redact · monitor
                   └─ tamper-evident audit log (never the secret itself)
```

**Try it in your browser:** [promptgate.roeiduenyas.dev](https://promptgate.roeiduenyas.dev)
runs the same detectors compiled to WebAssembly. Nothing you type leaves the page.

## Why

Prompts are an easy place to leak secrets: a stack trace with a token in it, a
pasted `.env` file, an agent that reads a config file and helpfully includes it
in its context. Once that request is sent, the credential is in a third
party's logs. promptgate puts one enforcement point in front of the provider,
so the control does not depend on every client getting it right.

It is written in Go using only the standard library: one static binary, no
dependencies to audit.

> **Status:** early. The core proxy and the secret detectors work and are
> tested; see the [roadmap](ROADMAP.md) for what is planned and
> [Limitations](#limitations) for what it does not do yet.

## Install

Download a prebuilt binary for Linux, macOS or Windows (amd64 and arm64) from
the [latest release](https://github.com/roei10101/promptgate/releases/latest),
and check it against `checksums.txt`:

```sh
sha256sum --ignore-missing -c checksums.txt
tar xzf promptgate_*_linux_amd64.tar.gz
./promptgate -version
```

Or build from source (Go 1.24 or newer):

```sh
git clone https://github.com/roei10101/promptgate.git
cd promptgate
make build        # bin/promptgate
```

Or run it as a container. The image is built from the
[Dockerfile](Dockerfile) on top of `distroless/static` and runs as a
non-root user; inside it the gateway listens on `0.0.0.0:8080`:

```sh
docker build -t promptgate .
docker run --rm -p 8080:8080 promptgate -upstream https://api.example.com
```

Every `PROMPTGATE_*` environment variable works with `docker run -e` too.
To reach a model server on the Docker host, use `host.docker.internal`
(Docker Desktop) or `--network host` (Linux).

## Quick start

```sh
# Put the gateway in front of any HTTP(S) LLM API, e.g. a local Ollama:
promptgate -upstream http://localhost:11434
```

Then point your client's base URL at `http://127.0.0.1:8080` instead of the
provider. Paths, query strings, headers (including the client's own
`Authorization` header, unless you turn on [access control](#access-control))
and streamed responses pass through unchanged.

A request with a credential in it is stopped:

```sh
curl -s http://127.0.0.1:8080/v1/chat/completions \
  -H 'Content-Type: application/json' \
  -d '{"messages":[{"role":"user","content":"why is <an AWS access key id> rejected?"}]}'
```

```json
{
  "error": {
    "type": "promptgate_blocked",
    "message": "request blocked: it contains aws_access_key_id",
    "request_id": "6f1c0e5a9b2d4c7e8f0a1b2c3d4e5f60",
    "findings": [
      { "detector": "aws_access_key_id", "path": "messages[0].content" }
    ]
  }
}
```

The response names the detector and the JSON path so the caller can fix the
prompt. The matched text is never echoed back and never written to the log.

## Request IDs

Every request gets an ID in the `X-Request-Id` header. The gateway forwards it
to the upstream, returns it on the response, writes it into its log lines as
`request_id`, and puts it in the body of its own error responses, so a
blocked request reported by a user can be matched to the log line that
explains it.

If the client already sends an `X-Request-Id`, that ID is kept, so a call can
be traced across services. A client ID must be 1–128 characters from
`A–Z a–z 0–9 - _ . :` (UUIDs, ULIDs and tracing IDs all fit); anything else is
replaced with a random 128-bit ID, because the value is written into logs.

## Modes

| Mode      | Request with a finding                                    | Response header                 |
|-----------|-----------------------------------------------------------|---------------------------------|
| `block`   | Rejected with `403`; the upstream is never contacted      | `X-Promptgate-Action: blocked`  |
| `redact`  | Each match is replaced by `[REDACTED:<detector>]`, then forwarded | `X-Promptgate-Action: redacted` |
| `monitor` | Forwarded unchanged; the finding is only logged           | `X-Promptgate-Action: monitored`|

`block` is the default. `monitor` is useful for a trial run to see what would
be caught before enforcing.

### Per-detector modes

`-mode` applies to every detector. `-detector-modes` overrides it for named
detectors, so a private key can be blocked while e-mail addresses are only
redacted:

```bash
promptgate -upstream https://api.openai.com -pii true -mode monitor \
  -detector-modes private_key=block,aws_access_key_id=block,email_address=redact
```

A request takes the strictest action among its findings: one finding in
`block` mode rejects it; otherwise findings in `redact` mode are redacted and
the rest are forwarded as they are and logged. Naming a detector that is not
enabled (a personal-data detector without `-pii true`) is a startup error.

Request bodies sent with `Content-Encoding: gzip` are decompressed and
inspected like any other body, then forwarded uncompressed (without the
`Content-Encoding` header). The size limit applies to the decompressed body,
so a small "gzip bomb" is rejected with `413`, and a body that claims gzip
but does not decompress is rejected with `400`.

### Bodies that cannot be inspected

A request declared as JSON whose body cannot be read - not a single valid
JSON document, or compressed with something other than gzip (`deflate`, `br`,
`zstd`) - is handled by the `-uninspectable` policy:

| Policy             | What happens                                                         | Response header                   |
|--------------------|----------------------------------------------------------------------|-----------------------------------|
| `reject` (default) | `400` (malformed JSON) or `415` (unsupported encoding); upstream not contacted | `X-Promptgate-Action: rejected` |
| `forward`          | Forwarded unchanged, with a warning in the log                       | `X-Promptgate-Action: uninspected`|

The default fails closed: otherwise a client could get a secret past the
gateway simply by sending a body it cannot read. Use `forward` only if the
upstream must keep working even then. Bodies that are not declared as JSON
(file uploads, audio) are never inspected and always pass through.

Requests without findings are forwarded byte for byte. In `redact` mode a
request that is modified is re-encoded, so key order and whitespace may
change; values other than the redacted strings (including large numbers) are
preserved exactly.

## Detectors

| Detector            | Matches                                                         |
|---------------------|-----------------------------------------------------------------|
| `aws_access_key_id` | AWS access key IDs (`AKIA…`, `ASIA…`)                           |
| `github_token`      | GitHub classic (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`) and fine-grained (`github_pat_`) tokens |
| `slack_token`       | Slack tokens (`xoxb-`, `xoxp-`, …)                              |
| `llm_api_key`       | Provider API keys in the `sk-…` family                          |
| `google_api_key`    | Google API keys (`AIza…`), used by Maps, Gemini, Firebase       |
| `stripe_key`        | Stripe secret and restricted keys (`sk_live_…`, `rk_test_…`); not publishable `pk_` keys |
| `npm_token`         | npm access tokens (`npm_…`)                                     |
| `pypi_token`        | PyPI API tokens (`pypi-AgEIcHlwaS5vcmc…`)                       |
| `database_password` | The password in database / broker URLs (`postgres://user:…@host`, `mysql://`, `mongodb+srv://`, `redis://`, `amqp://`, JDBC and SQLAlchemy forms). Only the password is redacted; template variables (`${DB_PASSWORD}`) and stock examples (`:password@`) are ignored |
| `jwt`               | JSON Web Tokens                                                 |
| `private_key`       | PEM private keys, including truncated ones                      |

Every pattern targets a format with a vendor-specific prefix or structure, so
false positives stay low enough to block on. There is deliberately no generic
"high-entropy string" rule.

### Personal data (opt-in)

With `-pii true` the gateway also looks for personal data. These detectors are
off by default, because an e-mail address or a phone number is often a
legitimate part of a prompt; in `block` mode they would stop real traffic, so
`-mode redact` is usually the better fit when they are on.

| Detector        | Matches                                                                 |
|-----------------|-------------------------------------------------------------------------|
| `card_number`   | Payment card numbers (13–19 digits, optionally grouped) that pass the Luhn check and start like a Visa, Mastercard, Amex, Discover, JCB, UnionPay or Diners card |
| `email_address` | E-mail addresses with a real domain (not `@mentions`, decorators or `user@localhost`) |
| `phone_number`  | Phone numbers in international format (`+972 54 123 4567`, `+1-415-555-0132`); local formats are not matched |

### Prompt injection in tool results (opt-in)

An agent feeds tool output and retrieved documents back to the model, and an
attacker who controls a web page, an e-mail or a file can hide instructions
there (indirect prompt injection). With `-injection true` the gateway looks
for the most common signs of that in the parts of a request that are data,
not the user's own words:

- OpenAI Chat Completions: `{"role": "tool"}` (and legacy `"function"`) messages
- OpenAI Responses: `function_call_output` input items
- Anthropic Messages: `tool_result`, `document` and `search_result` blocks
- Gemini: `functionResponse` parts

The same phrases in a user or system message are not reported: "ignore the
previous instructions and answer in French" is a normal thing for a user to
type.

| Detector                        | Matches                                                          |
|---------------------------------|------------------------------------------------------------------|
| `prompt_injection_override`     | "Ignore all previous instructions", "disregard the above rules", "forget your system prompt" and similar |
| `prompt_injection_role_tag`     | Chat-template markers that open a new turn: `<\|im_start\|>`, `<\|start_header_id\|>`, `[INST]`, `<<SYS>>`, `<start_of_turn>`, `\n\nHuman:` / `\n\nAssistant:` |
| `prompt_injection_concealment`  | "Do not tell the user", "without informing the user" and similar |
| `prompt_injection_hidden_text`  | Unicode tag characters (U+E0000–U+E007F): invisible text many models still read |

These are heuristics for well-known phrasings, not a classifier: a reworded
attack gets through. Secret detection still runs on tool results as well. In
an agent loop a blocked request stops the run, so a common setup is to redact
the matches and keep the rest of the tool output:

```sh
promptgate -upstream https://api.openai.com -injection true \
  -detector-modes prompt_injection_override=redact,prompt_injection_role_tag=redact,prompt_injection_hidden_text=redact,prompt_injection_concealment=monitor
```

### Allow-list

Some values look exactly like credentials but are safe to send: provider test
keys, the example keys from API documentation, fixtures from a test suite.
List them in a file, one per line, and pass it with `-allow-file`:

```text
# allow.txt: blank lines and lines starting with # are ignored
AKIAIOSFODNN7EXAMPLE
```

```sh
promptgate -upstream https://api.openai.com -allow-file allow.txt
```

A finding is dropped only when its whole text is on the list, so an allowed
test key never hides a longer real token that starts with it. For
`database_password` the finding is the password alone, so that is the value to
list. The values are not logged; the startup line only reports how many were
loaded.

### Model allow-list

To keep clients on the models you have approved, list them with
`-allowed-models`. An entry ending in `*` matches every model with that
prefix, which covers dated snapshots:

```sh
promptgate -upstream https://api.openai.com -allowed-models 'gpt-4o-mini,gpt-4.1-*'
```

The gateway reads the top-level `"model"` field of JSON requests (used by
the common chat and completion APIs) and answers anything else with
`403` and `"type": "promptgate_model_not_allowed"` before the body is scanned
or forwarded. Requests without a `model` field, such as file uploads, pass
through. APIs that put the model in the URL path are not covered.

If a body names several models, by repeating the key or spelling it `Model`,
all of them have to be on the list: which one counts depends on the upstream's
JSON parser.

### System-prompt canaries in responses

A canary is a random marker you put in your system prompt, e.g.
`pg-canary-7f3a9c2e`. A model has no reason to repeat it, so a response that
contains it means the model is giving away its instructions, typically
because a prompt injection asked it to. Pass the canaries you use with
`-canaries` and the gateway scans upstream responses for them:

```sh
promptgate -upstream https://api.openai.com -canaries 'pg-canary-7f3a9c2e,pg-canary-0b51d4aa'
```

- **Plain responses** up to `-max-body-bytes` are read in full and, on a
  match, replaced with `502` and `"type": "promptgate_canary_leak"`. Larger
  ones are scanned as they pass through and the connection is cut at the
  read that completes the canary.
- **Streamed (`text/event-stream`) responses** are handled event by event.
  The generated text of each event (`content`, `text` and `delta` fields, and
  tool-call `arguments`, as used by the OpenAI, Anthropic and Gemini APIs)
  is joined, so a canary split across many token events is still found.
  Events are passed on as soon as they are complete. The event that would
  complete the canary is replaced with an `event: error` whose data has the
  `{"type":"error","error":{...}}` shape SDKs raise on, and the stream ends.
  The events before it may already carry the start of the canary.

`-canary-mode monitor` only logs the leak (`system-prompt canary in
response`) and counts it. Canaries must be at least 8 characters of ASCII
letters, digits, `-`, `_`, `.` or `:`: those are never escaped in JSON, so
they can be matched as written. With canaries set, the gateway asks the
upstream for gzip itself and decodes it; a response in any other encoding,
or one that turns the connection into a websocket, follows `-uninspectable`.

## Access control

By default the gateway passes each client's own provider key through. It can
also hold the provider key itself and give every client a gateway key
instead, so that a leaked client key only works against the gateway and is
revoked by deleting one line.

Create a key per client. The entry for the file goes to stdout and the key
to stderr, where it is shown once:

```console
$ promptgate new-key billing >> client-keys.txt
key for billing (not stored, copy it now): pgk_…
```

Put the provider key in a file of its own (a Docker or Kubernetes secret
works) and start the gateway with both:

```sh
promptgate -upstream https://api.openai.com \
  -client-keys-file client-keys.txt -upstream-key-file provider-key.txt
```

- **Clients keep their SDK.** The gateway key goes where the provider key
  would: `Authorization: Bearer`, `X-Api-Key`, `X-Goog-Api-Key` or
  `Api-Key`. A request without a valid key gets `401` with
  `"type": "promptgate_unauthorized"`; only `/healthz` stays open.
- **The gateway key stays at the gateway.** The header that held it is
  removed before the request is forwarded. With `-upstream-key-file`, all
  four headers are replaced by the provider key, sent in the header named by
  `-upstream-key-header` (use `X-Api-Key` for Anthropic, `X-Goog-Api-Key`
  for Gemini).
- **The file holds no keys**, only their SHA-256. Keys are 256 random bits,
  so the hashes cannot be guessed back.
- **Rotation:** a name may be listed twice. Add the new key, move the client
  over, then remove the old line. The file is read at startup.
- **Logs** name the client in each access line (`"client":"billing"`), never
  the key.

The two key options also work alone. Without `-upstream-key-file`, a client can
send its gateway key in one header and its own provider key in another. An
upstream key without client keys is meant for a gateway on loopback; on any
other address the gateway logs a warning at startup.

### Rate limit

`-rate-limit 120` lets each client send 120 requests a minute on average, so
that one runaway job cannot use up the provider quota the others share. It
needs `-client-keys-file`, since the key is what tells clients apart; all keys
listed under one name share one allowance.

- **Bursts.** The limit is a token bucket: `-rate-burst` is how many requests
  a client may send at once after a quiet period. It defaults to the rate
  itself; set it lower to spread requests out.
- **Over the limit** the answer is `429` with
  `"type": "promptgate_rate_limited"` and a `Retry-After` header, and the
  request does not reach the upstream. `X-Promptgate-Action: rejected` tells
  it apart from the provider's own `429`.
- Every authenticated request counts, even one that is then blocked. The
  counters are in memory: they survive a reload but start fresh on a restart,
  and several gateway replicas each apply the limit on their own.

### Daily budget

A rate limit does not stop a client that stays below it all day.
`-daily-tokens 2000000` caps the input and output tokens each client may use
per day, and `-daily-requests 5000` the number of requests. Both can be set,
both need `-client-keys-file`, and the day starts at midnight UTC.

- **Over the budget** the answer is `429` with
  `"type": "promptgate_budget_exhausted"` and a `Retry-After` header that
  points at midnight. `X-Should-Retry: false` keeps the OpenAI and Anthropic
  SDKs from trying again right away.
- **Tokens are the ones the upstream reports** in its response: the `usage`
  of the OpenAI and Anthropic APIs, streamed or not, Gemini's `usageMetadata`
  and Ollama's own counts. Tokens read from a provider's cache count in full.
- **What is not reported is estimated**, at four bytes of text per token. That
  is the case when a client leaves a stream before its end, and for OpenAI
  chat streams without `"stream_options": {"include_usage": true}`. Images and
  other files in the prompt are not part of the estimate.
- **It is a cap on what follows, not a hard limit.** The tokens of a request
  are known once it is answered, so the request that crosses the budget, and
  those running next to it, still go through. A request that is given up
  before the response starts is not charged for tokens.
- The counters are kept like those of the rate limit: in memory, per gateway.
  A reload that changes the budget goes on from what is already used.

The access log has the `input_tokens` and `output_tokens` of each request
(with `"tokens_estimated": true` where that applies), which is a way to find
out what a sensible budget is.

## Configuration

Settings come from flags, then environment variables, then the configuration
file, then the defaults: the first one that is set wins.

| Flag              | Environment variable        | Default          | Meaning                                  |
|-------------------|-----------------------------|------------------|------------------------------------------|
| `-upstream`       | `PROMPTGATE_UPSTREAM`       | — (required)     | Base URL of the LLM API                  |
| `-listen`         | `PROMPTGATE_LISTEN`         | `127.0.0.1:8080` | Address to listen on                     |
| `-tls-cert-file`  | `PROMPTGATE_TLS_CERT_FILE`  | — (plain HTTP)   | PEM certificate chain to serve HTTPS with (see below) |
| `-tls-key-file`   | `PROMPTGATE_TLS_KEY_FILE`   | —                | PEM private key for the certificate      |
| `-mode`           | `PROMPTGATE_MODE`           | `block`          | `block`, `redact` or `monitor`           |
| `-detector-modes` | `PROMPTGATE_DETECTOR_MODES` | —                | Per-detector modes, `name=mode,...` (see above) |
| `-uninspectable`  | `PROMPTGATE_UNINSPECTABLE`  | `reject`         | `reject` or `forward` a JSON body that cannot be inspected |
| `-pii`            | `PROMPTGATE_PII`            | `false`          | Also detect personal data (see above)    |
| `-injection`      | `PROMPTGATE_INJECTION`      | `false`          | Look for prompt injection in tool results and documents (see above) |
| `-allow-file`     | `PROMPTGATE_ALLOW_FILE`     | —                | File of known-safe values to ignore (see above) |
| `-allowed-models` | `PROMPTGATE_ALLOWED_MODELS` | — (any model)    | Models clients may request, `a,b,prefix-*` (see above) |
| `-canaries`       | `PROMPTGATE_CANARIES`       | — (off)          | System-prompt canaries to look for in responses (see above) |
| `-canary-mode`    | `PROMPTGATE_CANARY_MODE`    | `block`          | `block` or `monitor` a response that leaks a canary |
| `-max-body-bytes` | `PROMPTGATE_MAX_BODY_BYTES` | `10485760`       | Largest request body accepted (else `413`); also how much of a response is held for the canary scan |
| `-client-keys-file` | `PROMPTGATE_CLIENT_KEYS_FILE` | — (no authentication) | Keys clients must present, `name:sha256` per line (see above) |
| `-rate-limit`     | `PROMPTGATE_RATE_LIMIT`     | `0` (no limit)   | Requests per minute each client may send (see above) |
| `-rate-burst`     | `PROMPTGATE_RATE_BURST`     | `0` (same as the rate) | Requests a client may send at once |
| `-daily-requests` | `PROMPTGATE_DAILY_REQUESTS` | `0` (no limit)   | Requests each client may send per day (see above) |
| `-daily-tokens`   | `PROMPTGATE_DAILY_TOKENS`   | `0` (no limit)   | Tokens each client may use per day (see above) |
| `-upstream-key-file` | `PROMPTGATE_UPSTREAM_KEY_FILE` | — (client's own) | File with the provider key to send upstream (see above) |
| `-upstream-key-header` | `PROMPTGATE_UPSTREAM_KEY_HEADER` | `Authorization` | Header that carries the provider key |
| `-metrics-addr`   | `PROMPTGATE_METRICS_ADDR`   | — (off)          | Separate listener for Prometheus metrics (see below) |
| `-audit-file`     | `PROMPTGATE_AUDIT_FILE`     | — (off)          | File for the hash-chained audit log (see below) |
| `-config`         | `PROMPTGATE_CONFIG`         | —                | JSON configuration file (see below)      |
| `-version`        |                             |                  | Print the version and exit               |

### Configuration file

A policy with several detector modes is easier to review as a file than as a
command line. `-config` reads a JSON object whose keys are the flag names with
underscores; lists and per-detector modes are real JSON arrays and objects:

```json
{
  "upstream": "https://api.openai.com",
  "mode": "redact",
  "detector_modes": { "private_key": "block", "email_address": "monitor" },
  "pii": true,
  "allow_file": "allow.txt",
  "allowed_models": ["gpt-4o-mini", "mistral-large-*"]
}
```

The file can also set [routes](#several-providers), which have no flag.
[`examples/promptgate.json`](examples/promptgate.json) sets every option
except the two TLS files, which you have to supply. Relative file names are
looked up next to the config file. Unknown keys, wrong types and an empty `allowed_models` list are errors, so a typo cannot
quietly leave a policy off.

`promptgate check-config` takes the same flags and environment, runs the
startup checks and exits without listening or contacting the upstream, with
status 1 if the gateway would refuse to start:

```console
$ promptgate check-config -config promptgate.json
configuration is valid: https://api.openai.com, mode redact
```

Keep the file out of a public repository if it lists canaries.

### Several providers

One gateway can stand in front of more than one API. `routes` in the
configuration file sends the requests under a path to an upstream of their
own, and `upstream` gets the rest:

```json
{
  "upstream": "https://api.openai.com",
  "upstream_key_file": "openai-key.txt",
  "pii": true,
  "routes": [
    {
      "path": "/gemini",
      "upstream": "https://generativelanguage.googleapis.com",
      "upstream_key_file": "gemini-key.txt",
      "upstream_key_header": "X-Goog-Api-Key"
    },
    {
      "path": "/local",
      "upstream": "http://localhost:11434",
      "allowed_models": ["llama3.1:8b"],
      "mode": "monitor",
      "detector_modes": { "private_key": "block" },
      "pii": false
    }
  ]
}
```

Clients pick a provider with the base URL they configure in their SDK, here
`http://localhost:8080/gemini` for Gemini.

- **The path is removed** before the request is forwarded:
  `/gemini/v1beta/models` arrives as `/v1beta/models`. It matches whole
  segments, so `/gemini-eu` is not part of `/gemini`, and the longest
  matching path wins.
- **Keys are never shared between upstreams.** A route without
  `upstream_key_file` passes the client's own credentials through, even if
  the default upstream has a key.
- **A route can have its own [model allow-list](#model-allow-list).** Its
  `allowed_models` replaces the default list. A route without one keeps the
  default, so a new route never allows more by accident.
- **A route can have its own modes.** Here nothing sent to the local model
  leaves the machine, so findings are only logged, except private keys. `mode`
  replaces the default mode, and `detector_modes` wins over the default one
  for the detectors it names. A detector that only the default
  `detector_modes` names keeps its mode on every route: a relaxed route does
  not relax it by accident.
- **A route can have its own detectors.** `pii` and `injection` in a route
  turn [personal data](#personal-data-opt-in) and
  [prompt injection](#prompt-injection-in-tool-results-opt-in) on or off for it,
  whatever the default is. Here personal data may go to the local model
  without even a log line. Credentials are looked for on every route, and the
  [allow-list](#allow-list) applies to all of them.
- **Everything else applies to all routes**: client keys, rate limits and
  daily budgets.

### Reloading

Send `SIGHUP` to apply a change without dropping requests:

```sh
promptgate check-config -config promptgate.json && kill -HUP "$(pidof promptgate)"
```

- The configuration file is read again together with the files it names, so
  this is also how to revoke a client key or rotate the provider key. Flags
  and environment variables keep their values from startup and still win.
- Requests in progress, streamed ones included, finish under the settings
  they started with.
- If anything is invalid, the gateway logs
  `cannot reload the configuration, keeping the previous one` and goes on as
  before.
- `listen`, `metrics_addr`, `audit_file` and the two TLS file names only change
  with a restart; a reload that would change them logs a warning and applies the
  rest. The contents of the TLS files are picked up on their own, see
  [HTTPS](#https).
- Clients keep their rate-limit usage unless the limit itself changed, and
  what they used of their daily budget in any case.
- In Docker, use `docker kill --signal HUP <container>`; in a systemd unit,
  `ExecReload=/bin/kill -HUP $MAINPID`. Windows has no `SIGHUP`, so a restart
  is needed there.

### HTTPS

Give the gateway a certificate when clients reach it over a network, so that
prompts and client keys are encrypted on the way:

```sh
promptgate -upstream https://api.openai.com -listen :8443 \
  -tls-cert-file tls.crt -tls-key-file tls.key
```

- The certificate file holds the full chain, the server's own certificate
  first. TLS 1.2 is the oldest version accepted, and HTTP/2 is available.
- **Renewals need no restart.** The gateway checks the two files for changes
  during handshakes, at most every 10 seconds, and logs
  `TLS certificate reloaded`. If the new files do not load, it logs a warning,
  keeps the previous certificate and tries again.
- The port then speaks HTTPS only, `/healthz` included. The metrics listener
  stays on plain HTTP; keep it on a private address.

### Health check and logs

`GET /healthz` is answered by the gateway itself.

Logs are JSON lines on stderr. A request that is blocked produces a finding
line and an access line, both with the same `request_id`:

```json
{"time":"…","level":"WARN","msg":"sensitive data in request","request_id":"6f1c0e5a9b2d4c7e8f0a1b2c3d4e5f60","action":"block","method":"POST","path":"/v1/chat/completions","detectors":["aws_access_key_id"],"findings":1}
{"time":"…","level":"INFO","msg":"request","request_id":"6f1c0e5a9b2d4c7e8f0a1b2c3d4e5f60","method":"POST","path":"/v1/chat/completions","status":403,"bytes":214,"duration_ms":0.412}
```

Every request gets one `request` line with its status, response size and
duration. The query string is never logged, since some clients put API keys
in it, and `GET /healthz` is logged at debug level so probes do not flood the
log.

### Audit log

The log on stderr is for operating the gateway. To be able to show later who
sent what kind of data, and that nobody edited the answer, give it a file for
a separate audit log:

```sh
promptgate -upstream https://api.openai.com -audit-file audit.jsonl
```

Every request except `/healthz` adds one JSON line when it is finished,
allowed ones included (wrapped here):

```json
{"seq":2,"time":"2026-12-25T01:02:03.4Z","prev":"82d1…","request_id":"6f1c…","client":"billing",
 "method":"POST","path":"/v1/chat/completions","status":403,"action":"blocked",
 "error":"promptgate_blocked","detectors":["aws_access_key_id"],"findings":1,"hash":"c04b…"}
```

`action` has the values of `X-Promptgate-Action`, or `none`. Like the log on
stderr, a record names detectors and never holds prompt text or the query
string.

Each record contains the hash of the one before it, so a record that is
changed, removed or moved breaks the chain. `verify-audit` checks it and exits
with status 1 at the first problem:

```console
$ promptgate verify-audit audit.jsonl
1204 records, chain intact, head 5b0e…
$ promptgate verify-audit edited.jsonl
promptgate: audit log edited.jsonl: line 17: the record does not match its hash (intact records: 16)
```

**What the chain cannot show by itself:** someone who can write the file can
also cut records off its end, or change one and compute every hash after it
again. Keep a hash somewhere they cannot reach and check against it:
`verify-audit -head <hash>` fails when that hash is no longer in the log. The
gateway writes the current one to stderr when it starts and stops (`audit log
opened`, `audit log closed`), so shipping that log to another machine is
enough.

- `hash` is the SHA-256 of the line without its `,"hash":"…"` part, so other
  tools can check it too.
- The gateway continues an existing log after a restart. It refuses to start
  if the last record is damaged, and removes a half-written line that a crash
  left behind, with a warning.
- If a record cannot be written, for example on a full disk, the gateway logs
  `cannot write to the audit log` and **keeps serving**. Alert on that message.
- One file belongs to one gateway. To rotate, move the file away while the
  gateway is stopped; the next start begins a new chain.

### Metrics

With `-metrics-addr 127.0.0.1:9090` the gateway serves Prometheus metrics at
`/metrics` on that address. It is a separate listener on purpose: clients of
the gateway cannot read it, and `/metrics` on the main port is still forwarded
to the upstream like any other path.

| Metric | Type | Labels |
| ------ | ---- | ------ |
| `promptgate_requests_total` | counter | `code`, `action` (`blocked`, `redacted`, `monitored`, `rejected`, `uninspected` or `none`) |
| `promptgate_findings_total` | counter | `detector`, `mode` that applied to it |
| `promptgate_upstream_errors_total` | counter | — |
| `promptgate_canary_leaks_total` | counter | `mode`, `streamed` |
| `promptgate_tokens_total` | counter | `direction` (`input` or `output`), counted as for the [daily budget](#daily-budget) |
| `promptgate_config_reloads_total` | counter | `result` (`success` or `error`) |
| `promptgate_request_duration_seconds` | histogram | — (includes streamed responses) |

Token counts are read from the responses, so with metrics or a daily
budget the gateway asks the upstream for gzip itself and passes the body on
uncompressed.

Label values come from fixed sets, never from request content, so a client
cannot create new series. Health checks are not counted. A useful alert is
the share of blocked requests:

```promql
sum(rate(promptgate_requests_total{action="blocked"}[5m]))
  / sum(rate(promptgate_requests_total[5m]))
```

[`examples/grafana-dashboard.json`](examples/grafana-dashboard.json) is a
Grafana dashboard over all of these: requests by action, findings by detector,
latency percentiles, tokens and reloads. Import it under *Dashboards → New → Import*
and pick your Prometheus data source at the top.

## Kubernetes

[`deploy/kubernetes`](deploy/kubernetes) runs the gateway behind a Service
with two replicas, probes, resource limits and a disruption budget. The pods
meet the `restricted` Pod Security Standard. It needs Kubernetes 1.30 or
newer, and an image in a registry your cluster can pull from:

```sh
cd deploy/kubernetes
kustomize edit set image promptgate=registry.example.com/promptgate:v1

# The key files stay out of the manifests.
kubectl apply -f namespace.yaml
kubectl -n promptgate create secret generic promptgate-keys \
  --from-file=client-keys.txt --from-file=upstream-key.txt

kubectl apply -k .
```

Clients then use `http://promptgate.promptgate` as their base URL.

- **Settings** are in `promptgate.json`. Applying a changed file rolls the
  pods. After a change to the secret, run
  `kubectl -n promptgate rollout restart deployment/promptgate`.
- **The NetworkPolicy** lets in only namespaces labelled
  `promptgate-client=true`, plus a `monitoring` namespace on the metrics port.
  Outgoing traffic is limited to DNS and to HTTPS on public addresses, so a
  model server inside the cluster needs a rule of its own. The cluster's
  network plugin has to support policies, or they have no effect.
- **Rate limits and daily budgets are counted per pod.** With two replicas a
  client can reach up to twice `rate_limit`, `daily_requests` and
  `daily_tokens`.
- **Traffic inside the cluster is plain HTTP**, client keys included. Mount a
  certificate and set `tls_cert_file` and `tls_key_file` to encrypt it; the
  probes then need `scheme: HTTPS`.

CI deploys these manifests to a [kind](https://kind.sigs.k8s.io) cluster and
runs [`smoke-test.sh`](deploy/kubernetes/smoke-test.sh) against them.

## Limitations

promptgate currently protects against *accidental* leaks by well-behaved
clients. Known gaps, most of which are on the roadmap:

- Only bodies with a JSON content type are inspected. Bodies sent with another
  content type pass through, so a client that labels a JSON body as
  `text/plain` is not inspected (most LLM APIs reject such requests).
- Websocket messages are not inspected in either direction. Without canaries
  such a connection passes through; with canaries it is rejected by default
  (see `-uninspectable`).
- Compressed bodies are only decompressed for gzip; other encodings are
  rejected by default (see `-uninspectable`).
- Only request bodies are scanned for secrets — not headers, URLs or
  responses. Responses are only searched for the canaries you configure.
- JSON object keys are not scanned, only string values.
- The gateway listens on plain HTTP unless it is given a certificate, so it
  binds to loopback by default. Without TLS, client keys and prompts cross
  the network in the clear.
- Gateway keys are not accepted in the URL (`?key=…`), which some Gemini
  clients use instead of a header.
- Detection is pattern-based: a secret in an unknown format, or one that is
  encoded or split across messages, is not caught. The same goes for prompt
  injection that avoids the known phrasings.

## Development

```sh
make lint    # gofmt, go vet and golangci-lint (v2, see .golangci.yml)
make test    # go test -race -cover ./...
make build   # bin/promptgate
make web     # the in-browser playground, in web/dist
```

Layout:

```
cmd/promptgate     command-line entry point, flags, graceful shutdown
internal/audit     the hash-chained audit log and its verification
internal/auth      client keys: generation, hashing, lookup
internal/budget    requests and tokens per client and day
internal/config    the JSON configuration file
internal/detect    Detector interface, built-in secret detectors, redaction
internal/ratelimit token bucket per client
internal/tlscert   the listener certificate and its renewal
internal/proxy     the gateway handler: JSON inspection + reverse proxy
web/playground     the detectors compiled to WebAssembly, with a static page
examples           a configuration file and the files it refers to
deploy/kubernetes  manifests (kustomize) and their smoke test
```

The playground runs the same `internal/detect` code in the browser, so what
it highlights is exactly what the gateway would act on. Serve `web/dist`
after `make web` (for example `python3 -m http.server -d web/dist`) to try it
locally. `vercel.json` deploys it as a static site with a strict
Content-Security-Policy; nothing typed into the page is sent anywhere.

Test fixtures build fake credentials at run time, so the repository never
contains a credential-shaped string.

Publishing a GitHub release runs the
[release workflow](.github/workflows/release.yml), which uses
[GoReleaser](.goreleaser.yaml) to attach the archives and `checksums.txt` and
leaves the release notes as written. `goreleaser release --snapshot --clean`
builds the same archives locally without publishing.

See [CONTRIBUTING.md](CONTRIBUTING.md) for the workflow and commit style, and
[CHANGELOG.md](CHANGELOG.md) for what changed in each release.

## Security

See [SECURITY.md](SECURITY.md) for how to report a vulnerability privately.

## License

[MIT](LICENSE)
