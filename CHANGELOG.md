# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `mode` and `detector_modes` in a route of the configuration file, for
  example to only log what is sent to a model on the same machine. Detectors
  that the default `detector_modes` names keep their mode on every route
  unless the route names them too.
- `pii` and `injection` in a route turn these detectors on or off for it, for
  example to look for personal data only in what leaves the machine. The
  default `detector_modes` may now name a detector that runs on a route only.
- `-daily-requests` and `-daily-tokens` (`PROMPTGATE_DAILY_REQUESTS`,
  `PROMPTGATE_DAILY_TOKENS`) cap what each client may use per day. Tokens are
  read from the upstream's responses, or estimated where it reports none.
- The access log has the token counts of a request, and
  `promptgate_tokens_total` adds them up. The example dashboard shows them.

### Changed

- With metrics or a daily budget, responses reach the client uncompressed: the
  gateway has to read them to count tokens.

### Fixed

- With canaries set, a websocket upgrade hung without an answer. It now
  follows `-uninspectable`: refused with `502` by default, or passed through
  unscanned.

## [0.5.0] - 2026-12-29

### Added

- HTTPS listener with `-tls-cert-file` and `-tls-key-file`
  (`PROMPTGATE_TLS_CERT_FILE`, `PROMPTGATE_TLS_KEY_FILE`). Renewed files are
  picked up without a restart; if they do not load, the previous certificate
  stays in use.
- `SIGHUP` reloads the configuration file and the files it names without
  dropping requests. An invalid configuration is logged and the previous one
  stays in effect. `promptgate_config_reloads_total` counts both outcomes.
- An example Grafana dashboard for the metrics
  (`examples/grafana-dashboard.json`).
- Audit log with `-audit-file` (`PROMPTGATE_AUDIT_FILE`): one JSON line per
  request with the client, the action taken and the detectors that matched.
  Records are hash-chained, and `promptgate verify-audit` finds the first one
  that was changed, removed or moved.
- `routes` in the configuration file sends requests under a path prefix to
  other upstreams, each with its own provider key. A route without a key
  passes the client's credentials through; it never gets the default
  upstream's key.
- `allowed_models` in a route replaces the default model allow-list for it.
- Kubernetes manifests in `deploy/kubernetes`: a hardened Deployment with
  probes and resource limits, a Service, a PodDisruptionBudget and a
  NetworkPolicy.

### Changed

- The `upstream request failed` log line names the upstream host.
- `SIGHUP` no longer ends the process.
- Errors of the HTTP server itself, such as failed TLS handshakes, are now
  JSON log lines like everything else.

### Fixed

- `promptgate_upstream_errors_total` and `promptgate_canary_leaks_total` are
  exported as 0 from the start. They used to appear with the first event, and
  Prometheus' `increase()` and `rate()` do not see that one.
- A streamed response that arrives with a `Content-Length` and is stopped at a
  canary now ends with the whole error event. The stale length used to cut the
  connection instead.
- `promptgate -version` prints the module version when installed with
  `go install`, instead of `dev`.

### Security

- The model allow-list checks every `model` key of a request. A body with two
  of them, or with `Model` next to `model`, was judged by the last one, while
  the upstream may have used the other. This affects v0.3.0 and v0.4.0 when
  an allow-list is set.

## [0.4.0] - 2026-12-23

### Added

- Opt-in prompt-injection heuristics for tool results and retrieved
  documents (`-injection`, `PROMPTGATE_INJECTION`): instruction overrides,
  chat-template role tags, "do not tell the user" concealment and hidden
  Unicode tag characters. They only run inside OpenAI tool messages and
  `function_call_output` items, Anthropic `tool_result`, `document` and
  `search_result` blocks, and Gemini `functionResponse` parts.
- JSON configuration file with `-config` (`PROMPTGATE_CONFIG`). Flags and
  environment variables override it; unknown keys are errors.
- `promptgate check-config` runs the startup checks on the flags,
  environment and configuration file and exits without listening.
- Client authentication with `-client-keys-file`
  (`PROMPTGATE_CLIENT_KEYS_FILE`): requests without a gateway key get `401`
  `promptgate_unauthorized`, and access log lines name the client. The file
  stores SHA-256 hashes; `promptgate new-key <client>` creates entries.
- `-upstream-key-file` and `-upstream-key-header` make the gateway send the
  provider key itself, replacing any credential in the client's request.
- Rate limit per client with `-rate-limit` (requests per minute) and
  `-rate-burst`: requests over the limit get `429` `promptgate_rate_limited`
  with a `Retry-After` header and never reach the upstream.

### Fixed

- `-h` no longer prints values taken from `PROMPTGATE_*` environment
  variables, which included the canaries.

## [0.3.0] - 2026-12-20

### Added

- Detectors for Google API keys, Stripe secret and restricted keys, npm and
  PyPI tokens, and passwords embedded in database connection URLs.
- Opt-in personal-data detection (`-pii`): e-mail addresses, international
  phone numbers and payment card numbers validated with the Luhn check.
- In-browser playground: the detectors compiled to WebAssembly, deployed as a
  static site at <https://promptgate.roeiduenyas.dev>.
- Per-detector actions with `-detector-modes` (`PROMPTGATE_DETECTOR_MODES`),
  e.g. `private_key=block,email_address=redact`. The strictest action among
  a request's findings applies.
- Allow-list for known-safe values with `-allow-file`
  (`PROMPTGATE_ALLOW_FILE`): test keys and documentation examples listed
  there are never reported. Matching is on the whole finding.
- Model allow-list with `-allowed-models` (`PROMPTGATE_ALLOWED_MODELS`):
  JSON requests for any other model are rejected with `403`
  `promptgate_model_not_allowed`; entries ending in `*` match a prefix.
- Dockerfile for a distroless, non-root container image (`0.0.0.0:8080`
  inside the container); CI builds it and smoke-tests `/healthz`.
- Prometheus metrics on a separate listener with `-metrics-addr`
  (`PROMPTGATE_METRICS_ADDR`, off by default): requests by status and
  action, findings by detector and mode, upstream errors and a request
  duration histogram. No third-party dependencies.
- System-prompt canary detection in responses with `-canaries`
  (`PROMPTGATE_CANARIES`) and `-canary-mode` (`block` or `monitor`).
  Plain responses that leak a canary are replaced with `502`
  `promptgate_canary_leak`; streamed (SSE) responses are scanned event by
  event, so a canary split across tokens is caught, and end with an
  `error` event. Leaks are counted in `promptgate_canary_leaks_total`.

### Changed

- The `action` field of the "sensitive data in request" log line is the
  action taken for that request, which can differ from `-mode` when
  per-detector modes are set.

## [0.2.0] - 2026-12-07

### Added

- `X-Request-Id` is generated or propagated and included in logs and error
  responses.
- One structured access-log line per request (method, path, status,
  duration, bytes).
- `-uninspectable` flag to choose between rejecting and forwarding bodies
  that cannot be inspected.

### Changed

- **Breaking:** JSON bodies that cannot be inspected are now rejected by
  default instead of being forwarded unchecked.

### Fixed

- Request bodies sent with `Content-Encoding: gzip` are decompressed and
  inspected instead of passing through.

## [0.1.0] - 2026-11-26

### Added

- Reverse proxy that inspects every string in JSON request bodies before
  forwarding them to the upstream LLM API.
- `block`, `redact` and `monitor` modes.
- Built-in detectors for AWS, GitHub, Slack and LLM provider API keys, JWTs
  and PEM private keys.
- Health endpoint, structured logs and graceful shutdown.
- Release binaries built with GoReleaser.

[Unreleased]: https://github.com/roei10101/promptgate/compare/v0.5.0...HEAD
[0.5.0]: https://github.com/roei10101/promptgate/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/roei10101/promptgate/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/roei10101/promptgate/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/roei10101/promptgate/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/roei10101/promptgate/releases/tag/v0.1.0
