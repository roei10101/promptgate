# Roadmap

promptgate grows in small, tested steps. Each item is meant to be one focused
change that leaves `main` green. Items are done roughly in order; the list is
revised as the design becomes clearer.

## Milestone 1 — Core gateway

- [x] Reverse proxy to a configurable upstream, with streaming pass-through
- [x] Detector interface and built-in secret detectors (AWS, GitHub, Slack, LLM API keys, JWT, PEM private keys)
- [x] JSON body inspection with `block`, `redact` and `monitor` modes
- [x] Health endpoint, structured logs, graceful shutdown
- [x] CI: gofmt, vet, race-enabled tests, build
- [x] Run golangci-lint in CI
- [x] Request IDs: generate or propagate `X-Request-Id` and include it in logs and error responses
- [x] Access log line per request (method, path, status, duration, bytes)
- [x] Inspect compressed request bodies (`Content-Encoding: gzip`)
- [x] Decide and document the policy for bodies that cannot be inspected (fail-open vs. fail-closed flag)

## Milestone 2 — Detection depth

- [x] More credential detectors (Google API keys, Stripe keys, npm/PyPI tokens, database URLs with passwords)
- [x] PII detectors: e-mail addresses, phone numbers, payment card numbers with Luhn check
- [x] Per-detector actions (e.g. block private keys, redact e-mail addresses)
- [x] Allow-list for known-safe values (test keys, documentation examples)
- [x] Prompt-injection heuristics for tool results and retrieved documents
- [x] Scan responses, including streamed (SSE) responses, for leaked system-prompt canaries
- [x] Benchmarks for the detectors and the proxy hot path (`make bench`)

## Milestone 3 — Policy and configuration

- [x] Configuration file (JSON) with validation and a `promptgate check-config` command
- [x] Multiple upstreams with path-based routing
- [x] Model allow-list per route
- [x] Modes per route, for all detectors or single ones
- [x] Detectors per route
- [ ] Policies per client
- [x] Model allow-list (reject requests for models that are not approved)
- [x] Hot reload of configuration on SIGHUP

## Milestone 4 — Access control and limits

- [x] Gateway API keys for clients (hashed at rest), separate from the upstream credential
- [x] Inject the upstream credential at the gateway so clients never hold it
- [x] Rate limiting per client (token bucket)
- [x] Token and request budgets per client
- [x] TLS listener that picks up renewed certificates

## Milestone 5 — Observability

- [x] Prometheus metrics endpoint (requests, findings by detector, latency histograms, upstream errors)
- [x] Audit log as a separate tamper-evident JSONL stream (hash-chained)
- [x] Example Grafana dashboard
- [ ] OpenTelemetry traces

## Milestone 6 — Packaging and deployment

- [x] Dockerfile (distroless, non-root) and image build in CI
- [x] Tagged releases with cross-compiled binaries and checksums
- [x] Kubernetes manifests with probes, resource limits and a NetworkPolicy
- [ ] Helm chart
- [ ] SBOM and image vulnerability scan in CI
- [ ] End-to-end test against a local model server in CI
