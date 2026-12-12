# Contributing

Bug reports, new detectors and fixes for bypasses are all welcome. For a
security problem, please follow [SECURITY.md](SECURITY.md) instead of opening
a public issue.

## Development setup

You need Go (the version in `go.mod`) and
[golangci-lint v2](https://golangci-lint.run/welcome/install/).

```sh
make lint    # gofmt, go vet and golangci-lint
make test    # go test -race -cover ./...
make build   # bin/promptgate
make web     # the WebAssembly playground, in web/dist
```

CI runs the same targets on every push and pull request; a change is ready
for review when they pass locally.

## Adding a detector

1. Add the detector to `internal/detect` with a pattern that is as specific as
   the credential format allows. Prefer a known prefix or checksum over a
   generic "long random string" match; false positives block real traffic.
2. Build test credentials at run time (see the existing tests) so the
   repository never contains a credential-shaped string.
3. Cover both a match and a near miss that must not match.
4. List the detector in the README's *Detectors* table.

## Pull requests

- Keep each pull request to one change and each commit to one logical step.
- Use [Conventional Commits](https://www.conventionalcommits.org), as in the
  existing history: `feat(detect): ...`, `fix(proxy): ...`, `docs: ...`.
  Explain *why* in the body when it is not obvious from the subject.
- Add a line to the *Unreleased* section of [CHANGELOG.md](CHANGELOG.md) for
  anything a user would notice.
