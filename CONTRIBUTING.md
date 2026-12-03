# Contributing

Thanks for your interest in `can-i-lose-data`. Bug reports, new data-loss
paths, false results and documentation fixes are all welcome.

## Before you start

- For anything larger than a small fix, please open an issue first so we can
  agree on the approach.
- A wrong verdict is the most valuable kind of report. Please include the
  manifests (or a minimal reproduction), the command you ran, what the tool
  said, and what you expected. A false **SAFE** is treated as a serious bug.

## Development

You need Go 1.26 or newer. Optional: `kind` for the end-to-end test and
Python 3 for mutation testing.

```sh
make test       # unit, golden and property tests
make race       # with the race detector
make cover      # fails unless every statement is covered
make fuzz       # fuzz the manifest parser and the analysis
make mutation   # plant bugs in a copy of the code; the tests must catch them
make e2e        # against a throwaway kind cluster with its own kubeconfig
```

## Quality bar

Every change to the analysis needs:

1. **The rule written down first.** Add or update the rule and its test
   scenarios in [docs/DESIGN.md](docs/DESIGN.md), with a source for any
   Kubernetes behaviour it relies on (docs, KEP or code).
2. **A test for the new path and a control case** that must stay SAFE, so the
   rule cannot quietly become too broad.
3. **100% coverage.** CI fails below it. Code that no input can reach should
   be removed rather than tested around.
4. **Golden files updated on purpose.** If the output changes, run
   `go test ./cmd/... -update` and review the diff.

CI runs formatting, `go vet`, the tests with the race detector, coverage,
short fuzzing, `golangci-lint`, `govulncheck`, and the end-to-end test that
compares every RBAC answer with a real API server.

## Releases

1. Add a `## [X.Y.Z] - YYYY-MM-DD` section to `CHANGELOG.md`; it becomes the
   release notes.
2. Run `make release-check` to build every archive locally.
3. Tag and push: `git tag vX.Y.Z && git push origin vX.Y.Z`.

The release workflow then tests again and publishes the archives, checksums,
SBOMs, the container image and signed build provenance, updates the
Homebrew tap and opens a pull request to the Krew index.

## Commit messages

Use the imperative mood and explain *why* in the body, for example
"Count patch on a claim as forging an owner". Keep one logical change per
commit.

## Code of conduct

Be kind and assume good intent. Harassment of any kind is not accepted.
