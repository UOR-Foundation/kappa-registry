# Verification

This map preserves the existing engineering requirements, without changing
their applicability or supplying an alternative acceptance path.

| Boundary | Existing source |
| --- | --- |
| Local toolchain | [flake.nix](flake.nix), [AGENTS.md](AGENTS.md), [CLAUDE.md](CLAUDE.md) |
| Precommit quality and integration checks | [CLAUDE.md](CLAUDE.md), [Justfile](Justfile) |
| Public interface and BDD checks | [AGENTS.md](AGENTS.md), [features/README.md](features/README.md) |
| Pre-PR protocol conformance | [OCI script](scripts/oci-conformance.sh), [Kappa script](scripts/conformance.sh), [CLAUDE.md](CLAUDE.md) |
| Hosted qualification | [CI workflow](.github/workflows/ci.yml) |

Use the Nix-provided toolchain and preserve the precommit commands listed in
CLAUDE.md: formatting, Clippy with warnings denied, workspace tests, server
smoke and operational tests. Both protocol conformance scripts must pass
before a PR. Apply the additional interface checks in AGENTS.md when relevant.

The feature-suite record identifies an existing BDD target integration gap.
Do not infer that workspace test success establishes execution of that target.
Historical conformance counts and successful checks on other revisions do
not establish current acceptance. Record actual commands and revision-bound
results, including missing or failed checks, in the associated issue or PR.
