# Architecture index

Source navigation for the current workspace, not a new implementation
contract or proof of runtime conformance.

| Area | Source |
| --- | --- |
| Workspace and dependency boundaries | [Cargo.toml](Cargo.toml), [CLAUDE.md](CLAUDE.md) |
| Core primitives and storage | [Core](crates/kappa-core/Cargo.toml), [redb](crates/kappa-store-redb/Cargo.toml) |
| Server and operational boundary | [Server](crates/kappa-server/Cargo.toml), [README](README.md) |
| Registry and identity interfaces | [OCI](crates/kappa-module-oci/Cargo.toml), [distribution](crates/kappa-module-distribution/Cargo.toml), [identity](crates/kappa-module-identity/Cargo.toml) |
| Other protocol modules | [Git](crates/kappa-module-git/Cargo.toml), [S3](crates/kappa-module-s3/Cargo.toml), [Nix](crates/kappa-module-nix/Cargo.toml), [AT Protocol](crates/kappa-module-atproto/Cargo.toml), [passkey](crates/kappa-module-passkey/Cargo.toml) |
| Additional workspace components | [transport](crates/kappa-transport-veilid/Cargo.toml), [AKD](crates/kappa-akd/Cargo.toml), [reconciliation](crates/kappa-reconcile/Cargo.toml), [types](crates/kappa-types/Cargo.toml) |
| Qualification | [Conformance crate](crates/kappa-conformance/Cargo.toml), [feature suites](features/README.md), [verification](VERIFICATION.md) |

The linked sources retain their existing authority. The workspace manifest
at the inspected base declares 16 members; historical architecture counts in
the agent guidance are not a substitute for that manifest. Presence of a
crate does not establish a complete, enabled or deployed capability.

See the canonical [architecture owner register](docs/README.md) and
[governance](GOVERNANCE.md) for ownership and decision routing. Scoped
appointments and accepted decision coverage are not established by this index.
