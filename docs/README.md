# Architecture owner register

This is the canonical scope register referenced by
[ARCHITECTURE_INDEX.md](../ARCHITECTURE_INDEX.md).
The [maintainer evidence](../MAINTAINERS.md) is the current appointment
record. Review routing in [CODEOWNERS](../.github/CODEOWNERS) does not
establish delegated architecture or amendment authority.

| Scope | Owner | Source |
| --- | --- | --- |
| Core primitives and storage | NOT_ESTABLISHED | [Core](../crates/kappa-core/Cargo.toml), [redb](../crates/kappa-store-redb/Cargo.toml) |
| Server and protocol modules | NOT_ESTABLISHED | [Workspace](../Cargo.toml), [server](../crates/kappa-server/Cargo.toml) |
| Identity, transport and reconciliation | NOT_ESTABLISHED | [Identity](../crates/kappa-module-identity/Cargo.toml), [transport](../crates/kappa-transport-veilid/Cargo.toml), [reconciliation](../crates/kappa-reconcile/Cargo.toml) |
| Qualification and conformance | NOT_ESTABLISHED | [Verification](../VERIFICATION.md), [feature suites](../features/README.md) |

These scopes map existing sources and do not appoint an owner. Follow
[governance](../GOVERNANCE.md) for decisions, review and escalation.
No accepted decision coverage or effective provider enforcement is asserted.
