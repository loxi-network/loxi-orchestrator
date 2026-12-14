# loxi-orchestrator
Domain-independent distributed execution, scheduling, leases and recovery (Rust).

LOXI-75 C2 candidate: authenticated Node snapshots, exact-profile admission,
separate Grid and Node custody, exact provider duration policy, optional
barrier-based execution cap distinct from Dd, and correlated settlement/recovery. See the [Grid contract](docs/ORCHESTRATOR-V1.md),
[authenticated readback (F1)](docs/GRID-OBSERVATION-F1.md), and
[local effect boundary (F2)](docs/GRID-LIVE-GATE-F2.md).

This is a local Rust API with injected privileged authorities and transport,
not a production Network Server or Execution Server. The mandatory external
recovery custody interface must durably bind the original preimage before
Pending; no preimage travels in assignment or start. Physical custody, real
process stop, external trust integrations and consumer alignment remain
separate integration gates. Core is pinned to its reviewed Git commit.

Development and QA use the exact Rust 1.100.1 toolchain pinned in
`rust-toolchain.toml`. Install it explicitly without changing the global
default; use the existing Cargo cache with locked, offline resolution.
