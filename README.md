# loxi-orchestrator
Domain-independent distributed execution, scheduling, leases and recovery (Rust)

LOXI V1 infrastructure service: authenticated registry, exact-profile scheduling,
durable fenced admission, single-attempt dispatch and correlated recovery.
See [the V1 contract and offline verification](docs/ORCHESTRATOR-V1.md).
This is a local Rust API with an injected transport, not a production network
server or worker SDK. Core is pinned to its reviewed Git commit.
