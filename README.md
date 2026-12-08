# loxi-orchestrator
Domain-independent distributed execution, scheduling, leases and recovery (Rust)

LOXI V1 infrastructure service: authenticated registry, exact-profile scheduling,
durable fenced admission, single-attempt dispatch and correlated recovery.
See [the V1 contract and offline verification](docs/ORCHESTRATOR-V1.md).
LOXI-40 F1 adds authenticated observation and original settlement readback;
see [F1 boundary and journal V2 compatibility](docs/GRID-OBSERVATION-F1.md).
LOXI-40 F2 adds the local live-effect and signed-ticket acceptance boundary;
see [F2 local-only scope and integration gates](docs/GRID-LIVE-GATE-F2.md).
This is a local Rust API with an injected transport, not a production network
server or worker SDK. Core is pinned to its reviewed Git commit.
