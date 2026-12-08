# LOXI-40 F2 — local live effects and canonical ticket acceptance

## Scope and exact references

| Component | Commit | Tree |
| --- | --- | --- |
| Approved F1 base | 72083cf9940a8c63170d5d382eaad746c56c6b8a | e776d02dd22f3c88f35d94c3266cbbe9217fb0bf |
| Core | 9313bd761f96da1b609326ef77dedbc1bc24bbb5 | b1aa5a834e1fd338fe98ddc09c1f5070f3785fd0 |
| Architect SDK | 4ac65d21b5f8e06bb430722b9ce479802e6c562a | ffd203833dc0d36b55def998c0579c00c0051979 |
| Worker SDK | 11aaf74d3437f41ca42972d66b5d5fbad6a7b5ec | aec6468c351098ea2eadcfda7cb33c145dffb16a |
| AI Architect | 6c23efeed9c08899cfd94a0d1b5b4c17653212fd | ad5592871f7898bc14a45c46716c38f7d5ab63e6 |
| AI Worker B2 | 2aebb066885791589d5ec049b90fd3f3079e767a | 13d71b0468f29a3e8cd6fcbe7077bc760b5858db |

F1's private journal V2, original proof/receipt, compatibility and Core wire
remain byte-compatible and unchanged. No new wire credential, routing,
ranking, retry, fallback or automatic release. F2 is an in-process privileged
local boundary, not an implementation of a remote SDK or a production runtime.

## Supported local delivery

The new supported flow is `admit` -> `dispatch_local_once` -> independently
authenticated original assignment -> explicit F2 operation. Local dispatch
uses the existing durable single-intent dispatch transaction and a concrete
private in-process queue entry containing the original hold and intent;
the task, grant, admission and recovery secret remain in Grid's live state.
There is no injected transport/executor callback in this enqueue, no
reentrant lock acquisition and no detached start permit. An enqueue result
means acceptance into that local queue only, not worker execution, data
authorization, a positive stop or proof of release.

F2 requires both the durable Dispatched/enqueued row and the matching
private local queue entry; a legacy `dispatch_once` with an arbitrary
trusted Transport cannot enter the new effect flow. Neither dispatch path
can run again for the same intent. Legacy callers retain their original
trusted transport/filesystem assumptions. F1 observations are readback,
not invocation rights. This local handoff does not export the recovery
secret or implement an authenticated remote assignment delivery protocol.

## Serialized actual effect entry

Every F2 operation requires the original signed task/grant/admission
binding, exact hold/intent/lease/fence, registered worker session and
current owner session. Grid checks its actual durable snapshot and private
local delivery, worker key, exact current registry, original Idle report,
inventory/profile/policy, signed admission window, runtime UTC deadline
and nonregressive local monotonic deadline. Quarantined, cancelled,
settled, expired, revoked or reopened recovery-only rows cannot enter.
The exclusive Grid borrow spans the gate and bounded local effect; a
multi-threaded host must use the same Grid lock for all operations,
including cancellation, registry replacement and settlement.

Mandatory `EffectAuthority`/ `EffectAccess` serialize real caller/session,
scope, independent current durable custody, current revocation and
independent UTC through the operation. Scope is the full Core lease
correlation, original owner session, semantic/intent digests and exact
action. For data actions it includes the original canonical ticket body
and signed frame digest; for start it includes ordered input ticket
digests. No scope, observation, ticket or previous authority sample can
be used as a detached permit. There is no default implementation.

The gate checks bounded exact durable bytes before/after authority
revalidation, samples independent time before entry and after the effect,
checks exclusive UTC and monotonic horizons, and revalidates the binding
at the entry edge. A third independent revalidation and outer return
check are required before disclosure or reporting success. An omitted
callback, suppressed callback error, postguard denial or lost effect
cannot manufacture a success. The unconditional outer continuity check
also runs after errors, before trust closure can write. Detected
inconsistent disk state poisons rather than overwrites it.

Only explicit local bounded read, stage and start operations can enter;
no public generic callback carrying a live permit. The privileged
authority and adapters MUST be local, nonblocking at entry, not call
back into Grid and not wait for remote data/network/long inference.
Rust cannot enforce the runtime latency of an arbitrary trait
implementation. If the host cannot satisfy these requirements, this
boundary is unsupported: do not supply a blocking or remote adapter.
The independent anchor, actual authentication/clock and physical custody
implementation are still required. No production implementation is
provided or inferred from the local test fixtures.

## Issuance and data effects

`issue_local_ticket` accepts a Core `SignedDataTicket` candidate signed
by the independent configured issuer outside the Grid lock. No private
signing key or signer callback is embedded. The accepted candidate is
verified with the current configured public key (exact issuer, key ID,
algorithm and canonical body bytes), exact DataPlane audience and
DataAccess purpose, policy generation and key scope, rights and exact
payload reference, and Core's `DataTicket::bind`. Read permits only an
original input/parameters reference. StageWrite additionally requires
external typed descriptor authorization and cumulative quota.
Ticket expiry must not exceed runtime, dispatch or revocation bounds
or Core's original credential windows. The gate separately authorizes
acceptance/issuance; signing alone does not register a usable ticket.
No ticket is disclosed or accepted into this flow after a failed gate.

Accepted tickets are recorded by issuer and ticket ID with exact signed
frame digest and bounded state (up to 16384 entries for this process).
Duplicate/conflicting IDs are rejected, not silently renewed. Every use
revalidates signatures, exact expected audience/ref/direction, current
authorization and live state. The actual effect claims the ticket once
before invocation. A read is marked complete only after verified content
length/hash and all postguard checks; raw bytes are returned only then.
Stage validates actual supplied bytes and requires separate StageWrite
authorization and a prior local start attempt with successful gate.
The provider must enforce actual owner/ref/correlation, private durable
idempotency and quota; the Grid cannot turn a synthetic provider return
into a verified durable external stage. There is no publication API.

No new ticket state is added to the durable F1 journal. These bounded
in-memory claims are valid only for the exact local delivery and live
lease. A restart does not restore local delivery, ticket claims or
start authority; unresolved durable holds remain Unknown/Quarantined.
Independent issuer must enforce its own uniqueness across restarts;
the Grid does not claim a global persistent issuer nonce journal.
An externally signed candidate cannot bypass the local issuance
record even if its signature is valid.

## Physical start and uncertainty

`start_local_once` is independent of enqueue and data authorization.
It requires all original parameter/input references in canonical
parameters-then-inputs order, unique read tickets with completed
disclosure for that exact lease, and exact content hashes and lengths.
Aggregate buffered inputs are bounded to 16 MiB; each data effect has
the same maximum. No substitute profile/resource/bytes can be passed
through this gate. The authority must additionally verify actual
input/content policy, physical resource/process custody and artifact
policy. The local start marker is set before invoking a bounded
nonblocking starter, at most once per live delivery. Adapter sees
only exact task/profile/resources/correlation and input buffers plus
effect-entry and actual runtime deadlines, never a grant, signature,
ticket or recovery secret. Start acceptance is not settlement.

If the provider/starter reports an error or the postgate fails after
entry, return TransportUnknown, retain/quarantine the hold and prevent
new effects. Detected inconsistent durable bytes poison the instance
without overwriting them. Process unwind during an attempted effect
is also uncertain; a crash/restart cannot replay the original intent.
Timeout, absence, errors, loss of ACK, cancellation or ticket expiry
never constitute positive release evidence. Existing independent
supervisor settlement/recovery obligations are unchanged.

## Verification and remaining gates

Use the already available private Cargo cache, a fresh ignored target,
offline locked, one heavy lane:

```sh
export CARGO_HOME="$PWD/.local/cargo-home"
export CARGO_TARGET_DIR="$PWD/.local/target-f2-review"
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1
cargo fmt --check
cargo check --offline --locked
cargo test --offline --locked -- --test-threads=1
```

Tests use the real Grid and durable filesystem with synthetic signed
authority and local effect counters/bytes; no real provider, hardware
start, network, inference or credentials. They cover canonical ticket
correlation/signature/audience/rights/ref/nonce, exclusive deadlines,
ordinary denial, omission/suppression, rollback/poison, lost effects,
cancel/revoke/settle/reopen, legacy separation and serialized
concurrent start contenders. The F1 regression suite is retained.

Remaining blockers: actual independent durable custody/anti-rollback
anchor, authenticated peer and time source, external issuer signing and
persistent issuer nonce authority, real private data provider and
domain quota/privacy/content policy, physical custody/start/stop and
worker SDK durable invocation adapter, remote delivery/egress protocol
and recovery-secret custody. AI Worker input tokenizer/semantic
validation and atomic output+report staging are not supplied by
this per-ref local boundary. The existing SDK interfaces require
real same-boundary adapters; none is added in another repo. An actual
remote effect cannot be implemented by returning a detached
`LiveView` or by holding a Grid lock while awaiting remote I/O.
V1 migration remains separately reviewed and unsupported.
