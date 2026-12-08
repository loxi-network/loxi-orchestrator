# LOXI-40 F1 — authenticated Grid observation and recovery readback

## Exact reviewed references

| Component | Commit | Tree |
| --- | --- | --- |
| Grid base | 8229b6ebf03c16cf772a9a118bfb1441cda19c6f | e3d6c61fa0929efb95431af372bafddbcf7d57d8 |
| Core | 9313bd761f96da1b609326ef77dedbc1bc24bbb5 | b1aa5a834e1fd338fe98ddc09c1f5070f3785fd0 |
| Architect SDK | 4ac65d21b5f8e06bb430722b9ce479802e6c562a | ffd203833dc0d36b55def998c0579c00c0051979 |
| Worker SDK | 11aaf74d3437f41ca42972d66b5d5fbad6a7b5ec | aec6468c351098ea2eadcfda7cb33c145dffb16a |
| AI Architect | 6c23efeed9c08899cfd94a0d1b5b4c17653212fd | ad5592871f7898bc14a45c46716c38f7d5ab63e6 |
| AI Worker B2 | 2aebb066885791589d5ec049b90fd3f3079e767a | 13d71b0468f29a3e8cd6fcbe7077bc760b5858db |

Only Grid is modified. Core wire, dependency pins, scheduling and original
effect semantics remain unchanged. Architect SDK, Worker SDK and AI consumers
are references only; this library does not adapt their transports in F1.

## Read authority and lifecycle

All four new methods require a privileged `ReadAuthority`; there is no
default implementation. Scope binds the original worker registration or full
lease correlation, or owner key, semantic digest and session. The authority
must authenticate the real caller and request independently of these claimed
identifiers, check current revocation, reject replay/conflicting authorization,
and serialize that authorization and independent durable custody through the
callback. Merely possessing a handle, correlation or signed grant is not a
read authority. Owner grants are additionally verified by the existing Grid
registry against the requested task, current policy and active owner session.
Worker identity is additionally checked against the original session/key and
the current registry. Historical worker settlement requires independently
authenticated original session custody and the still-authorized original
worker key; it does not require an expired connection to become live.

Grid compares exact bounded durable snapshot bytes against its committed
in-memory state, before, during and after the authorized callback. The gate
receives a private checkpoint (Grid identity, registry revision and exact
snapshot digest) and must independently verify current custody and continuity;
echoing this checkpoint is not evidence. It must sample independently trusted
UTC for each revalidation. Grid checks both samples against its trusted UTC,
each exclusive expiry and monotonic elapsed time, and rechecks the selection
and time before returning the value captured inside the gate. Omitted callback,
denial after callback, stale time, missing state or changed durable bytes
fail closed. Detected disk/in-memory mismatch poisons the instance.
The outer gate's outcome never bypasses the final durable continuity check:
denial, omitted callback and suppressed callback error are checked before
propagating the outcome or sampling time that might persist a trust closure.
An intact ordinary denial does not poison or mutate the journal. A mismatch
blocks subsequent effects, including closure writes, without overwriting
the observed inconsistent snapshot.

These are in-process privileged boundaries. The checkpoint, private
correlations and data are not public DTOs. An implementation must not expose
the checkpoint or another caller's data as part of authentication. There is
no production independent anchor/time/authentication implementation here.
The gate must use an independent authoritative checkpoint, including across
restart, not a hash freshly read from the same journal. A checksum and the
existing reopen-time attestation do not establish snapshot anti-rollback.
The original Grid create/open/effect API still requires its existing trusted
filesystem and host assumptions; operational use of all effects with an
independent anchor remains an integration gate. F1 does not retrofit a
production anchor into the original mutation API.

* `observe_idle`: exact original registration Idle plus current observation,
  inventory and announcement. Original registration frame is retained in
  the live session; heartbeat does not replace it. Current Idle requires
  current session, registry membership, freshness and no overlap with active
  claims, including physical aliases. It is not reservation or admission.
* `observe_held`: exact original signed-admission Idle frame, current Held
  observation, exact hold, recorded intent, policy/profile/offer, original
  active owner session and expiry, and Grid's actual runtime UTC deadline.
  Current report, epoch, connection, fence, original signed grant/admission,
  live membership, overlap, current trust and local monotonic execution
  deadline are rechecked. No result for a merely reserved hold without
  intent, cancelled/quarantined/settled row, lost session or reopened
  recovery-only hold. The Grid monotonic clock is not a remote worker clock.
  F2 must revalidate the actual live state, time and physical custody at
  the worker effect boundary; this detached observation is not a permit.
* `read_owner`: exact semantic request and original currently authenticated
  owner session, with original journal entry, optional lease correlation
  and optional original settlement. This supports lost-admit status
  recovery without consuming a nonce or resubmitting. A denied row has no
  hold; a missing row or absent settlement is uncertainty, never evidence
  of no enqueue or permission to retry. Fresh owner grants may be used
  for the original session; a different session is not automatically
  authorized to read the old one. No result payload bytes are returned.
* `read_worker_settlement`: exact historical correlation and original proof
  plus receipt, only under authenticated original worker custody/current
  membership. No proof is constructed from a digest, current state,
  missing intent, timeout or TTL. A recovery receipt preserves logical
  Unknown; it does not invent completion.

Successful reads do not change durable bytes, admission, nonce, hold,
dispatch or settlement. Exact repeated reads with fresh current authority
are idempotent. Existing clock/registry failure handling may close trust
and quarantine holds as a safety action; it never releases them.

## Private journal compatibility

Snapshot internal version is now 2. Filenames `state.v1` and `pending.v1`
remain stable so an old journal is found rather than mistaken for a virgin
store. V1 is rejected explicitly; there is no silent migration, reset,
reconstruction of proof or loss of old holds. Existing V1 evidence requires
the original compatible recovery procedure or a separately reviewed migration.
Do not initialize a replacement empty journal for old unresolved resources.

Every admission row (including denied) stores the original canonical owner
session digest. This is a correlation identity, not a credential or bearer
token. The original accepted `ReleaseProof` is stored as the appropriate
canonical Core frame (ACK, reconciliation, no-dispatch) together with the
original receipt in the same settlement commit. No signature, grant, secret,
private key or payload is added to the journal. The previous receipt alone
cannot supply the original ACK result digest/proof or recovery evidence.

V2 validates receipt/proof presence parity, exact proof/hold and receipt/proof
binding, logical state, duplicate receipt identity and original intent for
ACK and no-dispatch. Every hold has a nonzero runtime deadline; where an
intent exists the runtime deadline cannot exceed its dispatch deadline.
A receipt's settlement timestamp cannot exceed the durable snapshot's
last committed UTC. Equality is valid at both upper bounds. Invalid
snapshots fail before reopen quarantine or publication, even with valid
canonical frames and a recomputed checksum.
Reserve capacity for the original proof as well as
receipt and intent. Publication retains the existing atomic write/fsync/rename
boundary and checks exact bounded disk readback before success; ambiguity
poisons the instance. Original proof replay still returns only the exact
stored receipt; no readback can settle or release. Reopen quarantines active
holds, never restores a live observation. A valid but rolled-back V2
snapshot across restart still requires a real independent anchor; fixture
verification is not certification of an anti-rollback storage service.

## Offline validation and limits

Use the already present private cache and a fresh exclusive ignored target:

```sh
export CARGO_HOME="$PWD/.local/cargo-home"
export CARGO_TARGET_DIR="$PWD/.local/target-f1-review"
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1
cargo fmt --check
cargo check --offline --locked
cargo test --offline --locked -- --test-threads=1
```

F1 tests use the actual Grid/store, real canonical signatures and durable
filesystem writes, with explicitly synthetic independent scope/time/custody
authorities and simulated enqueue/supervisor evidence. They cover exact
Idle/Held and physical alias overlap; cross-owner/session/report/fence;
missing/conflicting proof, owner lost-admit and original ACK/recovery/never
enqueued readback; authorization omission and post-callback denial;
UTC and monotonic expiry; in-process snapshot replacement and independent
checkpoint rejection after valid rollback; old snapshot rejection and
no successful-read mutation or replay. The original suite remains.

Not implemented: independent production anchor, live authentication/time
source, transport/egress, ticket issuer, live data authority, physical
execution gate, stop verification or recovery secret custody outside Grid.
These are explicit later integration boundaries, not a working distributed
runtime. No network, inference, dependency download or service is used by
the local tests.
