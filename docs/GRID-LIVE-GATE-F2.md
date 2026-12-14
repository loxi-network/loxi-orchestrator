# LOXI-40 F2 — local live effects and canonical ticket acceptance

## Scope and local delivery

See [the current Grid contract](ORCHESTRATOR-V1.md) for exact pin and journal.
F2 is a privileged in-process boundary, not a remote SDK or production runtime.

The local path is Pending -> original role5 -> positive role6 -> authenticated
current own charge -> dispatch_local_once -> exact Node barrier -> local
first effect (privileged no-effect pre-read may precede barrier). The local queue
holds the exact original signed start evidence; no recovery preimage enters
the journal, live assignment, or any start/data effect. Independent external
recovery custody is established before Pending, not at delivery. Both remote
transport dispatch and local dispatch share one intent and one-shot start
command. Only the local delivery path enters F2. An accepted send is not
physical execution or a stop proof. No automatic retry, fallback or release.

## Serialized actual effect entry

Every F2 operation binds the original signed grant/admission, task, hold,
role5/6, intent, role7, original provider selection and role14 where required.
Before first effect the original Dd/start and current registry/session/own
charge must remain live. After independently proven first-effect acceptance,
the original credential TTL and Dd are historical, not runtime limits.
The exact current independent authority must attest original/current scope,
current Node custody/continuity, accepted time, revocation and current horizon.
The optional agreed cap is derived from the durable barrier, never Dd.
Cancelled, settled, revoked, ambiguous effects or reopened recovery-only
deliveries do not authorize new effects. OriginalProcessOnly may regain
fresh Active authority in the same process only from exact historical
handoff and independent continuity evidence; no recovered start permit.
The exclusive Grid borrow spans the gate and bounded local effect; a
multi-threaded host must use the same Grid lock for all operations,
including cancellation, registry replacement and settlement.

Mandatory `EffectAuthority`/ `EffectAccess` serialize real caller/session,
scope, independent current durable custody, current revocation and
independent UTC through the operation. Scope is the full Core lease
correlation, original owner session, semantic/intent digests and exact
action, exact role14 wrapper digest where present, and exact signed
credential preimages, original selection, current policy and watermark in
EffectRecords. For start it includes ordered input ticket preimages/digests.
EffectAccess::mediate is the mandatory privileged Node/data mediation
boundary for effects, consuming the opaque one-use Node permission and
durable quota/replay under actual current authority. It must recheck actual
local cap and Dd (before first effect) after its own callbacks/flush.
An accepted first effect is independently observed, never a Grid boolean. No scope, observation, ticket or previous authority sample can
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

Only explicit local bounded read, stage, start and result commit operations can enter;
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
DataAccess (Read) or StageWrite purpose, policy generation and key scope, rights and exact
payload reference, exact DataTarget descriptor/digest and cumulative permission limit, and Core's `DataTicket::bind`. Read permits only an
original input/parameters reference. StageWrite has the exact domain authority issuer and additionally requires
external typed descriptor authorization and cumulative quota.
Signed phases are disjoint:
* PreBarrierRead: privileged read without task effect, no role14; no module
  disclosure, stage, launch or reuse after barrier.
* FirstEffectRead: exact role14, no prior accepted effect required; the
  privileged Node gate mediates this exact first effect and consumes its
  opaque permission, independently attesting acceptance before return.
* Active: exact role14 and independently proven first effect; new fresh
  ticket after original TTL is valid only under exact current authority and
  optional cap. No new start or reset.

First two phases retain Dd/role7 expiry and fresh authority, including any
cap already in force. Active is limited by current scope/revocation and the
optional barrier-based cap, not original Dd/TTL. The gate separately authorizes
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
authorization and independently verified Active phase.
The provider must enforce actual owner/ref/correlation, private durable
idempotency and quota; the Grid cannot turn a synthetic provider return
into a verified durable external stage. publish_local accepts a distinct
SignedResultCommit under ResultPublication, original PublishResult target,
exact staged digest/payload and current Active authority. StageWrite alone
is insufficient. The privileged service must establish durable staged
custody and commit idempotency; neither successful publication nor result
availability is stop proof.

No new ticket state is added to the durable F1 journal. These bounded
in-memory claims are valid only for the exact local delivery and live
lease. A restart does not restore local delivery, ticket claims or
start authority; unresolved durable holds remain Unknown/Quarantined.
Independent privileged Node/data authority must enforce durable cumulative
quota and replay across restarts and exact commit idempotency; the Grid
does not claim a global persistent issuer nonce journal.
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
effect-entry horizons, exact original signed start/barrier wrappers and
optional agreed cap, never a recovery secret. Start acceptance is not settlement.

If the provider/starter reports an error or the postgate fails after
entry, return TransportUnknown, retain/quarantine the hold and prevent
new effects. Detected inconsistent durable bytes poison the instance
without overwriting them. Process unwind during an attempted effect
is also uncertain; a crash/restart cannot replay the original intent.
Timeout, absence, errors, loss of ACK, cancellation or ticket expiry
never constitute positive release evidence. Existing independent
supervisor settlement/recovery obligations are unchanged.

## Verification and remaining gates

Use the exact Rust 1.100.1 toolchain pinned in `rust-toolchain.toml` and the
existing exact Cargo cache, offline/locked with a
single build job and fresh ignored target. `tests/f2_contract.rs` exercises
the historical F2 regression objectives and duration/phase cases against
the current Core contract, with
synthetic independent scope/time/checkpoint authority and local providers.
Actual nonblocking executor, physical custody, private data store, artifact
verification and stop proof remain integration gates. No fixture establishes
production availability or physical guarantees.
