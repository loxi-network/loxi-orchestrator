# LOXI-75 C2 — Grid contract

The filename is historical; this document describes only the current candidate.
Base Grid: `aaceb6eba23cf1c5399bb05bb412f285ad68017f`, tree
`e8ef420104ebf6e49a00692450f193d3463fde45`.
Core pin: `2a3c70f922e6e23b1352fc591cf28d41969c605f`, tree
`149b3088908c91c746115c21d6c8be3bf450462c`.
Normative design: LOXI-43/G0 and LOXI-75 duration/provider policy,
residuals > corrections > original duration draft; earlier R3/R4 and
revocation clarification apply only where compatible. Exact offer seam and
offer time clarification (SHA-256 132700ec8e6371921a67af675d65875eb7c9f1bf418a96fc483810f14cc304e4)
govern catalogue and proposal.
No alternate wire types or compatibility/migration path is introduced.

## Trust boundaries

Grid serializes its own logical charges G using one writer and durable journal.
Node owns physical charges N and its custody revision. A signed report is
authenticated evidence of N, not proof that real hardware or a process
behaved correctly. Registry configuration supplies authorized exact profiles,
manifests, inventory/topology, executor descriptors, provision plans, claims,
exact ProviderPolicy, scopes and keys. The external RegistryEvidence boundary must verify independent
inventory/snapshot, provider consent, effective guarantee evidence and
invocation-specific current revocation evidence; Grid cannot establish real Node
custody by accepting a caller flag. All privileged adapters must be provided by
a trusted integrator. Test fixtures are synthetic.

A worker/host/service identity cannot be reassigned to evade an active charge.
Historical topology, pools, scopes, keys and policy generations are retained.
Provider policy revision/digest cannot roll back or change at equal generation.
Ed25519 or validated RSA public keys are scoped by role; registry history
retains the exact public material and revision interval to authenticate
historical evidence without restoring revoked authority for new effects.
Signatures, full correlation, scope, nonce and fresh revocation watermark
are checked. A report refresh on the same authenticated connection must
advance the applicable history and cannot renew the original admission deadline.

## Admission and execution

1. A challenge, signed NodeReport, announcement and snapshot authenticate
   the exact Node and its current resource evidence. Grid signs observation.
   No detached readback reserves anything.
2. Catalogue and proposal check exact profile, manifest, operation, permissions,
   runtime, resource axes and policy. Exact provider rule matches operation,
   module, profile, executor, resource/permission bounds and continuation.
   Estimate and agreed execution cap are independent optional terms. Provider
   can deny unbounded/unknown/long terms; no clamp or implied cap. Effective
   guarantees are the exact union of profile/provider plus TimeLimit for
   agreed Some cap. TimeLimit is not universally required.
   No ranking, semantic routing, fallback,
   silent profile replacement or automatic retry. Unknown capacity fails closed.
   Catalogue is read-only; each returned Offer is an unsigned exact plan
   snapshot, not evidence of prior issuance, reservation or permission.
   The consumer explicitly selects one Offer and calls
   `propose(task, grant, context, &selected_offer)`. Grid requires a
   unique current plan matching every non-temporal field and rejects
   stale/mismatched selection even when another plan is eligible. It checks
   issued <= now < expiry, original expiry no later than current eligibility
   horizon, and preserves the exact selected canonical bytes/digest in the
   pending proposal. Bounded timestamp variants do not prove provenance.
   Proposal binds original G and N, exact revisions and deadlines, and
   durably allocates fence/lease/invocation without consuming the grant or
   reserving capacity. Lost proposal responses do not reuse identities.
3. Admit revalidates the proposal against current G and N. The union is by
   exact charge identity and content, not by adding duplicated G and N;
   differing duplicate content is a conflict. Quotas are checked over the
   full union. The Pending lane excludes another admission on the same Node
   until its original confirmation is resolved. A denial is not a reservation.
   Authenticated entry is a nonmutating exact read; admission retains the
   original durable replay/conflict semantics, not a read-based nonce consume.
4. Grid generates a random recovery preimage and commitment, constructs Hold
   and exact signed ConfirmRequest (role5). Mandatory RecoveryCustody
   persist_and_verify must durably store and verify that preimage bound to the
   exact signed admission, Hold and signed request, outside the Grid journal,
   **before** committing Pending + role5. Failure or missing authority means
   no Pending and no send. It must not claim success merely from a caller
   boolean. A crash before Pending may leave an external orphan; this is not
   an admission. A crash after Pending preserves G and the original preimage
   remains externally recoverable. The journal and live Assignment/start
   contain commitment only, never the preimage. No production recovery custody
   implementation is supplied here.
5. ConfirmRequest can be sent once from its committed Pending record.
   Grid verifies exact signed NodeConfirmation (role6), original context,
   correlation, expected custody revision and validity. Transport acceptance
   does not establish physical custody. Before dispatch, an authenticated
   current snapshot must contain the exact own physical charge and valid
   state; a stopped, missing or conflicting charge cannot start. Original
   admission and G remain immutable; refresh does not rebind them.
6. Dispatch commits exact intent and signed StartCommand (role7) before its
   single send, rechecking wall and monotonic gates at the edge after
   callbacks, checkpoint verification and flush. The original Dd is solely
   the first-effect authorization deadline, not a universal run cap.
   Ambiguous transport or expiry retains/quarantines G. A successful send is
   not a proof of execution.
7. The original signed Node role14 ExecutionBarrier is authenticated and
   recorded without marking Running or proving any effect. Its cap deadline,
   if present, is checked addition from the original durable barrier, not
   from dispatch or a receipt, and never clamped to Dd. The Node's unique
   physical gate owns the local monotonic bound and acceptance of first
   effect; expiry during its flush/callbacks forbids effects even if role14
   is durable. No reconstructed start permit or relaunch.

## Cancellation, settlement and recovery

Cancellation records a stop request and issues the same fresh signed role8
under current exact owner or delegated provider-admin authorization. Original
owner/start expiry does not prohibit fresh cancellation. Explicit revocation
and cap expiry request stop; unavailable freshness is distinguished from
positive revocation. OriginalProcessOnly permits only autonomous original
process continuity under the agreed local conditions; StopOnAuthorityLoss
requests stop. No fresh effect without independently verified current scope.
Disconnect, watchdog, expiry, EOF and revocation do not release G. Result and physical
stop are separate: release requires the exact original authorized signed
stop (role9), recovery proof (role10), or no-dispatch proof (role11). Grid
binds the original hold, confirmation, intent, admission and exact role14
wrapper digest where present;
the exact signed settlement receipt (role12) and terminal row are durable
before release. A repeated settlement is not a new release; authorized
readback provides the original proof and receipt.

After reopen, no live session, proposal, dispatch permit or F2 local delivery
is reconstructed. Fresh RecoveryBinding must verify the original external
preimage against the original commitment and exact correlation; it cannot
substitute a new secret. An expired original role6 can be authenticated as
historical evidence under fresh recovery authority using original key/scope
history, never as a permit for new execution. If no original confirmation
exists, fresh role13 binds the exact role5 and RecoveryBinding and is
committed before requesting Node to fence it. Only exact authenticated
NeverConfirmed evidence with an original durable Node tombstone and subsequent
no-dispatch proof can resolve G; no local absence or timeout is proof.
Recovery of a confirmed lease uses original confirmation/intent and an
authorized independent stop proof, not a replacement lease. Lost role14
requires retrieval of the original exact signed wrapper under fresh recovery,
then fresh binding with Some digest before settlement. None is status or the
positive no-barrier branch only. NeverEnqueued requires no barrier and
positive no-effect/fence; NeverEffected requires barrier plus positive
no-effect/fence; RecoveredStopped requires barrier and positive cessation.
Recovered no-dispatch proof binds the exact fresh recovery; no wildcard.
Original role13 remains separate and is never a fresh execution permit. If the authority
or original evidence is absent, retain uncertainty. Bounded recovery attempts
and replay history reserve space for final evidence/receipt; no eviction to
manufacture availability.

## Persistence and time

The journal uses a private bounded checksummed snapshot (current format 3),
exclusive lock, pending write/flush/rename/directory sync and exact readback.
The file names state.v1/pending.v1 are internal stable paths, not alternate
formats. Older or malformed snapshot bytes fail closed; no migrator, reset
or deletion is provided. Missing, unexpected or inconsistent state while
open poisons further effects. The checksum and local filesystem alone are
not a defense against an adversarial rollback; independent authority and
trusted filesystem are required. Journal limits bound rows, nonces, control
replay and recovery, including space for role14; original signed grant,
confirmation, intent/start/barrier, proof and receipt records are retained.

Reopen requires Grid::open_with_time, a pinned independent time authority
and a fresh challenge-bound attestation, a newer valid registry, and the
existing durable restart floor/watermark. The local-clock-only open returns
TimeEvidenceRequired. Monotonic and wall-clock gates are exclusive, and stale
watermark or clock regression closes trust. For a cap x of the exact
authenticated observation and local session, E is its authenticated UTC
expiry and M its original local monotonic deadline. The checked local cap
is M - (E - x), after restricting x to E. Neither catalogue nor proposal,
refresh of owner credentials, admit or restart can extend this anchor.
The previous call-local bound is retained only as an additional conservative
minimum, never as a replacement anchor. Dd is bounded by original selected
expiry, current eligibility and the owner/grant/context/start and revocation
caps; Pending and Live retain the original or stricter monotonic bound.
Proposal rechecks the plan and clock after callbacks and durable allocation;
expiry after allocation exposes no proposal. Admit checks the same original
bound before custody and commit and after flush; if Pending already committed,
uncertainty is retained without an authorized return or confirmation.
Revocation watermark evidence is
not independent current UTC evidence. No production time authority or
cross-process rollback anchor is provided by this library.

## Verification and scope

Use an already available exact Cargo cache and the installed Rust 1.100.1
toolchain pinned in `rust-toolchain.toml`, offline/locked,
one compilation job and a fresh ignored target; do not fetch dependencies
or change pins as part of verification. The integration tests use synthetic
authority, signed fixtures, process crash and private temporary journal
directories. They do not certify hardware custody, external service
availability, production signatures, actual execution, a deployed network,
or complete integration. Consumer updates, independent review and QA are
separate gates.

Exact-offer tests cover normal 1 ms clock progress, a frozen UTC with
E=t+500 and offer expiry t+100, exclusive monotonic edges, bounded timestamp
variants, changed provider/report/registry/G, explicit non-first selection,
no fallback, checked arithmetic and restart. Callback and post-flush edges
use injected clock samples, not measured real fsync duration. The prior
contract and recovery regressions remain applicable under the single seam.
