# Grid authenticated readback (F1, current C2 contract)

The pinned Core contract and Grid lifecycle are specified in
[the Grid contract](ORCHESTRATOR-V1.md). F1 is a privileged local read
boundary, not a reservation or a remote transport implementation.

* observe_node exposes the exact current authenticated Node report,
  announcement, snapshot, inventory, challenge and Grid observation under
  ReadScope::WorkerNode. Capacity is not inferred from an idle flag, and
  readback does not mutate charges.
* observe_held requires the exact original lease correlation under
  ReadScope::WorkerHeld. It verifies the original signed admission, current
  authenticated own charge, positive role6, original intent and signed role7.
  Before barrier it requires the original Dd/start authority; after barrier
  it verifies the historical wrapper and current authorized read scope.
  It returns original selection, current registration, optional agreed cap
  and optional exact signed role14. Role14 is not first-effect acceptance,
  Running or a stop proof. Readback never renews original authorization.
  Pending, quarantined, stopped or inconsistent state cannot produce a live
  held observation.
* read_owner authenticates exact original owner session, key and semantic
  digest; read_worker_settlement authenticates the exact original correlation
  and authorized worker read scope. They return original durable proof and
  signed receipt, not a new release. Revocation and mismatched callers fail
  closed, including on reopen. Neither read is a new execution permit.

ReadAuthority must serialize current caller/session, scope, revocation and
independent durable custody for the entire callback; ReadAccess must sample
independent UTC and verify exact checkpoint. There is no permissive default.
Grid checks the exact bounded journal bytes, captured scope and wall/monotonic
freshness before and after the callback, even when it fails or suppresses
errors. Rollback/changed bytes poison the Grid instead of overwriting them.
A denied read without inconsistency does not poison or mutate the journal.
Readback never performs admission, dispatch or release.

The private journal is format 3 only. Old snapshots are rejected; there is
no migration, alternate compatibility mode or reset. Store checks and
independent time attestation are not independent durable custody by themselves.
A production integration must provide the real independent authority and
anti-rollback boundary. Tests use synthetic authority and deliberately
altered journal fixtures; no claim about physical Node state follows.
