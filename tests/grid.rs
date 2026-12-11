use ed25519_dalek::{Signer, SigningKey};
use loxi_core::*;
use loxi_orchestrator::{Error as GridError, Result as GridResult, *};
use sha2::{Digest as _, Sha256};
use std::{
    cell::{Cell, RefCell},
    collections::VecDeque,
    io::Write,
    path::{Path, PathBuf},
    process::Command,
    rc::Rc,
};

#[allow(dead_code)]
mod support;
const NOW: u64 = 10_000;
const GRID: ServiceId = ServiceId([21; 16]);
const ISSUER: AuthorityId = AuthorityId([1; 16]);
const KEY: KeyId = KeyId([2; 16]);
fn name(s: &str) -> Name {
    Name::new(s).unwrap()
}
fn d(n: u8) -> Digest {
    Digest([n; 32])
}
fn window() -> Validity {
    Validity {
        issued_ms: 9_000,
        expires_ms: 40_000,
    }
}
fn key(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}
fn owner() -> Owner {
    Owner {
        authority: ISSUER,
        kind: OwnerKind::Client,
        subject: OwnerId([6; 16]),
    }
}
fn context(domain: &str, purpose: Purpose) -> CredentialContext {
    CredentialContext {
        domain: name(domain),
        issuer: ISSUER,
        key: KEY,
        algorithm: SignatureAlgorithm::Ed25519,
        audience: Audience::Grid,
        audience_id: GRID,
        purpose,
        policy_generation: 1,
        validity: window(),
    }
}
fn sign<T: Canonical>(body: &T) -> loxi_core::Signature {
    loxi_core::Signature(List(
        key(1).sign(&encode(body).unwrap()).to_bytes().to_vec(),
    ))
}
fn signed_grant(task: &TaskRequest, nonce: u8) -> SignedOwnerGrant {
    let body = OwnerGrant {
        context: context(&task.key.domain.0 .0, Purpose::OwnerGrant),
        grant: GrantId([nonce; 16]),
        key: task.key.clone(),
        requirement_digest: task.semantic_digest().unwrap(),
        session: d(18),
    };
    SignedOwnerGrant {
        signature: sign(&body),
        body,
    }
}
fn signed_admission(body: Admission) -> SignedAdmission {
    SignedAdmission {
        signature: sign(&body),
        body,
    }
}
fn task(domain: &str, request: u8) -> TaskRequest {
    let mut t = support::fixture(domain, "execute").task;
    t.key.request = RequestId([request; 16]);
    t.requirement.policy.duration.max_execution_ms = Some(500);
    t
}
fn worker_id(n: u8) -> WorkerId {
    WorkerId([n; 16])
}
fn fixture_for_worker(n: u8, domain: &str) -> support::Fixture {
    support::fixture_for(domain, "execute", n, n - 5, n + 19)
}
fn registry_at(path: &Path) -> Registry {
    let custody = std::sync::Arc::new(support::Custody {
        dir: path.join("external-recovery"),
        mode: std::sync::atomic::AtomicU8::new(0),
    });
    let a = fixture_for_worker(8, "domain-a");
    let b = fixture_for_worker(9, "domain-b");
    let mut r = support::registry(&a, custody.clone());
    let r2 = support::registry(&b, custody);
    r.workers.extend(r2.workers);
    r.control_keys.extend(r2.control_keys);
    r.policies.extend(r2.policies);
    r.profiles.extend(r2.profiles);
    r
}
fn registry(t: &Temp) -> Registry {
    registry_at(&t.0)
}
fn refresh_registry(r: &mut Registry) {
    for w in r.workers.values_mut() {
        for x in &mut w.executions {
            let ControlBody::ExecutionAuthorization(mut a) = x.authorization.message.body.clone()
            else {
                panic!()
            };
            a.registry_rev = r.revision;
            a.domain_policy_digest = digest(&r.policies[&a.operation.domain]).unwrap();
            x.authorization = support::control(
                ControlBody::ExecutionAuthorization(a),
                w.inventory.host,
                NOW,
                30_000,
            );
        }
    }
}
fn replace(g: &mut Grid<ManualClock>, mut r: Registry) -> GridResult<()> {
    refresh_registry(&mut r);
    g.replace_registry(r)
}
#[derive(Clone)]
struct ManualClock {
    wall: Rc<Cell<u64>>,
    mono: Rc<Cell<u64>>,
    script: Rc<RefCell<VecDeque<u64>>>,
}
impl ManualClock {
    fn new() -> Self {
        Self {
            wall: Rc::new(Cell::new(NOW)),
            mono: Rc::new(Cell::new(0)),
            script: Rc::new(RefCell::new(VecDeque::new())),
        }
    }
    fn set(&self, time: u64) {
        self.wall.set(time);
    }
    fn queue(&self, times: impl IntoIterator<Item = u64>) {
        *self.script.borrow_mut() = times.into_iter().collect();
    }
}
impl Clock for ManualClock {
    fn now_ms(&self) -> GridResult<u64> {
        if let Some(v) = self.script.borrow_mut().pop_front() {
            self.wall.set(v);
        }
        Ok(self.wall.get())
    }
    fn monotonic_ms(&self) -> GridResult<u64> {
        Ok(self.mono.get())
    }
}
// Synthetic authority with its own explicitly supplied UTC sample. It never
// reads ManualClock, registry watermark, or the journal. Only tests hold its key.
struct FixtureTimeAuthority {
    observed: u64,
    expires: u64,
    signer: SigningKey,
    replay: Option<ReopenTimeEvidence>,
    last: Option<ReopenTimeEvidence>,
}
impl FixtureTimeAuthority {
    fn at(observed: u64) -> Self {
        Self {
            observed,
            expires: observed + 5_000,
            signer: key(95),
            replay: None,
            last: None,
        }
    }
}
impl ReopenTimeAuthority for FixtureTimeAuthority {
    fn attest(&mut self, challenge: &ReopenTimeChallenge) -> GridResult<ReopenTimeEvidence> {
        if let Some(old) = &self.replay {
            return Ok(old.clone());
        }
        let msg = reopen_time_message(challenge, self.observed, self.expires);
        let evidence = ReopenTimeEvidence {
            observed_ms: self.observed,
            expires_ms: self.expires,
            signature: self.signer.sign(&msg).to_bytes(),
        };
        self.last = Some(evidence.clone());
        Ok(evidence)
    }
}
fn time_trust() -> ReopenTimeTrust {
    ReopenTimeTrust::new(key(95).verifying_key(), 5_000).unwrap()
}
fn reopen(
    path: &Path,
    mut r: Registry,
    c: ManualClock,
    independent_utc: u64,
) -> GridResult<Grid<ManualClock>> {
    refresh_registry(&mut r);
    Grid::open_with_time(
        path,
        r,
        c,
        &time_trust(),
        &mut FixtureTimeAuthority::at(independent_utc),
    )
}
struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target/test-state");
        std::fs::create_dir_all(&root).unwrap();
        let mut nonce = [0u8; 16];
        getrandom::getrandom(&mut nonce).unwrap();
        let path = root.join(nonce.iter().map(|b| format!("{b:02x}")).collect::<String>());
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
    fn store(&self) -> PathBuf {
        self.0.join("journal")
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
fn register(
    grid: &mut Grid<ManualClock>,
    w: &WorkerPolicy,
    n: u8,
    seq: u8,
    _affinity: bool,
    capabilities: bool,
) -> SessionHandle {
    let c = grid.challenge(worker_id(n)).unwrap();
    let now = c.message.context.validity.issued_ms;
    let mut f = fixture_for_worker(n, &w.domains.iter().next().unwrap().0 .0);
    f.inventory = w.inventory.clone();
    f.executor = w.executors[0].clone();
    let mut s = f.snapshot.clone();
    s.node_policy_digest = digest(&w.provider_policy).unwrap();
    s.node_policy_rev = w.provider_policy.generation;
    s.seq = u64::from(seq);
    let (r, a, s) = registration_parts(
        &c,
        &f,
        s,
        now,
        if capabilities {
            w.executors.as_slice()
        } else {
            &[]
        },
    );
    grid.register(&c, &r, a, s).unwrap()
}
fn registration_parts(
    c: &SignedControl,
    f: &support::Fixture,
    mut s: NodeSnapshot,
    now: u64,
    executors: &[ExecutorDescriptor],
) -> (SignedControl, WorkerAnnouncement, NodeSnapshot) {
    let ControlBody::RegistrationChallenge(challenge) = &c.message.body else {
        panic!()
    };
    s.connection = challenge.connection;
    s.report = ReportId([s.seq as u8; 16]);
    s.started_ms = now;
    s.finished_ms = now;
    s.expires_ms = now + 5000;
    s.remaining_local_ttl_ms = 5000;
    s.charges_digest = digest(&s.charges).unwrap();
    s.remaining = remaining(&f.inventory.topology, &s.budget, &s.charges)
        .unwrap()
        .pools;
    let mut refs = executors
        .iter()
        .map(|e| ExecutorRef {
            executor: e.executor,
            descriptor_digest: digest(e).unwrap(),
        })
        .collect::<Vec<_>>();
    refs.sort_by_key(|e| e.executor);
    let a = WorkerAnnouncement {
        host: s.host,
        worker: s.worker,
        grid: s.grid,
        authority_epoch: s.authority_epoch,
        epoch: s.epoch,
        report: s.report,
        connection: s.connection,
        seq: s.seq,
        inventory_digest: digest(&f.inventory).unwrap(),
        topology_digest: s.topology_digest,
        node_policy_rev: s.node_policy_rev,
        node_policy_digest: s.node_policy_digest,
        executors: List(refs),
        snapshot_digest: digest(&s).unwrap(),
    };
    let r = NodeReport {
        challenge_digest: digest(challenge).unwrap(),
        host: s.host,
        worker: s.worker,
        grid: s.grid,
        authority_epoch: s.authority_epoch,
        epoch: s.epoch,
        report: s.report,
        connection: s.connection,
        seq: s.seq,
        registry_rev: challenge.registry_rev,
        announcement_digest: digest(&a).unwrap(),
        snapshot_digest: digest(&s).unwrap(),
        issued_ms: now,
    };
    (
        support::control(ControlBody::NodeReport(r), s.host, now, now + 5000),
        a,
        s,
    )
}
fn create(path: &Path, r: &Registry, c: &ManualClock) -> Grid<ManualClock> {
    let mut r = r.clone();
    refresh_registry(&mut r);
    Grid::create(path, r, c.clone()).unwrap()
}
fn propose(grid: &mut Grid<ManualClock>, t: &TaskRequest, g: &SignedOwnerGrant) -> SignedAdmission {
    let offer = grid.catalogue(t, g).unwrap().remove(0);
    signed_admission(
        grid.propose(
            t,
            g,
            context(&t.key.domain.0 .0, Purpose::Admission),
            &offer,
        )
        .unwrap(),
    )
}
fn held(outcome: AdmissionOutcome) -> Hold {
    match outcome {
        AdmissionOutcome::Pending(h) => h,
        _ => panic!("expected fresh Pending"),
    }
}
fn confirm_refresh(
    g: &mut Grid<ManualClock>,
    t: &TaskRequest,
    gr: &SignedOwnerGrant,
    h: &Hold,
    now: u64,
) -> SessionHandle {
    let mut c = support::Confirm {
        calls: 0,
        response: None,
        now,
        fail: false,
    };
    assert_eq!(
        g.confirm_once(t, gr, &mut c).unwrap(),
        ConfirmationOutcome::Confirmed
    );
    let f = fixture_for_worker(h.placement.worker.0[0], &t.key.domain.0 .0);
    let mut s = f.snapshot.clone();
    s.seq = u64::from(h.placement.report.0[0]) + 1;
    s.custody_rev = h.placement.expected_custody_rev + 1;
    support::add_charge(&mut s, h, ChargeState::Confirmed);
    support::register(g, &f, s, now)
}
fn ack_for(h: &Hold, i: &DispatchIntent, barrier: &SignedControl, now: u64) -> TerminalAck {
    TerminalAck {
        correlation: LeaseCorrelation::from_hold(h).unwrap(),
        confirmation_digest: i.confirmation_digest,
        intent_digest: digest(i).unwrap(),
        start_evidence_digest: Some(digest(barrier).unwrap()),
        terminal: TerminalState::Completed,
        evidence: EvidenceKind::OriginalProcessStopped,
        evidence_digest: d(50),
        result: Some(d(51)),
        stopped_custody_rev: i.confirmed_custody_rev + 2,
        stopped_ms: now,
    }
}
fn signed_ack(ack: TerminalAck, now: u64) -> ReleaseProof {
    let host = ack.correlation.placement.host;
    ReleaseProof::Ack(support::control(
        ControlBody::TerminalAck(ack),
        host,
        now,
        now + 200,
    ))
}
fn original_secret(t: &Temp, h: &Hold) -> [u8; 32] {
    support::Custody {
        dir: t.0.join("external-recovery"),
        mode: std::sync::atomic::AtomicU8::new(0),
    }
    .secret(h)
}
fn replay_existing(
    g: &mut Grid<ManualClock>,
    task: &TaskRequest,
    grant: &SignedOwnerGrant,
    a: &SignedAdmission,
) -> GridResult<AdmissionOutcome> {
    // An existing-row query uses a fresh signed admission binding to this
    // same logical request; no new proposal, no hold or transport.
    let mut b = a.body.clone();
    b.grant = grant.body.grant;
    b.grant_digest = digest(&grant.body)?;
    b.requirement_digest = task.semantic_digest()?;
    g.admit(task, grant, &signed_admission(b))
}
fn recovery_proof(
    h: &Hold,
    i: &DispatchIntent,
    barrier: &SignedControl,
    now: u64,
) -> (SignedRecoveryBinding, ReleaseProof) {
    let mut b = support::recovery(
        h,
        now,
        Some(i.confirmation_digest),
        Some(digest(i).unwrap()),
    );
    b.body.start_evidence_digest = Some(digest(barrier).unwrap());
    b.signature = sign(&b.body);
    let p = Reconciliation {
        correlation: LeaseCorrelation::from_hold(h).unwrap(),
        confirmation_digest: i.confirmation_digest,
        intent_digest: Some(digest(i).unwrap()),
        start_evidence_digest: Some(digest(barrier).unwrap()),
        recovery_binding_digest: digest(&b).unwrap(),
        recovery_commitment: h.recovery_commitment,
        evidence: EvidenceKind::RecoveredStopped,
        evidence_digest: d(60),
        stopped_custody_rev: i.confirmed_custody_rev + 2,
        stopped_ms: now,
    };
    (
        b,
        ReleaseProof::Recovery(support::control(
            ControlBody::Reconciliation(p),
            h.placement.host,
            now,
            now + 200,
        )),
    )
}
// F1 synthetic independent scope, checkpoint and time authority. The test
// supplies a previously observed exact checkpoint and independent time, not
// a caller-provided value echoed from revalidate. Not a production anchor.
struct ReadGate {
    scope: ReadScope,
    checkpoint: ReadCheckpoint,
    time: ReadTime,
    second_time: Option<ReadTime>,
    calls: usize,
    deny_second: bool,
    omit: bool,
    deny_after: bool,
    after_clock: Option<(ManualClock, u64)>,
    after_mono: Option<(ManualClock, u64)>,
}
impl ReadGate {
    fn new(path: &Path, revision: u64, scope: ReadScope, utc: u64) -> Self {
        Self {
            scope,
            checkpoint: ReadCheckpoint {
                grid: GRID,
                registry_revision: revision,
                snapshot: Digest(
                    Sha256::digest(std::fs::read(path.join("state.v1")).unwrap()).into(),
                ),
            },
            time: ReadTime {
                observed_ms: utc,
                expires_ms: utc + 50,
            },
            second_time: None,
            calls: 0,
            deny_second: false,
            omit: false,
            deny_after: false,
            after_clock: None,
            after_mono: None,
        }
    }
}
impl ReadAccess for ReadGate {
    fn revalidate(
        &mut self,
        scope: &ReadScope,
        checkpoint: &ReadCheckpoint,
    ) -> GridResult<ReadTime> {
        self.calls += 1;
        if scope != &self.scope
            || checkpoint != &self.checkpoint
            || (self.deny_second && self.calls == 2)
        {
            return Err(GridError::Unauthorized);
        }
        Ok(if self.calls == 2 {
            self.second_time.unwrap_or(self.time)
        } else {
            self.time
        })
    }
}
impl ReadAuthority for ReadGate {
    fn with_read(
        &mut self,
        scope: &ReadScope,
        op: impl FnOnce(&mut dyn ReadAccess) -> GridResult<()>,
    ) -> GridResult<()> {
        if scope != &self.scope {
            return Err(GridError::Unauthorized);
        }
        if self.omit {
            return Ok(());
        }
        op(self)?;
        if let Some((clock, time)) = &self.after_clock {
            clock.set(*time);
        }
        if let Some((clock, time)) = &self.after_mono {
            clock.mono.set(*time);
        }
        if self.deny_after {
            return Err(GridError::Unauthorized);
        }
        Ok(())
    }
}
fn owner_scope(t: &TaskRequest, grant: &SignedOwnerGrant) -> ReadScope {
    ReadScope::Owner {
        key: t.key.clone(),
        semantic_digest: t.semantic_digest().unwrap(),
        session: grant.body.session,
    }
}

#[test]
fn f1_exact_node_and_held_observation_no_reservation_or_replay() {
    let t = Temp::new();
    let r = registry(&t);
    let c = ManualClock::new();
    let mut g = create(&t.store(), &r, &c);
    let h8 = register(&mut g, &r.workers[&worker_id(8)], 8, 40, false, true);
    let h9 = register(&mut g, &r.workers[&worker_id(9)], 9, 41, false, true);
    let mut gate = ReadGate::new(&t.store(), 1, ReadScope::WorkerNode(h8.clone()), NOW);
    let before = std::fs::read(t.store().join("state.v1")).unwrap();
    let initial = g.observe_node(&h8, &mut gate).unwrap();
    assert_eq!(initial.snapshot.connection, h8.connection());
    assert_eq!(initial.snapshot.epoch, h8.epoch());
    assert_eq!(initial.snapshot.report, h8.report());
    assert_eq!(initial.inventory, r.workers[&worker_id(8)].inventory);
    assert!(initial.snapshot.charges.charges.0.is_empty());
    assert_eq!(gate.calls, 2);
    assert!(g.observe_node(&h9, &mut gate).is_err());
    assert_eq!(std::fs::read(t.store().join("state.v1")).unwrap(), before);
    c.set(NOW + 20);
    let h8 = register(&mut g, &r.workers[&worker_id(8)], 8, 42, false, true);
    let mut gate = ReadGate::new(&t.store(), 1, ReadScope::WorkerNode(h8.clone()), NOW + 20);
    let updated = g.observe_node(&h8, &mut gate).unwrap();
    assert_eq!(updated.snapshot.connection, initial.snapshot.connection);
    assert!(updated.snapshot.seq > initial.snapshot.seq);
    let a = task("domain-a", 1);
    let ga = signed_grant(&a, 1);
    let pa = propose(&mut g, &a, &ga);
    let hold = held(g.admit(&a, &ga, &pa).unwrap());
    let corr = LeaseCorrelation::from_hold(&hold).unwrap();
    let mut live = ReadGate::new(&t.store(), 1, ReadScope::WorkerHeld(corr.clone()), NOW + 20);
    assert!(g.observe_held(&corr, &mut live).is_err());
    let _ = confirm_refresh(&mut g, &a, &ga, &hold, NOW + 20);
    let mut tr = SimTransport::default();
    g.dispatch_once(&a, &ga, &mut tr).unwrap();
    let mut live = ReadGate::new(&t.store(), 1, ReadScope::WorkerHeld(corr.clone()), NOW + 20);
    let before = std::fs::read(t.store().join("state.v1")).unwrap();
    let view = g.observe_held(&corr, &mut live).unwrap();
    assert_eq!(view.selection.observation, updated.observation);
    assert!(view.registration.snapshot.seq > updated.snapshot.seq);
    assert_eq!(view.registration.snapshot.charges.charges.0.len(), 1);
    assert_eq!(view.hold, hold);
    assert_eq!(view.intent, tr.intent.clone().unwrap());
    assert_eq!(view.owner_session, ga.body.session);
    assert_eq!(
        view.max_execution_ms,
        a.requirement.policy.duration.max_execution_ms
    );
    let mut unauthorized = ReadGate::new(&t.store(), 1, ReadScope::WorkerNode(h9), NOW + 20);
    assert!(g.observe_held(&corr, &mut unauthorized).is_err());
    for wrong in [
        {
            let mut x = corr.clone();
            x.fence += 1;
            x
        },
        {
            let mut x = corr.clone();
            x.placement.report = ReportId([99; 16]);
            x
        },
    ] {
        let mut bad = ReadGate::new(
            &t.store(),
            1,
            ReadScope::WorkerHeld(wrong.clone()),
            NOW + 20,
        );
        assert!(g.observe_held(&wrong, &mut bad).is_err());
    }
    assert_eq!(std::fs::read(t.store().join("state.v1")).unwrap(), before);
    assert!(g.dispatch_once(&a, &ga, &mut tr).is_err());
    assert_eq!(tr.calls, 1);
    g.cancel(&a, &ga).unwrap();
    let mut live = ReadGate::new(&t.store(), 1, ReadScope::WorkerHeld(corr.clone()), NOW + 20);
    assert!(g.observe_held(&corr, &mut live).is_err());
    assert_eq!(g.cancellation_requests().unwrap(), vec![corr]);
}

#[test]
fn f1_owner_lost_admit_is_exact_session_and_nonmutating() {
    let t = Temp::new();
    let mut r = registry(&t);
    r.owners.push(OwnerSession {
        owner: owner(),
        session: d(20),
        expires_ms: 50_000,
    });
    let mut foreign = owner();
    foreign.subject = OwnerId([98; 16]);
    r.owners.push(OwnerSession {
        owner: foreign.clone(),
        session: d(19),
        expires_ms: 50_000,
    });
    let c = ManualClock::new();
    let mut g = create(&t.store(), &r, &c);
    register(&mut g, &r.workers[&worker_id(8)], 8, 40, false, true);
    let a = task("domain-a", 1);
    let ga = signed_grant(&a, 1);
    let mut gate = ReadGate::new(&t.store(), 1, owner_scope(&a, &ga), NOW);
    assert!(g.read_owner(&a, &ga, &mut gate).unwrap().is_none());
    let pa = propose(&mut g, &a, &ga);
    let hold = held(g.admit(&a, &ga, &pa).unwrap());
    let before = std::fs::read(t.store().join("state.v1")).unwrap();
    let mut gate = ReadGate::new(&t.store(), 1, owner_scope(&a, &ga), NOW);
    let v = g.read_owner(&a, &ga, &mut gate).unwrap().unwrap();
    assert_eq!(v.entry.state, TaskState::Pending);
    assert_eq!(
        v.correlation,
        Some(LeaseCorrelation::from_hold(&hold).unwrap())
    );
    assert!(v.settlement.is_none());
    assert_eq!(g.read_owner(&a, &ga, &mut gate).unwrap().unwrap(), v);
    let mut invalid = ga.clone();
    invalid.signature = loxi_core::Signature(List(vec![0; 64]));
    assert!(g.read_owner(&a, &invalid, &mut gate).is_err());
    let mut new_session = signed_grant(&a, 2);
    new_session.body.session = d(20);
    new_session.signature = sign(&new_session.body);
    let mut wrong = ReadGate::new(&t.store(), 1, owner_scope(&a, &new_session), NOW);
    assert!(g.read_owner(&a, &new_session, &mut wrong).is_err());
    let mut other = a.clone();
    other.key.owner = foreign;
    let mut other_grant = signed_grant(&other, 3);
    other_grant.body.session = d(19);
    other_grant.signature = sign(&other_grant.body);
    let mut foreign_gate = ReadGate::new(&t.store(), 1, owner_scope(&other, &other_grant), NOW);
    assert!(g.read_owner(&a, &ga, &mut foreign_gate).is_err());
    assert!(g
        .read_owner(&other, &other_grant, &mut foreign_gate)
        .unwrap()
        .is_none());
    let mut changed = a.clone();
    changed.requirement.inputs.0[0].content = d(98);
    let changed_grant = signed_grant(&changed, 4);
    let mut wrong = ReadGate::new(&t.store(), 1, owner_scope(&changed, &changed_grant), NOW);
    assert!(matches!(
        g.read_owner(&changed, &changed_grant, &mut wrong),
        Err(GridError::Unauthorized)
    ));
    assert_eq!(std::fs::read(t.store().join("state.v1")).unwrap(), before);
    assert_eq!(
        g.admit(&a, &ga, &pa).unwrap(),
        AdmissionOutcome::CredentialReplay
    );
    let fresh = signed_grant(&a, 5);
    assert_eq!(g.read_owner(&a, &fresh, &mut gate).unwrap(), Some(v));
    assert_eq!(
        replay_existing(&mut g, &a, &fresh, &pa).unwrap(),
        AdmissionOutcome::Existing
    );
    assert_eq!(g.entry(&a, &ga).unwrap().unwrap().state, TaskState::Pending);
}

#[test]
fn f1_original_ack_and_receipt_readback_survive_reopen_without_release_replay() {
    let t = Temp::new();
    let mut r = registry(&t);
    let c = ManualClock::new();
    let mut g = create(&t.store(), &r, &c);
    let _handle = register(&mut g, &r.workers[&worker_id(8)], 8, 40, false, true);
    let a = task("domain-a", 1);
    let ga = signed_grant(&a, 1);
    let pa = propose(&mut g, &a, &ga);
    let hold = held(g.admit(&a, &ga, &pa).unwrap());
    confirm_refresh(&mut g, &a, &ga, &hold, NOW);
    let mut tr = SimTransport::default();
    g.dispatch_once(&a, &ga, &mut tr).unwrap();
    g.record_barrier(tr.barrier.as_ref().unwrap(), None)
        .unwrap();
    let ack = ack_for(
        &hold,
        tr.intent.as_ref().unwrap(),
        tr.barrier.as_ref().unwrap(),
        NOW,
    );
    let proof = signed_ack(ack.clone(), NOW);
    let corr = ack.correlation.clone();
    let mut worker_gate = ReadGate::new(
        &t.store(),
        1,
        ReadScope::WorkerSettlement(corr.clone()),
        NOW,
    );
    assert!(g
        .read_worker_settlement(&corr, &mut worker_gate)
        .unwrap()
        .is_none());
    let receipt = g.settle(proof.clone(), None).unwrap();
    let expected = SettlementReadback {
        receipt,
        proof: proof.clone(),
    };
    let mut worker_gate = ReadGate::new(
        &t.store(),
        1,
        ReadScope::WorkerSettlement(corr.clone()),
        NOW,
    );
    assert_eq!(
        g.read_worker_settlement(&corr, &mut worker_gate).unwrap(),
        Some(expected.clone())
    );
    let mut owner_gate = ReadGate::new(&t.store(), 1, owner_scope(&a, &ga), NOW);
    assert_eq!(
        g.read_owner(&a, &ga, &mut owner_gate)
            .unwrap()
            .unwrap()
            .settlement,
        Some(expected.clone())
    );
    drop(g);
    r.revision = 2;
    r.confirmed_through_ms = NOW + 10_000;
    c.set(NOW + 10_000);
    let mut g = reopen(&t.store(), r, c.clone(), NOW + 10_000).unwrap();
    let before = std::fs::read(t.store().join("state.v1")).unwrap();
    let mut worker_gate = ReadGate::new(
        &t.store(),
        2,
        ReadScope::WorkerSettlement(corr.clone()),
        NOW + 10_000,
    );
    assert_eq!(
        g.read_worker_settlement(&corr, &mut worker_gate).unwrap(),
        Some(expected.clone())
    );
    let mut owner_gate = ReadGate::new(&t.store(), 2, owner_scope(&a, &ga), NOW + 10_000);
    assert_eq!(
        g.read_owner(&a, &ga, &mut owner_gate)
            .unwrap()
            .unwrap()
            .settlement,
        Some(expected)
    );
    let mut live = ReadGate::new(
        &t.store(),
        2,
        ReadScope::WorkerHeld(corr.clone()),
        NOW + 10_000,
    );
    assert!(g.observe_held(&corr, &mut live).is_err());
    assert!(g
        .dispatch_once(&a, &ga, &mut SimTransport::default())
        .is_err());
    assert_eq!(std::fs::read(t.store().join("state.v1")).unwrap(), before);
}

#[test]
fn f1_no_dispatch_requires_positive_original_proof_and_preserves_uncertainty() {
    let t = Temp::new();
    let r = registry(&t);
    let c = ManualClock::new();
    let mut g = create(&t.store(), &r, &c);
    register(&mut g, &r.workers[&worker_id(8)], 8, 40, false, true);
    let a = task("domain-a", 1);
    let ga = signed_grant(&a, 1);
    let pa = propose(&mut g, &a, &ga);
    let h = held(g.admit(&a, &ga, &pa).unwrap());
    let corr = LeaseCorrelation::from_hold(&h).unwrap();
    g.cancel(&a, &ga).unwrap();
    let mut gate = ReadGate::new(
        &t.store(),
        1,
        ReadScope::WorkerSettlement(corr.clone()),
        NOW,
    );
    assert!(g
        .read_worker_settlement(&corr, &mut gate)
        .unwrap()
        .is_none());
    let fake = NoDispatchProof {
        correlation: corr.clone(),
        confirmation_digest: None,
        rejection_digest: Some(d(90)),
        intent_digest: None,
        start_evidence_digest: None,
        evidence: EvidenceKind::NeverEnqueued,
        evidence_digest: d(80),
        stopped_custody_rev: 4,
        stopped_ms: NOW,
    };
    assert!(g
        .settle(
            ReleaseProof::NeverDispatched(support::control(
                ControlBody::NoDispatchProof(fake),
                h.placement.host,
                NOW,
                NOW + 200
            )),
            None
        )
        .is_err());
    assert_eq!(g.cancellation_requests().unwrap(), vec![corr.clone()]);
    c.set(NOW + 5000);
    let now = NOW + 5000;
    let b = support::recovery(&h, now, None, None);
    let mut tr = support::Fence {
        calls: 0,
        now,
        response: None,
    };
    assert_eq!(
        g.fence_never_confirmed(&b, &original_secret(&t, &h), &mut tr)
            .unwrap(),
        ConfirmationOutcome::NeverConfirmed
    );
    let ControlBody::NodeConfirmation(n) = tr.response.unwrap().message.body else {
        panic!()
    };
    let proof = ReleaseProof::NeverDispatched(support::control(
        ControlBody::NoDispatchProof(NoDispatchProof {
            correlation: corr.clone(),
            confirmation_digest: None,
            rejection_digest: Some(digest(&n).unwrap()),
            intent_digest: None,
            start_evidence_digest: None,
            evidence: EvidenceKind::NeverEnqueued,
            evidence_digest: d(80),
            stopped_custody_rev: n.committed_custody_rev,
            stopped_ms: now,
        }),
        h.placement.host,
        now,
        now + 200,
    ));
    let mut wrong = proof.clone();
    if let ReleaseProof::NeverDispatched(ref mut p) = wrong {
        p.signature.0 .0[0] ^= 1;
    }
    assert!(g.settle(wrong, None).is_err());
    let receipt = g.settle(proof.clone(), None).unwrap();
    let expected = SettlementReadback { receipt, proof };
    let mut gate = ReadGate::new(&t.store(), 1, ReadScope::WorkerSettlement(corr), now);
    assert_eq!(
        g.read_worker_settlement(&expected.proof.correlation().unwrap().clone(), &mut gate)
            .unwrap(),
        Some(expected)
    );
    assert!(g.cancellation_requests().unwrap().is_empty());
}

#[test]
fn f1_denied_or_expired_read_gate_and_monotonic_deadline_fail_closed() {
    let t = Temp::new();
    let r = registry(&t);
    let c = ManualClock::new();
    let mut g = create(&t.store(), &r, &c);
    let handle = register(&mut g, &r.workers[&worker_id(8)], 8, 40, false, true);
    let mut gate = ReadGate::new(&t.store(), 1, ReadScope::WorkerNode(handle.clone()), NOW);
    gate.omit = true;
    assert!(g.observe_node(&handle, &mut gate).is_err());
    let mut gate = ReadGate::new(&t.store(), 1, ReadScope::WorkerNode(handle.clone()), NOW);
    gate.deny_second = true;
    assert!(g.observe_node(&handle, &mut gate).is_err());
    let mut gate = ReadGate::new(&t.store(), 1, ReadScope::WorkerNode(handle.clone()), NOW);
    gate.deny_after = true;
    assert!(g.observe_node(&handle, &mut gate).is_err());
    let mut gate = ReadGate::new(&t.store(), 1, ReadScope::WorkerNode(handle.clone()), NOW);
    gate.time.observed_ms = NOW - 1;
    assert!(g.observe_node(&handle, &mut gate).is_err());
    let mut gate = ReadGate::new(&t.store(), 1, ReadScope::WorkerNode(handle.clone()), NOW);
    gate.second_time = Some(ReadTime {
        observed_ms: NOW,
        expires_ms: NOW + 10,
    });
    gate.after_mono = Some((c.clone(), 10));
    assert!(g.observe_node(&handle, &mut gate).is_err());
    let mut gate = ReadGate::new(&t.store(), 1, ReadScope::WorkerNode(handle.clone()), NOW);
    gate.after_clock = Some((c.clone(), NOW + 50));
    assert!(g.observe_node(&handle, &mut gate).is_err());
    let a = task("domain-a", 1);
    let ga = signed_grant(&a, 1);
    let pa = propose(&mut g, &a, &ga);
    let hold = held(g.admit(&a, &ga, &pa).unwrap());
    let corr = LeaseCorrelation::from_hold(&hold).unwrap();
    confirm_refresh(&mut g, &a, &ga, &hold, NOW + 50);
    g.dispatch_once(&a, &ga, &mut SimTransport::default())
        .unwrap();
    let before = std::fs::read(t.store().join("state.v1")).unwrap();
    c.mono.set(10 + (pa.body.dispatch_deadline_ms - (NOW + 50)));
    let mut gate = ReadGate::new(&t.store(), 1, ReadScope::WorkerHeld(corr.clone()), NOW + 50);
    assert!(g.observe_held(&corr, &mut gate).is_err());
    assert_eq!(std::fs::read(t.store().join("state.v1")).unwrap(), before);
    g.watchdog().unwrap();
    assert_eq!(g.cancellation_requests().unwrap(), vec![corr]);
}

#[test]
fn f1_readback_detects_in_process_snapshot_replacement_and_poisons() {
    let t = Temp::new();
    let r = registry(&t);
    let c = ManualClock::new();
    let mut g = create(&t.store(), &r, &c);
    register(&mut g, &r.workers[&worker_id(8)], 8, 40, false, true);
    let a = task("domain-a", 1);
    let ga = signed_grant(&a, 1);
    let old = std::fs::read(t.store().join("state.v1")).unwrap();
    let pa = propose(&mut g, &a, &ga);
    held(g.admit(&a, &ga, &pa).unwrap());
    let mut gate = ReadGate::new(&t.store(), 1, owner_scope(&a, &ga), NOW);
    std::fs::write(t.store().join("state.v1"), &old).unwrap();
    assert!(g.read_owner(&a, &ga, &mut gate).is_err());
    assert_eq!(gate.calls, 0);
    assert!(matches!(
        g.dispatch_once(&a, &ga, &mut SimTransport::default()),
        Err(GridError::Poisoned)
    ));
    assert_eq!(std::fs::read(t.store().join("state.v1")).unwrap(), old);
}

// An external gate may fail, omit its callback, or suppress a callback error.
// Simulate an independent durable-state replacement at its return boundary.
#[derive(Clone, Copy)]
enum R2GateExit {
    DeniedAfterCallback,
    DeniedWithoutCallback,
    OmittedCallback,
    SuppressedCallbackError,
}
struct R2RollbackGate {
    access: ReadGate,
    path: PathBuf,
    old: Vec<u8>,
    exit: R2GateExit,
    clock: ManualClock,
}
impl ReadAuthority for R2RollbackGate {
    fn with_read(
        &mut self,
        _: &ReadScope,
        op: impl FnOnce(&mut dyn ReadAccess) -> GridResult<()>,
    ) -> GridResult<()> {
        let result = match self.exit {
            R2GateExit::DeniedAfterCallback => {
                op(&mut self.access)?;
                Err(GridError::Unauthorized)
            }
            R2GateExit::DeniedWithoutCallback => Err(GridError::Unauthorized),
            R2GateExit::OmittedCallback => Ok(()),
            R2GateExit::SuppressedCallbackError => {
                self.access.deny_second = true;
                assert!(matches!(op(&mut self.access), Err(GridError::Unauthorized)));
                Ok(())
            }
        };
        std::fs::write(&self.path, &self.old).unwrap();
        // Expiry must not overwrite the rolled-back bytes with a closure.
        self.clock.set(NOW + 10_000);
        result
    }
}

#[test]
fn f1_r2_all_outer_gate_exits_check_durable_custody_before_effects() {
    for exit in [
        R2GateExit::DeniedAfterCallback,
        R2GateExit::DeniedWithoutCallback,
        R2GateExit::OmittedCallback,
        R2GateExit::SuppressedCallbackError,
    ] {
        let t = Temp::new();
        let r = registry(&t);
        let c = ManualClock::new();
        let mut g = create(&t.store(), &r, &c);
        register(&mut g, &r.workers[&worker_id(8)], 8, 40, false, true);
        let a = task("domain-a", 1);
        let ga = signed_grant(&a, 1);
        let path = t.store().join("state.v1");
        let old = std::fs::read(&path).unwrap();
        let pa = propose(&mut g, &a, &ga);
        held(g.admit(&a, &ga, &pa).unwrap());
        let mut gate = R2RollbackGate {
            access: ReadGate::new(&t.store(), 1, owner_scope(&a, &ga), NOW),
            path: path.clone(),
            old: old.clone(),
            exit,
            clock: c.clone(),
        };
        assert!(matches!(
            g.read_owner(&a, &ga, &mut gate),
            Err(GridError::Corrupt)
        ));
        assert_eq!(
            gate.access.calls,
            match exit {
                R2GateExit::DeniedAfterCallback | R2GateExit::SuppressedCallbackError => 2,
                _ => 0,
            }
        );
        let mut tr = SimTransport::default();
        assert!(matches!(
            g.dispatch_once(&a, &ga, &mut tr),
            Err(GridError::Poisoned)
        ));
        assert!(matches!(
            g.cancellation_requests(),
            Err(GridError::Poisoned)
        ));
        assert_eq!(tr.calls, 0);
        assert_eq!(std::fs::read(&path).unwrap(), old);
    }
}

#[test]
fn f1_r2_ordinary_denial_is_not_poison_and_expiry_still_closes_before_effect() {
    for expire in [false, true] {
        let t = Temp::new();
        let r = registry(&t);
        let c = ManualClock::new();
        let mut g = create(&t.store(), &r, &c);
        register(&mut g, &r.workers[&worker_id(8)], 8, 40, false, true);
        let a = task("domain-a", 1);
        let ga = signed_grant(&a, 1);
        let pa = propose(&mut g, &a, &ga);
        let hold = held(g.admit(&a, &ga, &pa).unwrap());
        let path = t.store().join("state.v1");
        let before = std::fs::read(&path).unwrap();
        let mut gate = ReadGate::new(&t.store(), 1, owner_scope(&a, &ga), NOW);
        gate.deny_after = true;
        if expire {
            gate.after_clock = Some((c.clone(), NOW + 10_000));
        }
        assert!(matches!(
            g.read_owner(&a, &ga, &mut gate),
            Err(GridError::Unauthorized)
        ));
        assert_eq!(std::fs::read(&path).unwrap(), before);
        let mut tr = SimTransport::default();
        if expire {
            assert!(matches!(
                g.dispatch_once(&a, &ga, &mut tr),
                Err(GridError::Stale)
            ));
            assert_eq!(tr.calls, 0);
            assert_eq!(
                g.cancellation_requests().unwrap(),
                vec![LeaseCorrelation::from_hold(&hold).unwrap()]
            );
        } else {
            let mut omitted = ReadGate::new(&t.store(), 1, owner_scope(&a, &ga), NOW);
            omitted.omit = true;
            assert!(matches!(
                g.read_owner(&a, &ga, &mut omitted),
                Err(GridError::Unauthorized)
            ));
            assert_eq!(std::fs::read(&path).unwrap(), before);
            confirm_refresh(&mut g, &a, &ga, &hold, NOW);
            g.dispatch_once(&a, &ga, &mut tr).unwrap();
            assert_eq!(tr.calls, 1);
        }
    }
}

fn f1_r2_write_snapshot(path: &Path, disk: &serde_json::Value) -> Vec<u8> {
    let body = serde_json::to_vec(disk).unwrap();
    let mut bytes = Sha256::digest(&body).to_vec();
    bytes.extend(body);
    std::fs::write(path, &bytes).unwrap();
    bytes
}

#[test]
fn f1_runtime_deadline_field_without_intent_rejected() {
    let t = Temp::new();
    let mut r = registry(&t);
    let c = ManualClock::new();
    let mut g = create(&t.store(), &r, &c);
    register(&mut g, &r.workers[&worker_id(8)], 8, 40, false, true);
    let a = task("domain-a", 1);
    let ga = signed_grant(&a, 1);
    let pa = propose(&mut g, &a, &ga);
    held(g.admit(&a, &ga, &pa).unwrap());
    drop(g);
    let path = t.store().join("state.v1");
    let bytes = std::fs::read(&path).unwrap();
    let mut disk: serde_json::Value = serde_json::from_slice(&bytes[32..]).unwrap();
    assert!(disk["rows"][0]["intent"].is_null());
    disk["rows"][0]["runtime_deadline_ms"] = 0.into();
    let exact = f1_r2_write_snapshot(&path, &disk);
    r.revision = 2;
    r.confirmed_through_ms = NOW + 10_000;
    c.set(NOW + 10_000);
    assert!(matches!(
        reopen(&t.store(), r, c, NOW + 10_000),
        Err(GridError::Corrupt)
    ));
    assert_eq!(std::fs::read(&path).unwrap(), exact);
}

#[test]
fn f1_execution_cap_exactly_bound_to_intent_and_start() {
    let t = Temp::new();
    let mut r = registry(&t);
    let c = ManualClock::new();
    let mut g = create(&t.store(), &r, &c);
    register(&mut g, &r.workers[&worker_id(8)], 8, 40, false, true);
    let a = task("domain-a", 1);
    let ga = signed_grant(&a, 1);
    let mut ctx = context("domain-a", Purpose::Admission);
    ctx.validity.expires_ms = NOW + 500;
    let offer = g.catalogue(&a, &ga).unwrap().remove(0);
    let pa = signed_admission(g.propose(&a, &ga, ctx, &offer).unwrap());
    let hold = held(g.admit(&a, &ga, &pa).unwrap());
    confirm_refresh(&mut g, &a, &ga, &hold, NOW);
    let mut tr = SimTransport::default();
    g.dispatch_once(&a, &ga, &mut tr).unwrap();
    let intent = tr.intent.unwrap();
    assert_eq!(intent.max_execution_ms, Some(500));
    drop(g);
    let path = t.store().join("state.v1");
    let bytes = std::fs::read(&path).unwrap();
    let mut disk: serde_json::Value = serde_json::from_slice(&bytes[32..]).unwrap();
    // The current wire rejects zero caps; a positive cap is independent of Dd.
    let mut impossible = intent.clone();
    impossible.max_execution_ms = Some(0);
    assert!(encode(&impossible).is_err());
    // Rechecksum a valid intent frame with a changed binding to the signed start.
    let mut wrong = intent.clone();
    wrong.max_execution_ms = Some(499);
    disk["rows"][0]["intent"] = serde_json::json!(encode(&wrong).unwrap());
    let exact = f1_r2_write_snapshot(&path, &disk);
    r.revision = 2;
    r.confirmed_through_ms = NOW + 10_000;
    c.set(NOW + 10_000);
    assert!(matches!(
        reopen(&t.store(), r.clone(), c.clone(), NOW + 10_000),
        Err(GridError::Corrupt | GridError::Core(loxi_core::Error::Binding))
    ));
    assert_eq!(std::fs::read(&path).unwrap(), exact);
    std::fs::write(&path, &bytes).unwrap();
    let mut g = reopen(&t.store(), r, c, NOW + 10_000).unwrap();
    let mut gate = ReadGate::new(&t.store(), 2, owner_scope(&a, &ga), NOW + 10_000);
    let v = g.read_owner(&a, &ga, &mut gate).unwrap().unwrap();
    assert_eq!(v.entry.state, TaskState::Unknown);
    assert_eq!(
        v.correlation,
        Some(LeaseCorrelation::from_hold(&hold).unwrap())
    );
    assert!(v.settlement.is_none());
    assert_eq!(
        g.cancellation_requests().unwrap(),
        vec![LeaseCorrelation::from_hold(&hold).unwrap()]
    );
    let mut tr = SimTransport::default();
    assert!(g.dispatch_once(&a, &ga, &mut tr).is_err());
    assert_eq!(tr.calls, 0);
}

#[test]
fn f1_receipt_after_durable_commit_rejected_equal_original_preserved() {
    let t = Temp::new();
    let mut r = registry(&t);
    let c = ManualClock::new();
    let mut g = create(&t.store(), &r, &c);
    let _h = register(&mut g, &r.workers[&worker_id(8)], 8, 40, false, true);
    let a = task("domain-a", 1);
    let ga = signed_grant(&a, 1);
    let pa = propose(&mut g, &a, &ga);
    let hold = held(g.admit(&a, &ga, &pa).unwrap());
    confirm_refresh(&mut g, &a, &ga, &hold, NOW);
    let mut tr = SimTransport::default();
    g.dispatch_once(&a, &ga, &mut tr).unwrap();
    g.record_barrier(tr.barrier.as_ref().unwrap(), None)
        .unwrap();
    let ack = ack_for(
        &hold,
        tr.intent.as_ref().unwrap(),
        tr.barrier.as_ref().unwrap(),
        NOW,
    );
    let proof = signed_ack(ack.clone(), NOW);
    let receipt = g.settle(proof.clone(), None).unwrap();
    drop(g);
    let path = t.store().join("state.v1");
    let bytes = std::fs::read(&path).unwrap();
    let mut disk: serde_json::Value = serde_json::from_slice(&bytes[32..]).unwrap();
    let last = disk["last_ms"].as_u64().unwrap();
    let ControlBody::SettlementReceipt(body) = &receipt.message.body else {
        panic!()
    };
    assert_eq!(body.settled_ms, last);
    // All original signed receipt bytes and the replay index are kept, but
    // the durable journal clock is artificially behind the settlement.
    disk["last_ms"] = (last - 1).into();
    let exact = f1_r2_write_snapshot(&path, &disk);
    r.revision = 2;
    r.confirmed_through_ms = NOW + 10_000;
    c.set(NOW + 10_000);
    assert!(matches!(
        reopen(&t.store(), r.clone(), c.clone(), NOW + 10_000),
        Err(GridError::Corrupt)
    ));
    assert_eq!(std::fs::read(&path).unwrap(), exact);
    std::fs::write(&path, &bytes).unwrap();
    let mut g = reopen(&t.store(), r, c, NOW + 10_000).unwrap();
    let mut gate = ReadGate::new(&t.store(), 2, owner_scope(&a, &ga), NOW + 10_000);
    let before = std::fs::read(&path).unwrap();
    assert_eq!(
        g.read_owner(&a, &ga, &mut gate)
            .unwrap()
            .unwrap()
            .settlement,
        Some(SettlementReadback {
            receipt,
            proof: proof.clone()
        })
    );
    assert_eq!(std::fs::read(&path).unwrap(), before);
}

#[test]
fn f1_independent_checkpoint_rejects_valid_old_snapshot_across_restart() {
    let t = Temp::new();
    let mut r = registry(&t);
    let c = ManualClock::new();
    let mut g = create(&t.store(), &r, &c);
    register(&mut g, &r.workers[&worker_id(8)], 8, 40, false, true);
    let a = task("domain-a", 1);
    let ga = signed_grant(&a, 1);
    let old = std::fs::read(t.store().join("state.v1")).unwrap();
    let pa = propose(&mut g, &a, &ga);
    held(g.admit(&a, &ga, &pa).unwrap());
    drop(g);
    r.revision = 2;
    r.confirmed_through_ms = NOW + 10_000;
    c.set(NOW + 10_000);
    let mut legitimate = reopen(&t.store(), r.clone(), c.clone(), NOW + 10_000).unwrap();
    let mut gate = ReadGate::new(&t.store(), 2, owner_scope(&a, &ga), NOW + 10_000);
    let expected = legitimate.read_owner(&a, &ga, &mut gate).unwrap().unwrap();
    assert_eq!(expected.entry.state, TaskState::Unknown);
    assert!(expected.settlement.is_none());
    drop(legitimate);
    std::fs::write(t.store().join("state.v1"), old).unwrap();
    let mut rolled_back = reopen(&t.store(), r, c, NOW + 10_000).unwrap();
    assert!(matches!(
        rolled_back.read_owner(&a, &ga, &mut gate),
        Err(GridError::Unauthorized)
    ));
}

#[test]
fn f1_legacy_snapshot_and_missing_original_proof_fail_closed() {
    let t = Temp::new();
    let mut r = registry(&t);
    let c = ManualClock::new();
    let g = create(&t.store(), &r, &c);
    drop(g);
    let path = t.store().join("state.v1");
    let bytes = std::fs::read(&path).unwrap();
    let mut disk: serde_json::Value = serde_json::from_slice(&bytes[32..]).unwrap();
    disk["version"] = 1.into();
    let body = serde_json::to_vec(&disk).unwrap();
    let mut legacy = Sha256::digest(&body).to_vec();
    legacy.extend(body);
    std::fs::write(&path, &legacy).unwrap();
    r.revision = 2;
    r.confirmed_through_ms = NOW + 10_000;
    c.set(NOW + 10_000);
    assert!(reopen(&t.store(), r, c, NOW + 10_000).is_err());
    assert_eq!(std::fs::read(path).unwrap(), legacy);

    let t = Temp::new();
    let mut r = registry(&t);
    let c = ManualClock::new();
    let mut g = create(&t.store(), &r, &c);
    let _h = register(&mut g, &r.workers[&worker_id(8)], 8, 40, false, true);
    let a = task("domain-a", 1);
    let ga = signed_grant(&a, 1);
    let pa = propose(&mut g, &a, &ga);
    let hold = held(g.admit(&a, &ga, &pa).unwrap());
    confirm_refresh(&mut g, &a, &ga, &hold, NOW);
    let mut tr = SimTransport::default();
    g.dispatch_once(&a, &ga, &mut tr).unwrap();
    g.record_barrier(tr.barrier.as_ref().unwrap(), None)
        .unwrap();
    let ack = ack_for(
        &hold,
        tr.intent.as_ref().unwrap(),
        tr.barrier.as_ref().unwrap(),
        NOW,
    );
    let proof = signed_ack(ack.clone(), NOW);
    g.settle(proof.clone(), None).unwrap();
    drop(g);
    let path = t.store().join("state.v1");
    let bytes = std::fs::read(&path).unwrap();
    let disk: serde_json::Value = serde_json::from_slice(&bytes[32..]).unwrap();
    r.revision = 2;
    r.confirmed_through_ms = NOW + 10_000;
    c.set(NOW + 10_000);
    let mut conflicting = ack.clone();
    conflicting.result = Some(d(92));
    for proof in [
        serde_json::Value::Null,
        serde_json::json!(encode(signed_ack(conflicting.clone(), NOW).signed()).unwrap()),
    ] {
        let mut corrupted = disk.clone();
        corrupted["rows"][0]["proof"] = proof;
        let body = serde_json::to_vec(&corrupted).unwrap();
        let mut malformed = Sha256::digest(&body).to_vec();
        malformed.extend(body);
        std::fs::write(&path, &malformed).unwrap();
        assert!(reopen(&t.store(), r.clone(), c.clone(), NOW + 10_000).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), malformed);
    }
}
#[test]
fn f1_recovered_receipt_is_original_and_revoked_readers_fail_closed() {
    let t = Temp::new();
    let mut r = registry(&t);
    let c = ManualClock::new();
    let mut g = create(&t.store(), &r, &c);
    let _h = register(&mut g, &r.workers[&worker_id(8)], 8, 40, false, true);
    let a = task("domain-a", 1);
    let ga = signed_grant(&a, 1);
    let pa = propose(&mut g, &a, &ga);
    let hold = held(g.admit(&a, &ga, &pa).unwrap());
    confirm_refresh(&mut g, &a, &ga, &hold, NOW);
    let mut tr = SimTransport {
        fail: true,
        ..Default::default()
    };
    assert!(matches!(
        g.dispatch_once(&a, &ga, &mut tr),
        Err(GridError::TransportUnknown)
    ));
    let corr = LeaseCorrelation::from_hold(&hold).unwrap();
    drop(g);
    r.revision = 2;
    r.confirmed_through_ms = NOW + 10_000;
    c.set(NOW + 10_000);
    let mut g = reopen(&t.store(), r.clone(), c.clone(), NOW + 10_000).unwrap();
    let mut gate = ReadGate::new(&t.store(), 2, owner_scope(&a, &ga), NOW + 10_000);
    let historical = g.read_owner(&a, &ga, &mut gate).unwrap().unwrap();
    assert_eq!(historical.entry.state, TaskState::Unknown);
    assert_eq!(historical.correlation, Some(corr.clone()));
    assert!(historical.settlement.is_none());
    let secret = original_secret(&t, &hold);
    let b0 = support::recovery(
        &hold,
        NOW + 10_000,
        Some(tr.intent.as_ref().unwrap().confirmation_digest),
        Some(digest(tr.intent.as_ref().unwrap()).unwrap()),
    );
    g.record_barrier(tr.barrier.as_ref().unwrap(), Some((&b0, &secret)))
        .unwrap();
    let (binding, proof) = recovery_proof(
        &hold,
        tr.intent.as_ref().unwrap(),
        tr.barrier.as_ref().unwrap(),
        NOW + 10_000,
    );
    let secret = original_secret(&t, &hold);
    let receipt = g.settle(proof.clone(), Some((&binding, &secret))).unwrap();
    let expected = SettlementReadback {
        proof: proof.clone(),
        receipt,
    };
    let mut gate = ReadGate::new(&t.store(), 2, owner_scope(&a, &ga), NOW + 10_000);
    let history = g.read_owner(&a, &ga, &mut gate).unwrap().unwrap();
    assert_eq!(history.entry.state, TaskState::Unknown);
    assert_eq!(history.settlement, Some(expected.clone()));
    let mut worker_gate = ReadGate::new(
        &t.store(),
        2,
        ReadScope::WorkerSettlement(corr.clone()),
        NOW + 10_000,
    );
    assert_eq!(
        g.read_worker_settlement(&corr, &mut worker_gate).unwrap(),
        Some(expected)
    );
    let mut live = ReadGate::new(
        &t.store(),
        2,
        ReadScope::WorkerHeld(corr.clone()),
        NOW + 10_000,
    );
    assert!(g.observe_held(&corr, &mut live).is_err());
    r.revision = 3;
    r.owners.clear();
    r.workers.remove(&worker_id(8));
    replace(&mut g, r).unwrap();
    let before = std::fs::read(t.store().join("state.v1")).unwrap();
    let mut gate = ReadGate::new(&t.store(), 3, owner_scope(&a, &ga), NOW + 10_000);
    let mut worker_gate = ReadGate::new(
        &t.store(),
        3,
        ReadScope::WorkerSettlement(corr.clone()),
        NOW + 10_000,
    );
    assert!(g.read_owner(&a, &ga, &mut gate).is_err());
    assert!(g.read_worker_settlement(&corr, &mut worker_gate).is_err());
    assert_eq!(std::fs::read(t.store().join("state.v1")).unwrap(), before);
}
#[derive(Default)]
struct SimTransport {
    calls: usize,
    fail: bool,
    intent: Option<DispatchIntent>,
    barrier: Option<SignedControl>,
    path: Option<PathBuf>,
}
impl Transport for SimTransport {
    fn enqueue(&mut self, a: Assignment<'_>) -> std::result::Result<(), ()> {
        self.calls += 1;

        self.intent = Some(a.intent.clone());
        self.barrier = Some(support::barrier_for(
            a.task,
            a.intent,
            a.start,
            a.intent.intent_ms,
        ));
        assert_eq!(a.hold.lease, a.intent.correlation.lease);
        if let Some(path) = &self.path {
            let bytes = std::fs::read(path.join("state.v1")).unwrap();
            let disk: serde_json::Value = serde_json::from_slice(&bytes[32..]).unwrap();
            let expected = serde_json::to_value(encode(a.intent).unwrap()).unwrap();
            assert!(
                disk["rows"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|r| r["intent"] == expected),
                "intent was not durable before callback"
            );
        }
        if self.fail {
            Err(())
        } else {
            Ok(())
        }
    }
}
#[test]
fn competition_across_domains_atomic_tombstone_and_late_ack() {
    let temp = Temp::new();
    let mut r = registry(&temp);
    let c = ManualClock::new();
    let custody = std::sync::Arc::new(support::Custody {
        dir: temp.0.join("external-recovery"),
        mode: std::sync::atomic::AtomicU8::new(0),
    });
    let mut fa = fixture_for_worker(8, "domain-a");
    let fb = support::fixture_for("domain-b", "execute", 8, 3, 28);
    let other = support::registry(&fb, custody);
    let w = r.workers.get_mut(&worker_id(8)).unwrap();
    let bw = &other.workers[&worker_id(8)];
    w.domains.extend(bw.domains.clone());
    w.executors.extend(bw.executors.clone());
    w.executions.extend(bw.executions.clone());
    w.provider_policy
        .rules
        .0
        .extend(bw.provider_policy.rules.0.clone());
    w.provider_policy.rules.0.sort_by_key(|r| {
        (
            r.operation.clone(),
            r.module.clone(),
            r.profile.schema.clone(),
            r.profile.identity,
            r.executor,
        )
    });
    let pd = digest(&w.provider_policy).unwrap();
    for e in &mut w.executors {
        e.policy_digest = pd;
    }
    for x in &mut w.executions {
        let ControlBody::ExecutionAuthorization(mut a) = x.authorization.message.body.clone()
        else {
            panic!()
        };
        a.node_policy_digest = pd;
        a.descriptor_digest = digest(
            w.executors
                .iter()
                .find(|e| e.executor == a.executor)
                .unwrap(),
        )
        .unwrap();
        x.provision.descriptor_digest = a.descriptor_digest;
        a.provision_digest = digest(&x.provision).unwrap();
        x.authorization = support::control(
            ControlBody::ExecutionAuthorization(a),
            w.inventory.host,
            NOW,
            30_000,
        );
    }
    fa.snapshot.node_policy_digest = pd;
    r.workers.remove(&worker_id(9));
    let mut g = create(&temp.store(), &r, &c);
    register(&mut g, &r.workers[&worker_id(8)], 8, 40, false, true);
    let a = task("domain-a", 1);
    let b = task("domain-b", 2);
    let ga = signed_grant(&a, 1);
    let gb = signed_grant(&b, 2);
    let before = std::fs::read(temp.store().join("state.v1")).unwrap();
    assert_eq!(g.catalogue(&a, &ga).unwrap().len(), 1);
    assert_eq!(
        std::fs::read(temp.store().join("state.v1")).unwrap(),
        before
    );
    let pa = propose(&mut g, &a, &ga);
    let pb = propose(&mut g, &b, &gb);
    assert_eq!(pa.body.placement.host, pb.body.placement.host);
    assert_eq!(pa.body.resources, pb.body.resources);
    let h = held(g.admit(&a, &ga, &pa).unwrap());
    assert_eq!(g.admit(&b, &gb, &pb).unwrap(), AdmissionOutcome::Denied);
    assert_eq!(
        g.admit(&b, &gb, &pb).unwrap(),
        AdmissionOutcome::CredentialReplay
    );
    assert_eq!(g.entry(&b, &gb).unwrap().unwrap().state, TaskState::Failed);
    assert!(g.catalogue(&b, &gb).unwrap().is_empty());
    assert_eq!(
        replay_existing(&mut g, &b, &signed_grant(&b, 3), &pb).unwrap(),
        AdmissionOutcome::Existing
    );
    let mut changed = b.clone();
    changed.requirement.inputs.0[0].content = d(99);
    assert_eq!(
        replay_existing(&mut g, &changed, &signed_grant(&changed, 4), &pb).unwrap(),
        AdmissionOutcome::Conflict
    );
    let mut cf = support::Confirm {
        calls: 0,
        response: None,
        now: NOW,
        fail: false,
    };
    g.confirm_once(&a, &ga, &mut cf).unwrap();
    let mut snap = fa.snapshot.clone();
    snap.seq = 41;
    snap.custody_rev = 2;
    support::add_charge(&mut snap, &h, ChargeState::Confirmed);
    let ch = g.challenge(worker_id(8)).unwrap();
    let (rep, ann, snap) =
        registration_parts(&ch, &fa, snap, NOW, &r.workers[&worker_id(8)].executors);
    g.register(&ch, &rep, ann, snap).unwrap();
    let mut tr = SimTransport {
        path: Some(temp.store()),
        ..Default::default()
    };
    g.dispatch_once(&a, &ga, &mut tr).unwrap();
    assert!(g.dispatch_once(&a, &ga, &mut tr).is_err());
    assert_eq!(tr.calls, 1);
    g.record_barrier(tr.barrier.as_ref().unwrap(), None)
        .unwrap();
    let ack = ack_for(
        &h,
        tr.intent.as_ref().unwrap(),
        tr.barrier.as_ref().unwrap(),
        NOW,
    );
    let mut wrong = ack.clone();
    wrong.correlation.placement.epoch = EpochId([99; 16]);
    assert!(g.settle(signed_ack(wrong, NOW), None).is_err());
    let valid = signed_ack(ack, NOW);
    let mut bad = valid.signed().clone();
    bad.signature.0 .0[0] ^= 1;
    assert!(g.settle(ReleaseProof::Ack(bad), None).is_err());
    let receipt = g.settle(valid.clone(), None).unwrap();
    assert!(g.settle(valid.clone(), None).is_err());
    let mut snap = fa.snapshot.clone();
    snap.seq = 42;
    snap.custody_rev = 4;
    let ch = g.challenge(worker_id(8)).unwrap();
    let (rep, ann, snap) =
        registration_parts(&ch, &fa, snap, NOW, &r.workers[&worker_id(8)].executors);
    g.register(&ch, &rep, ann, snap).unwrap();
    let next = task("domain-b", 5);
    let gn = signed_grant(&next, 5);
    let pn = propose(&mut g, &next, &gn);
    let h2 = held(g.admit(&next, &gn, &pn).unwrap());
    assert!(h2.fence > h.fence);
    assert!(g.settle(valid.clone(), None).is_err());
    let corr = LeaseCorrelation::from_hold(&h).unwrap();
    let mut gate = ReadGate::new(
        &temp.store(),
        1,
        ReadScope::WorkerSettlement(corr.clone()),
        NOW,
    );
    assert_eq!(
        g.read_worker_settlement(&corr, &mut gate).unwrap(),
        Some(SettlementReadback {
            proof: valid,
            receipt
        })
    );
    assert_eq!(
        g.entry(&next, &gn).unwrap().unwrap().state,
        TaskState::Pending
    );
}
#[test]
fn global_issuer_jti_not_partitioned_by_domain() {
    let t = Temp::new();
    let r = registry(&t);
    let c = ManualClock::new();
    let mut g = create(&t.store(), &r, &c);
    register(&mut g, &r.workers[&worker_id(8)], 8, 40, false, true);
    register(&mut g, &r.workers[&worker_id(9)], 9, 41, false, true);
    let a = task("domain-a", 1);
    let b = task("domain-b", 2);
    let ga = signed_grant(&a, 1);
    let gb = signed_grant(&b, 1);
    let pa = propose(&mut g, &a, &ga);
    let pb = propose(&mut g, &b, &gb);
    held(g.admit(&a, &ga, &pa).unwrap());
    assert_eq!(
        g.admit(&b, &gb, &pb).unwrap(),
        AdmissionOutcome::CredentialReplay
    );
    assert!(g.entry(&b, &gb).unwrap().is_none());
}
#[test]
fn deterministic_exact_profile_without_ranking() {
    let t = Temp::new();
    let mut r = registry(&t);
    let c = ManualClock::new();
    let custody = std::sync::Arc::new(support::Custody {
        dir: t.0.join("external-recovery"),
        mode: std::sync::atomic::AtomicU8::new(0),
    });
    for n in [9, 10] {
        let f = fixture_for_worker(n, "domain-a");
        let x = support::registry(&f, custody.clone());
        r.workers.extend(x.workers);
        r.control_keys.extend(x.control_keys);
    }
    let mut g = create(&t.store(), &r, &c);
    register(&mut g, &r.workers[&worker_id(10)], 10, 42, false, false);
    register(&mut g, &r.workers[&worker_id(9)], 9, 41, false, true);
    register(&mut g, &r.workers[&worker_id(8)], 8, 40, false, true);
    let a = task("domain-a", 1);
    let ga = signed_grant(&a, 1);
    let offers = g.catalogue(&a, &ga).unwrap();
    assert_eq!(offers.len(), 2);
    assert!(offers.iter().all(|o| o.profile == a.requirement.profile));
    assert_eq!(propose(&mut g, &a, &ga).body.placement.worker, worker_id(8)); // stable deterministic enumeration, no ranking
    let mut impossible = a.clone();
    impossible.requirement.resources.axes.0[0].min = 2000;
    let gi = signed_grant(&impossible, 3);
    assert!(g.catalogue(&impossible, &gi).unwrap().is_empty());
    let mut absent = a.clone();
    absent.requirement.profile.identity = d(99);
    let gx = signed_grant(&absent, 4);
    assert!(g.catalogue(&absent, &gx).is_err());
}
#[test]
fn auth_malformed_proposal_and_wrong_roles_fail_closed() {
    let t = Temp::new();
    let r = registry(&t);
    let c = ManualClock::new();
    let mut g = create(&t.store(), &r, &c);
    let f = fixture_for_worker(8, "domain-a");
    let challenge = g.challenge(worker_id(8)).unwrap();
    let (report, ann, snap) = registration_parts(
        &challenge,
        &f,
        f.snapshot.clone(),
        NOW,
        &[f.executor.clone()],
    );
    let mut wrong = report.clone();
    wrong.signature.0 .0[0] ^= 1;
    assert!(g
        .register(&challenge, &wrong, ann.clone(), snap.clone())
        .is_err());
    let wrong_role = support::signed(report.message.clone(), 9);
    assert!(g
        .register(&challenge, &wrong_role, ann.clone(), snap.clone())
        .is_err());
    g.register(&challenge, &report, ann.clone(), snap.clone())
        .unwrap();
    assert!(g.register(&challenge, &report, ann, snap).is_err());
    let a = task("domain-a", 1);
    let ga = signed_grant(&a, 1);
    let mut invalid = ga.clone();
    invalid.signature.0 .0[0] ^= 1;
    assert!(g.catalogue(&a, &invalid).is_err());
    let mut wrong = ga.clone();
    wrong.body.context.audience_id = ServiceId([99; 16]);
    wrong.signature = sign(&wrong.body);
    assert!(g.catalogue(&a, &wrong).is_err());
    let pa = propose(&mut g, &a, &ga);
    let mut foreign = pa.body.clone();
    foreign.placement.epoch = EpochId([99; 16]);
    let foreign = signed_admission(foreign);
    assert!(g.admit(&a, &ga, &foreign).is_err());
    let mut frame = encode(&a).unwrap();
    frame.push(0);
    assert!(matches!(
        decode::<TaskRequest>(&frame),
        Err(loxi_core::Error::Trailing)
    ));
    let mut frame = encode(&ga).unwrap();
    frame[5] ^= 0xff;
    assert!(decode::<SignedOwnerGrant>(&frame).is_err());
    held(
        g.admit(
            &decode(&encode(&a).unwrap()).unwrap(),
            &decode(&encode(&ga).unwrap()).unwrap(),
            &decode(&encode(&pa).unwrap()).unwrap(),
        )
        .unwrap(),
    );
}
#[test]
fn report_freshness_authenticated_refresh_expiry_and_clock_regression() {
    let t = Temp::new();
    let r = registry(&t);
    let c = ManualClock::new();
    let mut g = create(&t.store(), &r, &c);
    register(&mut g, &r.workers[&worker_id(8)], 8, 40, false, true);
    let a = task("domain-a", 1);
    let ga = signed_grant(&a, 1);
    c.set(NOW + 5000);
    assert!(g.catalogue(&a, &ga).unwrap().is_empty());
    // Only new authenticated advancing NodeReport can refresh.
    register(&mut g, &r.workers[&worker_id(8)], 8, 41, false, true);
    assert_eq!(g.catalogue(&a, &ga).unwrap().len(), 1);
    c.set(NOW + 9999);
    assert_eq!(g.catalogue(&a, &ga).unwrap().len(), 1);
    c.set(NOW + 9998);
    assert!(g.catalogue(&a, &ga).is_err());
    c.set(NOW + 9999);
    assert!(g.catalogue(&a, &ga).is_err());
}
#[test]
fn post_flush_expiry_never_enqueues_and_keeps_hold() {
    let t = Temp::new();
    let r = registry(&t);
    let c = ManualClock::new();
    let mut g = create(&t.store(), &r, &c);
    register(&mut g, &r.workers[&worker_id(8)], 8, 40, false, true);
    register(&mut g, &r.workers[&worker_id(9)], 9, 41, false, true);
    let a = task("domain-a", 1);
    let ga = signed_grant(&a, 1);
    let pa = propose(&mut g, &a, &ga);
    let hold = held(g.admit(&a, &ga, &pa).unwrap());
    confirm_refresh(&mut g, &a, &ga, &hold, NOW);
    c.queue([NOW, NOW, pa.body.dispatch_deadline_ms]);
    let mut tr = SimTransport::default();
    assert!(g.dispatch_once(&a, &ga, &mut tr).is_err());
    assert_eq!(tr.calls, 0);
    let bytes = std::fs::read(t.store().join("state.v1")).unwrap();
    let disk: serde_json::Value = serde_json::from_slice(&bytes[32..]).unwrap();
    assert!(
        disk["rows"][0]["intent"].is_array(),
        "post-flush test must retain committed intent"
    );
    assert_eq!(g.entry(&a, &ga).unwrap().unwrap().state, TaskState::Unknown);
    assert_eq!(g.cancellation_requests().unwrap().len(), 1);
    let b = task("domain-a", 2);
    let gb = signed_grant(&b, 2);
    assert!(g.catalogue(&b, &gb).unwrap().is_empty());
}
#[test]
fn registry_revocation_and_stale_snapshot_block_new_effects() {
    let t = Temp::new();
    let r = registry(&t);
    let c = ManualClock::new();
    let mut g = create(&t.store(), &r, &c);
    register(&mut g, &r.workers[&worker_id(8)], 8, 40, false, true);
    let a = task("domain-a", 1);
    let ga = signed_grant(&a, 1);
    let pa = propose(&mut g, &a, &ga);
    held(g.admit(&a, &ga, &pa).unwrap());
    let mut next = r.clone();
    next.revision = 2;
    next.owners.clear();
    replace(&mut g, next.clone()).unwrap();
    assert!(g.entry(&a, &ga).is_err());
    let mut tr = SimTransport::default();
    assert!(g.dispatch_once(&a, &ga, &mut tr).is_err());
    assert_eq!(tr.calls, 0);
    assert_eq!(g.cancellation_requests().unwrap().len(), 1);
    let mut revoked_readd = r.clone();
    revoked_readd.revision = 3;
    assert!(
        replace(&mut g, revoked_readd).is_err(),
        "revoked session cannot reappear"
    );
    assert!(g.catalogue(&a, &ga).is_err());
    next.revision = 4;
    next.confirmed_through_ms = NOW - 1;
    assert!(
        replace(&mut g, next).is_err(),
        "regressive watermark rejected"
    );
}
#[test]
fn cancel_disconnect_watchdog_do_not_free_and_no_dispatch_after_cancel() {
    let t = Temp::new();
    let r = registry(&t);
    let c = ManualClock::new();
    let mut g = create(&t.store(), &r, &c);
    let handle = register(&mut g, &r.workers[&worker_id(8)], 8, 40, false, true);
    register(&mut g, &r.workers[&worker_id(9)], 9, 41, false, true);
    let a = task("domain-a", 1);
    let ga = signed_grant(&a, 1);
    let pa = propose(&mut g, &a, &ga);
    let h = held(g.admit(&a, &ga, &pa).unwrap());
    let corr = LeaseCorrelation::from_hold(&h).unwrap();
    g.cancel(&a, &ga).unwrap();
    assert_eq!(
        g.entry(&a, &ga).unwrap().unwrap().state,
        TaskState::CancelRequested
    );
    let mut tr = SimTransport::default();
    assert!(g.dispatch_once(&a, &ga, &mut tr).is_err());
    assert_eq!(tr.calls, 0);
    g.disconnect(&handle).unwrap();
    assert_eq!(g.entry(&a, &ga).unwrap().unwrap().state, TaskState::Unknown);
    assert_eq!(g.cancellation_requests().unwrap(), vec![corr]);
    let b = task("domain-b", 2);
    let gb = signed_grant(&b, 2);
    let pb = propose(&mut g, &b, &gb);
    let h2 = held(g.admit(&b, &gb, &pb).unwrap());
    confirm_refresh(&mut g, &b, &gb, &h2, NOW);
    g.dispatch_once(&b, &gb, &mut tr).unwrap();
    c.mono.set(pb.body.dispatch_deadline_ms - NOW);
    assert_eq!(g.watchdog().unwrap(), 1);
    assert_eq!(g.entry(&b, &gb).unwrap().unwrap().state, TaskState::Unknown);
    assert_eq!(g.cancellation_requests().unwrap().len(), 2);
}
#[test]
fn uncertain_transport_reopen_and_recovery_after_owner_revocation() {
    let t = Temp::new();
    let r = registry(&t);
    let c = ManualClock::new();
    let mut g = create(&t.store(), &r, &c);
    register(&mut g, &r.workers[&worker_id(8)], 8, 40, false, true);
    let a = task("domain-a", 1);
    let ga = signed_grant(&a, 1);
    let pa = propose(&mut g, &a, &ga);
    let h = held(g.admit(&a, &ga, &pa).unwrap());
    confirm_refresh(&mut g, &a, &ga, &h, NOW);
    let mut tr = SimTransport {
        fail: true,
        ..Default::default()
    };
    assert!(matches!(
        g.dispatch_once(&a, &ga, &mut tr),
        Err(GridError::TransportUnknown)
    ));
    assert_eq!(tr.calls, 1);
    assert_eq!(g.entry(&a, &ga).unwrap().unwrap().state, TaskState::Unknown);
    drop(g);
    let mut r2 = r.clone();
    r2.revision = 2;
    r2.confirmed_through_ms = 41_000;
    r2.owners.clear();
    r2.workers
        .get_mut(&worker_id(8))
        .unwrap()
        .executions
        .clear();
    c.set(41_000);
    let mut g = reopen(&t.store(), r2.clone(), c.clone(), 41_000).unwrap();
    let secret = original_secret(&t, &h);
    let b0 = support::recovery(
        &h,
        41_000,
        Some(tr.intent.as_ref().unwrap().confirmation_digest),
        Some(digest(tr.intent.as_ref().unwrap()).unwrap()),
    );
    g.record_barrier(tr.barrier.as_ref().unwrap(), Some((&b0, &secret)))
        .unwrap();
    let (b, p) = recovery_proof(
        &h,
        tr.intent.as_ref().unwrap(),
        tr.barrier.as_ref().unwrap(),
        41_000,
    );
    let secret = original_secret(&t, &h);
    assert!(g.settle(p.clone(), Some((&b, &[0; 32]))).is_err());
    let mut invalid = p.signed().clone();
    invalid.signature.0 .0[0] ^= 1;
    assert!(g
        .settle(ReleaseProof::Recovery(invalid), Some((&b, &secret)))
        .is_err());
    let receipt = g.settle(p.clone(), Some((&b, &secret))).unwrap();
    assert!(g.settle(p.clone(), Some((&b, &secret))).is_err());
    assert!(g.cancellation_requests().unwrap().is_empty());
    drop(g);
    r2.revision = 3;
    r2.confirmed_through_ms = 51_000;
    c.set(51_000);
    let mut g = reopen(&t.store(), r2, c, 51_000).unwrap();
    let corr = LeaseCorrelation::from_hold(&h).unwrap();
    let mut gate = ReadGate::new(
        &t.store(),
        3,
        ReadScope::WorkerSettlement(corr.clone()),
        51_000,
    );
    assert_eq!(
        g.read_worker_settlement(&corr, &mut gate).unwrap(),
        Some(SettlementReadback { proof: p, receipt })
    );
}
#[test]
fn store_exclusive_reopen_rollback_and_pending_fail_closed() {
    let t = Temp::new();
    let r = registry(&t);
    let c = ManualClock::new();
    let g = create(&t.store(), &r, &c);
    let mut next = r.clone();
    next.revision = 2;
    assert!(matches!(
        reopen(&t.store(), next.clone(), c.clone(), NOW),
        Err(GridError::Busy)
    ));
    drop(g);
    assert!(reopen(&t.store(), r, c.clone(), NOW).is_err());
    c.set(NOW + 10_000);
    next.confirmed_through_ms = NOW + 10_000;
    let g = reopen(&t.store(), next.clone(), c.clone(), NOW + 10_000).unwrap();
    drop(g);
    std::fs::write(
        t.store().join("pending.v1"),
        b"synthetic interrupted commit",
    )
    .unwrap();
    next.revision = 3;
    assert!(matches!(
        reopen(&t.store(), next, c, NOW + 10_000),
        Err(GridError::Corrupt)
    ));
}
#[test]
fn failed_intent_persistence_never_invokes_transport() {
    let t = Temp::new();
    let r = registry(&t);
    let c = ManualClock::new();
    let mut g = create(&t.store(), &r, &c);
    register(&mut g, &r.workers[&worker_id(8)], 8, 40, false, true);
    let a = task("domain-a", 1);
    let ga = signed_grant(&a, 1);
    let pa = propose(&mut g, &a, &ga);
    let hold = held(g.admit(&a, &ga, &pa).unwrap());
    confirm_refresh(&mut g, &a, &ga, &hold, NOW);
    let before = std::fs::read(t.store().join("state.v1")).unwrap();
    std::fs::write(
        t.store().join("pending.v1"),
        b"synthetic occupied pending path",
    )
    .unwrap();
    let mut tr = SimTransport::default();
    assert!(g.dispatch_once(&a, &ga, &mut tr).is_err());
    assert_eq!(tr.calls, 0);
    assert!(matches!(
        g.dispatch_once(&a, &ga, &mut tr),
        Err(GridError::Poisoned)
    ));
    assert_eq!(std::fs::read(t.store().join("state.v1")).unwrap(), before);
    drop(g);
    let mut r2 = r;
    r2.revision = 2;
    assert!(matches!(
        reopen(&t.store(), r2, c, NOW),
        Err(GridError::Corrupt)
    ));
}
struct ExitTransport {
    marker: PathBuf,
}
impl Transport for ExitTransport {
    fn enqueue(&mut self, _: Assignment<'_>) -> std::result::Result<(), ()> {
        let mut f = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&self.marker)
            .unwrap();
        f.write_all(b"one enqueue attempt").unwrap();
        f.sync_all().unwrap();
        std::process::exit(73)
    }
}
#[test]
fn crash_helper() {
    let Ok(path) = std::env::var("LOXI_TEST_CRASH_PATH") else {
        return;
    };
    let path = PathBuf::from(path);
    assert!(path.starts_with(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target/test-state")));
    let r = registry_at(&path);
    let c = ManualClock::new();
    let mut g = create(&path.join("journal"), &r, &c);
    register(&mut g, &r.workers[&worker_id(8)], 8, 40, false, true);
    let a = task("domain-a", 1);
    let ga = signed_grant(&a, 1);
    let pa = propose(&mut g, &a, &ga);
    let hold = held(g.admit(&a, &ga, &pa).unwrap());
    confirm_refresh(&mut g, &a, &ga, &hold, NOW);
    let mut tr = ExitTransport {
        marker: path.join("attempt"),
    };
    let _ = g.dispatch_once(&a, &ga, &mut tr);
    panic!("child did not exit at enqueue");
}
#[test]
fn abrupt_process_exit_after_intent_never_replays() {
    let t = Temp::new();
    let output = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "crash_helper", "--nocapture"])
        .env("LOXI_TEST_CRASH_PATH", &t.0)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(73));
    assert_eq!(
        std::fs::read(t.0.join("attempt")).unwrap(),
        b"one enqueue attempt"
    );
    let mut r = registry(&t);
    r.revision = 2;
    let c = ManualClock::new();
    c.set(NOW + 10_000);
    r.confirmed_through_ms = NOW + 10_000;
    let mut g = reopen(&t.store(), r.clone(), c, NOW + 10_000).unwrap();
    let a = task("domain-a", 1);
    let ga = signed_grant(&a, 1);
    assert_eq!(g.entry(&a, &ga).unwrap().unwrap().state, TaskState::Unknown);
    let disk: serde_json::Value =
        serde_json::from_slice(&std::fs::read(t.store().join("state.v1")).unwrap()[32..]).unwrap();
    let pa: SignedAdmission =
        decode(&serde_json::from_value::<Vec<u8>>(disk["rows"][0]["admission"].clone()).unwrap())
            .unwrap();
    assert_eq!(
        replay_existing(&mut g, &a, &signed_grant(&a, 2), &pa).unwrap(),
        AdmissionOutcome::Existing
    );
    let mut tr = SimTransport::default();
    assert!(g.dispatch_once(&a, &ga, &mut tr).is_err());
    assert_eq!(tr.calls, 0);
    assert!(g.dispatch_once(&a, &ga, &mut tr).is_err());
    register(&mut g, &r.workers[&worker_id(9)], 9, 41, false, true);
    let b = task("domain-b", 2);
    let gb = signed_grant(&b, 3);
    assert_eq!(g.catalogue(&b, &gb).unwrap().len(), 1);
    assert_eq!(g.cancellation_requests().unwrap().len(), 1);
}
#[test]
fn rsa_signature_real_and_algorithm_confusion_rejected() {
    use rand::{rngs::StdRng, SeedableRng};
    use rsa::{
        pkcs1v15::SigningKey as RsaSigning, signature::SignatureEncoding, RsaPrivateKey,
        RsaPublicKey,
    };
    let mut rng = StdRng::seed_from_u64(1234);
    let private = RsaPrivateKey::new(&mut rng, 2048).unwrap();
    let public = PublicKey::Rs256(RsaPublicKey::from(&private));
    let t = task("domain-a", 1);
    let body = encode(&t).unwrap();
    let signer = RsaSigning::<sha2::Sha256>::new(private);
    let sig = signer.sign(&body).to_vec();
    public
        .verify(SignatureAlgorithm::Rs256, &body, &sig)
        .unwrap();
    assert!(public
        .verify(SignatureAlgorithm::Ed25519, &body, &sig)
        .is_err());
    let mut altered = body;
    altered.push(0);
    assert!(public
        .verify(SignatureAlgorithm::Rs256, &altered, &sig)
        .is_err());
    let temp = Temp::new();
    let clock = ManualClock::new();
    let mut r = registry(&temp);
    r.keys.insert((ISSUER, KEY), public);
    for p in r.policies.values_mut() {
        for scope in &mut p.keys.0 {
            scope.algorithm = SignatureAlgorithm::Rs256;
        }
    }
    let mut g = create(&temp.store(), &r, &clock);
    register(&mut g, &r.workers[&worker_id(8)], 8, 40, false, true);
    let mut grant = signed_grant(&t, 1);
    grant.body.context.algorithm = SignatureAlgorithm::Rs256;
    grant.signature =
        loxi_core::Signature(List(signer.sign(&encode(&grant.body).unwrap()).to_vec()));
    let mut ctx = context("domain-a", Purpose::Admission);
    ctx.algorithm = SignatureAlgorithm::Rs256;
    let offer = g.catalogue(&t, &grant).unwrap().remove(0);
    let body = g.propose(&t, &grant, ctx, &offer).unwrap();
    let admission = SignedAdmission {
        signature: loxi_core::Signature(List(signer.sign(&encode(&body).unwrap()).to_vec())),
        body,
    };
    held(g.admit(&t, &grant, &admission).unwrap());
}
#[test]
fn key_role_and_generation_history_survive_reopen() {
    let t = Temp::new();
    let r = registry(&t);
    let c = ManualClock::new();
    let g = create(&t.store(), &r, &c);
    drop(g);
    let mut newer = r.clone();
    newer.revision = 2;
    c.set(NOW + 10_000);
    newer.confirmed_through_ms = NOW + 10_000;
    for p in newer.policies.values_mut() {
        p.generation = 2
    }
    let g = reopen(&t.store(), newer.clone(), c.clone(), NOW + 10_000).unwrap();
    drop(g);
    let mut rollback = r.clone();
    rollback.revision = 3;
    c.set(NOW + 20_000);
    rollback.confirmed_through_ms = NOW + 20_000;
    assert!(reopen(&t.store(), rollback, c.clone(), NOW + 20_000).is_err());
    let mut swapped = newer.clone();
    swapped.revision = 3;
    swapped.confirmed_through_ms = NOW + 20_000;
    swapped.workers.remove(&worker_id(8));
    for scope in &mut swapped.workers.get_mut(&worker_id(9)).unwrap().scopes.0 {
        if scope.role == ControlRole::StopAck {
            scope.issuer = AuthorityId([8; 16]);
            scope.key = KeyId([8; 16]);
        }
    }
    swapped
        .workers
        .get_mut(&worker_id(9))
        .unwrap()
        .scopes
        .0
        .sort_by_key(|s| encode(s).unwrap());
    assert!(
        reopen(&t.store(), swapped, c.clone(), NOW + 20_000).is_err(),
        "retired worker material cannot become supervisor"
    );
    newer.revision = 3;
    newer.confirmed_through_ms = NOW + 20_000;
    let mut g = reopen(&t.store(), newer.clone(), c.clone(), NOW + 20_000).unwrap();
    let mut rotated = newer.clone();
    rotated.revision = 4;
    rotated.keys.clear();
    let new_key = KeyId([88; 16]);
    rotated.keys.insert(
        (ISSUER, new_key),
        PublicKey::Ed25519(key(77).verifying_key()),
    );
    for p in rotated.policies.values_mut() {
        p.generation = 3;
        for scope in &mut p.keys.0 {
            scope.key = new_key
        }
    }
    replace(&mut g, rotated.clone()).unwrap();
    let a = task("domain-a", 1);
    let ga = signed_grant(&a, 1);
    assert!(g.catalogue(&a, &ga).is_err());
    let mut readd = rotated;
    readd.revision = 5;
    readd
        .keys
        .insert((ISSUER, KEY), PublicKey::Ed25519(key(1).verifying_key()));
    assert!(
        replace(&mut g, readd).is_err(),
        "retired authority key cannot be reactivated"
    );
}
#[test]
fn registry_watermark_expiry_and_outage_are_independent_of_report() {
    let t = Temp::new();
    let mut r = registry(&t);
    r.revocation.max_staleness_ms = 100;
    let c = ManualClock::new();
    let mut g = create(&t.store(), &r, &c);
    register(&mut g, &r.workers[&worker_id(8)], 8, 40, false, true);
    let a = task("domain-a", 1);
    let ga = signed_grant(&a, 1);
    assert_eq!(g.catalogue(&a, &ga).unwrap().len(), 1);
    c.set(NOW + 100);
    assert!(g.catalogue(&a, &ga).is_err());
    r.revision = 2;
    r.confirmed_through_ms = NOW + 100;
    replace(&mut g, r.clone()).unwrap();
    register(&mut g, &r.workers[&worker_id(8)], 8, 41, false, true);
    assert_eq!(g.catalogue(&a, &ga).unwrap().len(), 1);
    g.invalidate_registry().unwrap();
    assert!(
        g.catalogue(&a, &ga).is_err(),
        "source outage latches closed before TTL"
    );
    r.revision = 3;
    c.set(NOW + 101);
    r.confirmed_through_ms = NOW + 101;
    replace(&mut g, r.clone()).unwrap();
    register(&mut g, &r.workers[&worker_id(8)], 8, 42, false, true);
    assert_eq!(g.catalogue(&a, &ga).unwrap().len(), 1);
}
#[test]
fn review_p1_1_expired_watermark_cannot_resurrect_after_restart() {
    let t = Temp::new();
    let mut r = registry(&t);
    let c = ManualClock::new();
    let mut g = create(&t.store(), &r, &c);
    c.set(NOW + 10_000);
    assert!(g.challenge(worker_id(8)).is_err());
    drop(g);
    r.revision = 2;
    c.set(NOW + 1);
    let mut tr = SimTransport::default();
    if let Ok(mut reopened) = reopen(&t.store(), r.clone(), c.clone(), NOW + 10_000) {
        register(&mut reopened, &r.workers[&worker_id(8)], 8, 40, false, true);
        let a = task("domain-a", 1);
        let ga = signed_grant(&a, 1);
        let pa = propose(&mut reopened, &a, &ga);
        let hold = held(reopened.admit(&a, &ga, &pa).unwrap());
        confirm_refresh(&mut reopened, &a, &ga, &hold, c.wall.get());
        reopened.dispatch_once(&a, &ga, &mut tr).unwrap();
    }
    assert_eq!(tr.calls, 0, "expired registry resurrected on rollback");
    // A higher revision and even a slightly advanced watermark are not enough.
    r.confirmed_through_ms = NOW + 1;
    assert!(reopen(&t.store(), r.clone(), c.clone(), NOW + 10_000).is_err());
    c.set(NOW + 10_000);
    r.confirmed_through_ms = NOW + 10_000;
    let mut g = reopen(&t.store(), r.clone(), c.clone(), NOW + 10_000).unwrap();
    register(&mut g, &r.workers[&worker_id(8)], 8, 40, false, true);
    let a = task("domain-a", 1);
    let ga = signed_grant(&a, 1);
    let pa = propose(&mut g, &a, &ga);
    let hold = held(g.admit(&a, &ga, &pa).unwrap());
    confirm_refresh(&mut g, &a, &ga, &hold, c.wall.get());
    g.dispatch_once(&a, &ga, &mut tr).unwrap();
    assert_eq!(tr.calls, 1, "fresh evidence can restore service");
}
#[test]
fn review_p1_1_observed_high_water_and_hold_survive_restart() {
    let t = Temp::new();
    let mut r = registry(&t);
    let c = ManualClock::new();
    let mut g = create(&t.store(), &r, &c);
    register(&mut g, &r.workers[&worker_id(8)], 8, 40, false, true);
    let a = task("domain-a", 1);
    let ga = signed_grant(&a, 1);
    let pa = propose(&mut g, &a, &ga);
    held(g.admit(&a, &ga, &pa).unwrap());
    // A healthy read with advanced time still does not write the snapshot.
    let before = std::fs::read(t.store().join("state.v1")).unwrap();
    c.set(NOW + 200);
    assert!(g.catalogue(&a, &ga).unwrap().is_empty());
    assert_eq!(std::fs::read(t.store().join("state.v1")).unwrap(), before);
    c.set(NOW + 199);
    assert!(g.challenge(worker_id(9)).is_err());
    // Revision alone cannot clear a regression; fresh evidence covers the
    // last observed time and must advance the authority watermark.
    c.set(NOW + 200);
    r.revision = 2;
    assert!(replace(&mut g, r.clone()).is_err());
    r.confirmed_through_ms = NOW + 200;
    replace(&mut g, r.clone()).unwrap();
    assert_eq!(g.entry(&a, &ga).unwrap().unwrap().state, TaskState::Unknown);
    c.set(NOW + 12_000);
    assert!(g.challenge(worker_id(9)).is_err());
    drop(g);
    r.revision = 3;
    // This watermark covers the pre-armed horizon but not the later
    // observation that actually closed the registry.
    r.confirmed_through_ms = NOW + 10_200;
    c.set(NOW + 10_201);
    assert!(reopen(&t.store(), r.clone(), c.clone(), NOW + 12_000).is_err());
    c.set(NOW + 12_000);
    r.confirmed_through_ms = NOW + 12_000;
    let mut g = reopen(&t.store(), r.clone(), c.clone(), NOW + 12_000).unwrap();
    assert_eq!(g.entry(&a, &ga).unwrap().unwrap().state, TaskState::Unknown);
    assert_eq!(
        replay_existing(&mut g, &a, &signed_grant(&a, 1), &pa).unwrap(),
        AdmissionOutcome::CredentialReplay
    );
    assert_eq!(
        replay_existing(&mut g, &a, &signed_grant(&a, 2), &pa).unwrap(),
        AdmissionOutcome::Existing
    );
    assert_eq!(g.cancellation_requests().unwrap().len(), 1);
    register(&mut g, &r.workers[&worker_id(9)], 9, 41, false, true);
    let b = task("domain-b", 2);
    let gb = signed_grant(&b, 3);
    assert_eq!(g.catalogue(&b, &gb).unwrap().len(), 1);
    assert_eq!(g.cancellation_requests().unwrap().len(), 1);
    let mut tr = SimTransport::default();
    assert!(g.dispatch_once(&a, &ga, &mut tr).is_err());
    assert_eq!(tr.calls, 0);
}
#[test]
fn review_p1_1_failed_closure_persistence_poison_and_reopen_fail_closed() {
    let t = Temp::new();
    let mut r = registry(&t);
    let c = ManualClock::new();
    let mut g = create(&t.store(), &r, &c);
    register(&mut g, &r.workers[&worker_id(8)], 8, 40, false, true);
    let a = task("domain-a", 1);
    let ga = signed_grant(&a, 1);
    let pa = propose(&mut g, &a, &ga);
    held(g.admit(&a, &ga, &pa).unwrap());
    let before = std::fs::read(t.store().join("state.v1")).unwrap();
    // Synthetic failure before the closure can replace the durable snapshot.
    std::fs::write(
        t.store().join("pending.v1"),
        b"synthetic occupied pending path",
    )
    .unwrap();
    c.set(NOW + 10_000);
    assert!(g.challenge(worker_id(9)).is_err());
    r.revision = 2;
    r.confirmed_through_ms = NOW + 10_000;
    assert!(matches!(
        replace(&mut g, r.clone()),
        Err(GridError::Poisoned)
    ));
    let mut tr = SimTransport::default();
    assert!(matches!(
        g.dispatch_once(&a, &ga, &mut tr),
        Err(GridError::Poisoned)
    ));
    assert_eq!(tr.calls, 0);
    assert_eq!(std::fs::read(t.store().join("state.v1")).unwrap(), before);
    drop(g);
    assert!(matches!(
        reopen(&t.store(), r, c, NOW + 10_000),
        Err(GridError::Corrupt)
    ));
}
#[test]
fn review_residual_p1_closure_fails_before_pending_then_rollback() {
    use std::os::unix::fs::PermissionsExt;
    let t = Temp::new();
    let mut r = registry(&t);
    let c = ManualClock::new();
    let mut g = create(&t.store(), &r, &c);
    let before = std::fs::read(t.store().join("state.v1")).unwrap();
    let old = std::fs::metadata(t.store()).unwrap().permissions();
    std::fs::set_permissions(t.store(), std::fs::Permissions::from_mode(0o500)).unwrap();
    c.set(40_001);
    let closed = g.challenge(worker_id(8));
    std::fs::set_permissions(t.store(), old).unwrap();
    assert!(
        matches!(closed,Err(GridError::Io(ref e)) if e.kind()==std::io::ErrorKind::PermissionDenied)
    );
    assert!(!t.store().join("pending.v1").exists());
    assert_eq!(std::fs::read(t.store().join("state.v1")).unwrap(), before);
    drop(g);
    r.revision = 2;
    r.confirmed_through_ms = 20_000;
    c.set(20_000);
    let mut tr = SimTransport::default();
    if let Ok(mut reopened) = Grid::open(&t.store(), r.clone(), c.clone()) {
        register(&mut reopened, &r.workers[&worker_id(8)], 8, 40, false, true);
        let a = task("domain-a", 1);
        let ga = signed_grant(&a, 1);
        let pa = propose(&mut reopened, &a, &ga);
        let hold = held(reopened.admit(&a, &ga, &pa).unwrap());
        confirm_refresh(&mut reopened, &a, &ga, &hold, c.wall.get());
        reopened.dispatch_once(&a, &ga, &mut tr).unwrap();
    }
    assert_eq!(
        tr.calls, 0,
        "failed closure lost high-water and resurrected expired authorization"
    );
    // Independent authority remains at 40001 despite the host rollback.
    assert!(matches!(
        reopen(&t.store(), r.clone(), c.clone(), 40_001),
        Err(GridError::TimeEvidenceInvalid)
    ));
    assert!(matches!(
        Grid::open(&t.store(), r.clone(), SystemClock::default()),
        Err(GridError::TimeEvidenceRequired)
    ));
    assert_eq!(std::fs::read(t.store().join("state.v1")).unwrap(), before);
    // Even with host UTC restored, old registry completeness is not live.
    c.set(40_001);
    assert!(reopen(&t.store(), r.clone(), c.clone(), 40_001).is_err());
    r.confirmed_through_ms = 40_001;
    let mut recovered = reopen(&t.store(), r.clone(), c.clone(), 40_001).unwrap();
    // No old authorization, task, inventory or worker registration revived.
    assert!(recovered.challenge(worker_id(8)).is_err());
    let a = task("domain-a", 1);
    let ga = signed_grant(&a, 1);
    assert!(recovered.dispatch_once(&a, &ga, &mut tr).is_err());
    assert_eq!(tr.calls, 0);
}
#[test]
fn review_residual_p1_time_attestation_freshness_nonce_and_pin() {
    let t = Temp::new();
    let mut r = registry(&t);
    let c = ManualClock::new();
    drop(create(&t.store(), &r, &c));
    r.revision = 2;
    r.confirmed_through_ms = 20_000;
    c.set(20_000);
    let before = std::fs::read(t.store().join("state.v1")).unwrap();
    assert!(matches!(
        Grid::open(&t.store(), r.clone(), c.clone()),
        Err(GridError::TimeEvidenceRequired)
    ));
    assert!(matches!(
        Grid::open(&t.store(), r.clone(), SystemClock::default()),
        Err(GridError::TimeEvidenceRequired)
    ));
    assert_eq!(std::fs::read(t.store().join("state.v1")).unwrap(), before);
    let mut wrong = FixtureTimeAuthority::at(20_000);
    wrong.signer = key(96);
    assert!(matches!(
        Grid::open_with_time(&t.store(), r.clone(), c.clone(), &time_trust(), &mut wrong),
        Err(GridError::TimeEvidenceInvalid)
    ));
    let mut expired = FixtureTimeAuthority::at(15_000);
    assert!(matches!(
        Grid::open_with_time(
            &t.store(),
            r.clone(),
            c.clone(),
            &time_trust(),
            &mut expired
        ),
        Err(GridError::TimeEvidenceInvalid)
    ));
    let mut too_long = FixtureTimeAuthority::at(20_000);
    too_long.expires = 25_001;
    assert!(matches!(
        Grid::open_with_time(
            &t.store(),
            r.clone(),
            c.clone(),
            &time_trust(),
            &mut too_long
        ),
        Err(GridError::TimeEvidenceInvalid)
    ));
    let mut old = FixtureTimeAuthority::at(19_999);
    assert!(
        Grid::open_with_time(&t.store(), r.clone(), c.clone(), &time_trust(), &mut old).is_err(),
        "signed sample does not cover durable floor"
    );
    old.replay = old.last.clone();
    assert!(matches!(
        Grid::open_with_time(&t.store(), r.clone(), c.clone(), &time_trust(), &mut old),
        Err(GridError::TimeEvidenceInvalid)
    ));
    let wrong_role = ReopenTimeTrust::new(key(30).verifying_key(), 5_000).unwrap();
    let mut supervisor = FixtureTimeAuthority::at(20_000);
    supervisor.signer = key(30);
    assert!(matches!(
        Grid::open_with_time(
            &t.store(),
            r.clone(),
            c.clone(),
            &wrong_role,
            &mut supervisor
        ),
        Err(GridError::TimeEvidenceInvalid)
    ));
    // Legitimate independent sample with exactly the same registry/time.
    let mut g = reopen(&t.store(), r.clone(), c.clone(), 20_000).unwrap();
    register(&mut g, &r.workers[&worker_id(8)], 8, 40, false, true);
    let a = task("domain-a", 1);
    let ga = signed_grant(&a, 1);
    let pa = propose(&mut g, &a, &ga);
    let h = held(g.admit(&a, &ga, &pa).unwrap());
    confirm_refresh(&mut g, &a, &ga, &h, 20_000);
    let mut tr = SimTransport::default();
    g.dispatch_once(&a, &ga, &mut tr).unwrap();
    assert_eq!(tr.calls, 1);
}
#[test]
fn review_p1_2_rsa_unchecked_public_key_rejected() {
    use rsa::{BigUint, RsaPublicKey};
    let n = (BigUint::from(1u8) << 2047usize) + BigUint::from(1u8);
    assert!(RsaPublicKey::new_with_max_size(n.clone(), BigUint::from(1u8), 8192).is_err());
    let temp = Temp::new();
    let mut r = registry(&temp);
    for p in r.policies.values_mut() {
        for scope in &mut p.keys.0 {
            scope.algorithm = SignatureAlgorithm::Rs256
        }
    }
    for (modulus, exponent) in [
        (n.clone(), BigUint::from(1u8)),
        (n.clone(), BigUint::from(2u8)),
        (n.clone() - BigUint::from(1u8), BigUint::from(65537u32)),
        (
            (BigUint::from(1u8) << 2046usize) + BigUint::from(1u8),
            BigUint::from(65537u32),
        ),
        (
            (BigUint::from(1u8) << 8192usize) + BigUint::from(1u8),
            BigUint::from(65537u32),
        ),
    ] {
        let public = PublicKey::Rs256(RsaPublicKey::new_unchecked(modulus, exponent));
        assert!(matches!(
            public.verify(SignatureAlgorithm::Rs256, b"fixture", &[0; 256]),
            Err(GridError::Unauthorized)
        ));
        r.keys.insert((ISSUER, KEY), public);
        assert!(
            matches!(r.validate(NOW), Err(GridError::Invalid)),
            "invalid RSA material accepted"
        );
    }
}
#[test]
fn review_p2_supervisor_scope_retired_per_worker() {
    let t = Temp::new();
    let mut r = registry(&t);
    let c = ManualClock::new();
    let mut g = create(&t.store(), &r, &c);
    r.revision = 2;
    r.control_keys.insert(
        (AuthorityId([32; 16]), KeyId([32; 16])),
        PublicKey::Ed25519(key(32).verifying_key()),
    );
    for s in &mut r.workers.get_mut(&worker_id(8)).unwrap().scopes.0 {
        if matches!(s.role, ControlRole::StopAck | ControlRole::Reconcile) {
            s.issuer = AuthorityId([32; 16]);
            s.key = KeyId([32; 16]);
        }
    }
    r.workers
        .get_mut(&worker_id(8))
        .unwrap()
        .scopes
        .0
        .sort_by_key(|s| encode(s).unwrap());
    replace(&mut g, r.clone()).unwrap();
    drop(g);
    r.revision = 3;
    r.confirmed_through_ms = NOW + 10000;
    c.set(NOW + 10000);
    let mut resurrected = r.clone();
    for s in &mut resurrected.workers.get_mut(&worker_id(8)).unwrap().scopes.0 {
        if matches!(s.role, ControlRole::StopAck | ControlRole::Reconcile) {
            s.issuer = AuthorityId([30; 16]);
            s.key = KeyId([30; 16]);
        }
    }
    resurrected
        .workers
        .get_mut(&worker_id(8))
        .unwrap()
        .scopes
        .0
        .sort_by_key(|s| encode(s).unwrap());
    assert!(reopen(&t.store(), resurrected, c.clone(), NOW + 10000).is_err());
    let mut g = reopen(&t.store(), r.clone(), c, NOW + 10000).unwrap();
    for (worker, domain) in [(8, "domain-a"), (9, "domain-b")] {
        register(
            &mut g,
            &r.workers[&worker_id(worker)],
            worker,
            40 + worker,
            false,
            true,
        );
        let a = task(domain, worker);
        let ga = signed_grant(&a, worker);
        let pa = propose(&mut g, &a, &ga);
        let h = held(g.admit(&a, &ga, &pa).unwrap());
        confirm_refresh(&mut g, &a, &ga, &h, NOW + 10000);
        let mut tr = SimTransport::default();
        g.dispatch_once(&a, &ga, &mut tr).unwrap();
        g.record_barrier(tr.barrier.as_ref().unwrap(), None)
            .unwrap();
        let ack = ack_for(
            &h,
            tr.intent.as_ref().unwrap(),
            tr.barrier.as_ref().unwrap(),
            NOW + 10000,
        );
        let old = signed_ack(ack, NOW + 10000);
        if worker == 8 {
            assert!(g.settle(old.clone(), None).is_err());
            let mut signed = old.signed().clone();
            signed.message.context.issuer = AuthorityId([32; 16]);
            signed.message.context.key = KeyId([32; 16]);
            let valid = support::signed(signed.message, 32);
            g.settle(ReleaseProof::Ack(valid), None).unwrap();
        } else {
            g.settle(old, None).unwrap();
        }
    }
}

#[test]
fn independent_stopped_charge_with_barrier_must_not_produce_live_held_observation() {
    let t = Temp::new();
    let r = registry(&t);
    let c = ManualClock::new();
    let mut g = create(&t.store(), &r, &c);
    register(&mut g, &r.workers[&worker_id(8)], 8, 40, false, true);
    let a = task("domain-a", 1);
    let ga = signed_grant(&a, 1);
    let pa = propose(&mut g, &a, &ga);
    let hold = held(g.admit(&a, &ga, &pa).unwrap());
    let corr = LeaseCorrelation::from_hold(&hold).unwrap();
    confirm_refresh(&mut g, &a, &ga, &hold, NOW);
    let mut tr = SimTransport::default();
    g.dispatch_once(&a, &ga, &mut tr).unwrap();
    let mut live = ReadGate::new(&t.store(), 1, ReadScope::WorkerHeld(corr.clone()), NOW);
    let v = g.observe_held(&corr, &mut live).unwrap();
    let barrier = support::barrier_for(&a, &v.intent, &v.start, NOW);
    g.record_barrier(&barrier, None).unwrap();
    let mut live = ReadGate::new(&t.store(), 1, ReadScope::WorkerHeld(corr.clone()), NOW);
    assert!(
        g.observe_held(&corr, &mut live).is_err(),
        "pre-barrier report cannot establish current physical phase"
    );
    let f = fixture_for_worker(hold.placement.worker.0[0], &a.key.domain.0 .0);
    for (i, state) in [
        ChargeState::Confirmed,
        ChargeState::Intent,
        ChargeState::Running,
        ChargeState::StoppedAwaitReceipt,
    ]
    .into_iter()
    .enumerate()
    {
        let mut s = f.snapshot.clone();
        s.seq = u64::from(hold.placement.report.0[0]) + 2 + i as u64;
        s.custody_rev = hold.placement.expected_custody_rev + 3 + i as u64;
        support::add_charge(&mut s, &hold, state);
        support::register(&mut g, &f, s, NOW);
        let before = std::fs::read(t.store().join("state.v1")).unwrap();
        let mut live = ReadGate::new(&t.store(), 1, ReadScope::WorkerHeld(corr.clone()), NOW);
        let result = g.observe_held(&corr, &mut live);
        if matches!(state, ChargeState::Intent | ChargeState::Running) {
            assert_eq!(result.unwrap().barrier, Some(barrier.clone()));
        } else {
            assert!(
                result.is_err(),
                "contradictory physical phase produced live observation"
            );
        }
        assert_eq!(std::fs::read(t.store().join("state.v1")).unwrap(), before);
    }
}
