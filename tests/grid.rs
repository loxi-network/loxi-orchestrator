use ed25519_dalek::{Signer, SigningKey};
use loxi_core::*;
use loxi_orchestrator::{Error as GridError, Result as GridResult, *};
use sha2::{Digest as _, Sha256};
use std::{
    cell::{Cell, RefCell},
    collections::{BTreeMap, BTreeSet, VecDeque},
    io::Write,
    path::{Path, PathBuf},
    process::Command,
    rc::Rc,
};
mod f2;
const NOW: u64 = 10_000;
const GRID: ServiceId = ServiceId([21; 16]);
const ISSUER: AuthorityId = AuthorityId([1; 16]);
const KEY: KeyId = KeyId([2; 16]);
fn name(s: &str) -> Name {
    Name::new(s).unwrap()
}
fn q(domain: &str, n: &str) -> QualifiedId {
    QualifiedId {
        domain: name(domain),
        name: name(n),
        version: 1,
    }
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
        session: d(17),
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
fn profile(domain: &str) -> ProfileIdentity {
    ProfileIdentity {
        schema: q(domain, "profile"),
        artifact: d(11),
        descriptor: d(12),
        capabilities: List(vec![q(domain, "execute")]),
    }
}
fn amount() -> ResourceAmount {
    ResourceAmount {
        kind: ResourceKind::Cpu,
        unit: Unit::Millicores,
        amount: 1000,
    }
}
fn bounds() -> ResourceBounds {
    ResourceBounds {
        minimum: List(vec![amount()]),
    }
}
fn execution() -> ExecutionPolicy {
    ExecutionPolicy {
        retry: RetryPolicy::Never,
        payment: PaymentPolicy::FreeOnly,
        max_runtime_ms: 500,
    }
}
fn policy(domain: &str) -> DomainPolicy {
    let scopes = [Purpose::OwnerGrant, Purpose::Admission, Purpose::Recovery]
        .into_iter()
        .map(|purpose| KeyScope {
            issuer: ISSUER,
            key: KEY,
            algorithm: SignatureAlgorithm::Ed25519,
            audience: Audience::Grid,
            audience_id: GRID,
            purpose,
        })
        .collect();
    DomainPolicy {
        domain: name(domain),
        authority: ISSUER,
        generation: 1,
        operations: List(vec![q(domain, "execute")]),
        profile_schemas: List(vec![q(domain, "profile")]),
        capabilities: List(vec![q(domain, "execute")]),
        payload_schemas: List(vec![q(domain, "input")]),
        keys: List(scopes),
        execution: execution(),
        freshness: FreshnessPolicy {
            report_ttl_ms: 5_000,
            heartbeat_ttl_ms: 1_000,
            issuance_skew_ms: 0,
        },
    }
}
fn task(domain: &str, request: u8) -> TaskRequest {
    TaskRequest {
        key: IdempotencyKey {
            domain: name(domain),
            owner: owner(),
            request: RequestId([request; 16]),
        },
        requirement: Requirement {
            operation: q(domain, "execute"),
            profile: profile(domain).reference().unwrap(),
            required: List(vec![q(domain, "execute")]),
            affinities: List(vec![d(13)]),
            resources: bounds(),
            inputs: List(vec![PayloadRef {
                id: d(14),
                content: d(15),
                schema: q(domain, "input"),
                bytes: 7,
            }]),
            parameters: None,
            window: window(),
            policy: execution(),
        },
    }
}
fn worker_id(n: u8) -> WorkerId {
    WorkerId([n; 16])
}
fn worker(n: u8, domain: &str, atom: u8) -> WorkerPolicy {
    let claim = ResourceClaim {
        slices: List(vec![ResourceSlice {
            host: HostId([3; 16]),
            resource: ResourceId([n; 16]),
            quantity: amount(),
            atoms: List(vec![ResourceId([atom; 16])]),
        }]),
    };
    WorkerPolicy {
        inventory: ResourceInventory {
            issuer: AuthorityId([25; 16]),
            worker: worker_id(n),
            host: HostId([3; 16]),
            generation: 1,
            validity: window(),
            slices: List(claim.slices.0.clone()),
        },
        claims: vec![claim],
        domains: BTreeSet::from([name(domain)]),
        profiles: BTreeSet::from([profile(domain).reference().unwrap().identity]),
        worker_key: key(n).verifying_key(),
    }
}
fn registry() -> Registry {
    let mut policies = BTreeMap::new();
    let mut profiles = BTreeMap::new();
    for domain in ["domain-a", "domain-b"] {
        let p = profile(domain);
        let reference = p.reference().unwrap();
        profiles.insert(
            reference.identity,
            ProfileOffer {
                offer: Offer {
                    profile: reference,
                    capabilities: p.capabilities.clone(),
                    resources: bounds(),
                    validity: window(),
                    policy_generation: 1,
                },
                profile: p,
            },
        );
        policies.insert(name(domain), policy(domain));
    }
    Registry {
        grid: GRID,
        revision: 1,
        confirmed_through_ms: NOW,
        revocation: RevocationFreshness {
            max_staleness_ms: 10_000,
        },
        policies,
        keys: BTreeMap::from([((ISSUER, KEY), PublicKey::Ed25519(key(1).verifying_key()))]),
        owners: vec![OwnerSession {
            owner: owner(),
            session: d(17),
            expires_ms: 50_000,
        }],
        profiles,
        workers: BTreeMap::from([
            (worker_id(8), worker(8, "domain-a", 5)),
            (worker_id(9), worker(9, "domain-b", 5)),
        ]),
        supervisors: BTreeMap::from([
            (worker_id(8), key(30).verifying_key()),
            (worker_id(9), key(31).verifying_key()),
        ]),
    }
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
    r: Registry,
    c: ManualClock,
    independent_utc: u64,
) -> GridResult<Grid<ManualClock>> {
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
fn announce(
    w: &WorkerPolicy,
    n: u8,
    epoch: u8,
    affinity: bool,
    capabilities: bool,
) -> WorkerAnnouncement {
    let mut caps: Vec<_> = w.domains.iter().map(|x| q(&x.0 .0, "execute")).collect();
    caps.sort();
    WorkerAnnouncement {
        worker: worker_id(n),
        epoch: EpochId([epoch; 16]),
        report: ReportId([epoch + 1; 16]),
        declared_capabilities: List(if capabilities { caps } else { vec![] }),
        declared_profiles: List(w.profiles.iter().copied().collect()),
        declared_affinities: List(if affinity { vec![d(13)] } else { vec![] }),
        declared_resources: w.inventory.slices.clone(),
    }
}
fn register(
    grid: &mut Grid<ManualClock>,
    w: &WorkerPolicy,
    n: u8,
    epoch: u8,
    affinity: bool,
    capabilities: bool,
) -> SessionHandle {
    let c = grid.challenge(worker_id(n)).unwrap();
    let a = announce(w, n, epoch, affinity, capabilities);
    let sig = key(n)
        .sign(&registration_message(&c, &a).unwrap())
        .to_bytes();
    grid.register(&c, a, &sig).unwrap()
}
fn create(path: &Path, r: &Registry, c: &ManualClock) -> Grid<ManualClock> {
    Grid::create(path, r.clone(), c.clone()).unwrap()
}
fn propose(grid: &mut Grid<ManualClock>, t: &TaskRequest, g: &SignedOwnerGrant) -> SignedAdmission {
    signed_admission(
        grid.propose(t, g, context(&t.key.domain.0 .0, Purpose::Admission))
            .unwrap(),
    )
}
fn held(outcome: AdmissionOutcome) -> Hold {
    match outcome {
        AdmissionOutcome::Held(h) => h,
        _ => panic!("expected fresh hold"),
    }
}
fn ack_for(h: &Hold) -> TerminalAck {
    TerminalAck {
        correlation: LeaseCorrelation::from_hold(h).unwrap(),
        terminal: TerminalState::Completed,
        evidence: EvidenceKind::OriginalProcessStopped,
        evidence_digest: d(50),
        result: Some(d(51)),
    }
}
fn ack_signatures(n: u8, ack: &TerminalAck) -> ([u8; 64], [u8; 64]) {
    (
        key(n)
            .sign(&control_message(ControlRole::WorkerAck, GRID, ack).unwrap())
            .to_bytes(),
        key(n + 22)
            .sign(&control_message(ControlRole::SupervisorAck, GRID, ack).unwrap())
            .to_bytes(),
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
fn f1_exact_idle_and_held_observation_no_reservation_or_replay() {
    let t = Temp::new();
    let r = registry();
    let c = ManualClock::new();
    let mut g = create(&t.store(), &r, &c);
    let h8 = register(&mut g, &r.workers[&worker_id(8)], 8, 40, false, true);
    let h9 = register(&mut g, &r.workers[&worker_id(9)], 9, 41, false, true);
    let mut gate = ReadGate::new(&t.store(), 1, ReadScope::WorkerIdle(h8.clone()), NOW);
    let before = std::fs::read(t.store().join("state.v1")).unwrap();
    let initial = g.observe_idle(&h8, &mut gate).unwrap();
    assert_eq!(initial.original, initial.current);
    assert_eq!(initial.original.availability, Availability::Idle);
    assert_eq!(initial.original.connection, h8.connection());
    assert_eq!(initial.original.epoch, h8.epoch());
    assert_eq!(initial.original.report, h8.report());
    assert_eq!(initial.inventory, r.workers[&worker_id(8)].inventory);
    assert_eq!(gate.calls, 2);
    assert!(g.observe_idle(&h9, &mut gate).is_err());
    assert_eq!(std::fs::read(t.store().join("state.v1")).unwrap(), before);
    c.set(NOW + 20);
    g.heartbeat(
        &h8,
        1,
        &key(8).sign(&heartbeat_message(GRID, &h8, 1)).to_bytes(),
    )
    .unwrap();
    let mut gate = ReadGate::new(&t.store(), 1, ReadScope::WorkerIdle(h8.clone()), NOW + 20);
    let updated = g.observe_idle(&h8, &mut gate).unwrap();
    assert_eq!(updated.original, initial.original);
    assert_eq!(updated.current.heartbeat_ms, NOW + 20);
    let a = task("domain-a", 1);
    let ga = signed_grant(&a, 1);
    let pa = propose(&mut g, &a, &ga);
    let hold = held(g.admit(&a, &ga, &pa).unwrap());
    let corr = LeaseCorrelation::from_hold(&hold).unwrap();
    let mut idle = ReadGate::new(&t.store(), 1, ReadScope::WorkerIdle(h9.clone()), NOW + 20);
    assert!(matches!(
        g.observe_idle(&h9, &mut idle),
        Err(GridError::Busy)
    ));
    let mut live = ReadGate::new(&t.store(), 1, ReadScope::WorkerHeld(corr.clone()), NOW + 20);
    assert!(
        g.observe_held(&h8, &corr, &mut live).is_err(),
        "hold without original intent"
    );
    let mut tr = SimTransport::default();
    g.dispatch_once(&a, &ga, &mut tr).unwrap();
    let mut live = ReadGate::new(&t.store(), 1, ReadScope::WorkerHeld(corr.clone()), NOW + 20);
    let before = std::fs::read(t.store().join("state.v1")).unwrap();
    let view = g.observe_held(&h8, &corr, &mut live).unwrap();
    assert_eq!(view.registration.original, initial.original);
    assert_eq!(view.registration.current.availability, Availability::Held);
    assert_eq!(view.original_idle, updated.current);
    assert_eq!(
        digest(&view.original_idle).unwrap(),
        pa.body.observation_digest
    );
    assert_eq!(view.hold, hold);
    assert_eq!(view.intent, tr.intent.unwrap());
    assert_eq!(view.owner_session, ga.body.session);
    assert_eq!(
        view.runtime_deadline_ms,
        NOW + 20 + a.requirement.policy.max_runtime_ms
    );
    assert!(g.observe_held(&h9, &corr, &mut live).is_err());
    let mut wrong = corr.clone();
    wrong.fence += 1;
    let mut bad = ReadGate::new(
        &t.store(),
        1,
        ReadScope::WorkerHeld(wrong.clone()),
        NOW + 20,
    );
    assert!(g.observe_held(&h8, &wrong, &mut bad).is_err());
    wrong = corr.clone();
    wrong.report = ReportId([99; 16]);
    let mut bad = ReadGate::new(
        &t.store(),
        1,
        ReadScope::WorkerHeld(wrong.clone()),
        NOW + 20,
    );
    assert!(g.observe_held(&h8, &wrong, &mut bad).is_err());
    assert_eq!(std::fs::read(t.store().join("state.v1")).unwrap(), before);
    assert!(g
        .dispatch_once(&a, &ga, &mut SimTransport::default())
        .is_err());
    g.cancel(&a, &ga).unwrap();
    let mut live = ReadGate::new(&t.store(), 1, ReadScope::WorkerHeld(corr.clone()), NOW + 20);
    assert!(g.observe_held(&h8, &corr, &mut live).is_err());
    assert!(!g.cancellation_requests().unwrap().is_empty());
}

#[test]
fn f1_owner_lost_admit_is_exact_session_and_nonmutating() {
    let t = Temp::new();
    let mut r = registry();
    r.owners.push(OwnerSession {
        owner: owner(),
        session: d(18),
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
    assert_eq!(v.entry.state, TaskState::Held);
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
    new_session.body.session = d(18);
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
        Err(GridError::Conflict)
    ));
    assert_eq!(std::fs::read(t.store().join("state.v1")).unwrap(), before);
    assert_eq!(
        g.admit(&a, &ga, &pa).unwrap(),
        AdmissionOutcome::CredentialReplay
    );
    let fresh = signed_grant(&a, 5);
    assert_eq!(g.read_owner(&a, &fresh, &mut gate).unwrap(), Some(v));
    assert_eq!(
        g.consume_existing(&a, &fresh).unwrap(),
        AdmissionOutcome::Existing
    );
    assert_eq!(g.entry(&a, &ga).unwrap().unwrap().state, TaskState::Held);
}

#[test]
fn f1_original_ack_and_receipt_readback_survive_reopen_without_release_replay() {
    let t = Temp::new();
    let mut r = registry();
    let c = ManualClock::new();
    let mut g = create(&t.store(), &r, &c);
    let handle = register(&mut g, &r.workers[&worker_id(8)], 8, 40, false, true);
    let a = task("domain-a", 1);
    let ga = signed_grant(&a, 1);
    let pa = propose(&mut g, &a, &ga);
    let hold = held(g.admit(&a, &ga, &pa).unwrap());
    g.dispatch_once(&a, &ga, &mut SimTransport::default())
        .unwrap();
    let ack = ack_for(&hold);
    let (ws, ss) = ack_signatures(8, &ack);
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
    let receipt = g.ack(&handle, &ack, &ws, &ss).unwrap();
    let expected = SettlementReadback {
        receipt,
        proof: ReleaseProof::Ack(ack),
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
    assert!(g.observe_held(&handle, &corr, &mut live).is_err());
    assert!(g
        .dispatch_once(&a, &ga, &mut SimTransport::default())
        .is_err());
    assert_eq!(std::fs::read(t.store().join("state.v1")).unwrap(), before);
}

#[test]
fn f1_no_dispatch_requires_positive_original_proof_and_preserves_uncertainty() {
    let t = Temp::new();
    let r = registry();
    let c = ManualClock::new();
    let mut g = create(&t.store(), &r, &c);
    register(&mut g, &r.workers[&worker_id(8)], 8, 40, false, true);
    let a = task("domain-a", 1);
    let ga = signed_grant(&a, 1);
    let pa = propose(&mut g, &a, &ga);
    let hold = held(g.admit(&a, &ga, &pa).unwrap());
    let corr = LeaseCorrelation::from_hold(&hold).unwrap();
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
    assert_eq!(g.cancellation_requests().unwrap(), vec![corr.clone()]);
    let proof = NoDispatchProof {
        correlation: corr.clone(),
        intent_digest: None,
        evidence: EvidenceKind::NeverEnqueued,
        evidence_digest: d(80),
    };
    assert!(g.never_enqueued(&proof, &[0; 64]).is_err());
    assert!(g
        .read_worker_settlement(&corr, &mut gate)
        .unwrap()
        .is_none());
    let signature = key(30)
        .sign(&control_message(ControlRole::SupervisorNeverEnqueued, GRID, &proof).unwrap())
        .to_bytes();
    let receipt = g.never_enqueued(&proof, &signature).unwrap();
    let expected = SettlementReadback {
        receipt,
        proof: ReleaseProof::NeverDispatched(proof),
    };
    let mut gate = ReadGate::new(
        &t.store(),
        1,
        ReadScope::WorkerSettlement(corr.clone()),
        NOW,
    );
    assert_eq!(
        g.read_worker_settlement(&corr, &mut gate).unwrap(),
        Some(expected)
    );
    assert!(g.cancellation_requests().unwrap().is_empty());
}

#[test]
fn f1_denied_or_expired_read_gate_and_monotonic_deadline_fail_closed() {
    let t = Temp::new();
    let r = registry();
    let c = ManualClock::new();
    let mut g = create(&t.store(), &r, &c);
    let handle = register(&mut g, &r.workers[&worker_id(8)], 8, 40, false, true);
    let mut gate = ReadGate::new(&t.store(), 1, ReadScope::WorkerIdle(handle.clone()), NOW);
    gate.omit = true;
    assert!(g.observe_idle(&handle, &mut gate).is_err());
    let mut gate = ReadGate::new(&t.store(), 1, ReadScope::WorkerIdle(handle.clone()), NOW);
    gate.deny_second = true;
    assert!(g.observe_idle(&handle, &mut gate).is_err());
    let mut gate = ReadGate::new(&t.store(), 1, ReadScope::WorkerIdle(handle.clone()), NOW);
    gate.deny_after = true;
    assert!(g.observe_idle(&handle, &mut gate).is_err());
    let mut gate = ReadGate::new(&t.store(), 1, ReadScope::WorkerIdle(handle.clone()), NOW);
    gate.time.observed_ms = NOW - 1;
    assert!(g.observe_idle(&handle, &mut gate).is_err());
    let mut gate = ReadGate::new(&t.store(), 1, ReadScope::WorkerIdle(handle.clone()), NOW);
    gate.second_time = Some(ReadTime {
        observed_ms: NOW,
        expires_ms: NOW + 10,
    });
    gate.after_mono = Some((c.clone(), 10));
    assert!(g.observe_idle(&handle, &mut gate).is_err());
    let mut gate = ReadGate::new(&t.store(), 1, ReadScope::WorkerIdle(handle.clone()), NOW);
    gate.after_clock = Some((c.clone(), NOW + 50));
    assert!(g.observe_idle(&handle, &mut gate).is_err());
    let a = task("domain-a", 1);
    let ga = signed_grant(&a, 1);
    let pa = propose(&mut g, &a, &ga);
    let hold = held(g.admit(&a, &ga, &pa).unwrap());
    let corr = LeaseCorrelation::from_hold(&hold).unwrap();
    g.dispatch_once(&a, &ga, &mut SimTransport::default())
        .unwrap();
    let before = std::fs::read(t.store().join("state.v1")).unwrap();
    c.mono.set(510);
    let mut gate = ReadGate::new(&t.store(), 1, ReadScope::WorkerHeld(corr.clone()), NOW + 50);
    assert!(g.observe_held(&handle, &corr, &mut gate).is_err());
    assert_eq!(std::fs::read(t.store().join("state.v1")).unwrap(), before);
    g.watchdog().unwrap();
    assert_eq!(g.cancellation_requests().unwrap(), vec![corr]);
}

#[test]
fn f1_readback_detects_in_process_snapshot_replacement_and_poisons() {
    let t = Temp::new();
    let r = registry();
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
        let r = registry();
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
        let r = registry();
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
fn f1_r2_v2_runtime_deadline_zero_without_intent_rejected() {
    let t = Temp::new();
    let mut r = registry();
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
fn f1_r2_v2_runtime_deadline_above_intent_rejected_equal_allowed() {
    let t = Temp::new();
    let mut r = registry();
    let c = ManualClock::new();
    let mut g = create(&t.store(), &r, &c);
    register(&mut g, &r.workers[&worker_id(8)], 8, 40, false, true);
    let a = task("domain-a", 1);
    let ga = signed_grant(&a, 1);
    let pa = propose(&mut g, &a, &ga);
    let hold = held(g.admit(&a, &ga, &pa).unwrap());
    let mut tr = SimTransport::default();
    g.dispatch_once(&a, &ga, &mut tr).unwrap();
    let intent = tr.intent.unwrap();
    drop(g);
    let path = t.store().join("state.v1");
    let bytes = std::fs::read(&path).unwrap();
    let mut disk: serde_json::Value = serde_json::from_slice(&bytes[32..]).unwrap();
    disk["rows"][0]["runtime_deadline_ms"] = (intent.dispatch_deadline_ms + 1).into();
    let exact = f1_r2_write_snapshot(&path, &disk);
    r.revision = 2;
    r.confirmed_through_ms = NOW + 10_000;
    c.set(NOW + 10_000);
    assert!(matches!(
        reopen(&t.store(), r.clone(), c.clone(), NOW + 10_000),
        Err(GridError::Corrupt)
    ));
    assert_eq!(std::fs::read(&path).unwrap(), exact);
    disk["rows"][0]["runtime_deadline_ms"] = intent.dispatch_deadline_ms.into();
    f1_r2_write_snapshot(&path, &disk);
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
fn f1_r2_v2_receipt_after_durable_commit_rejected_equal_original_preserved() {
    let t = Temp::new();
    let mut r = registry();
    let c = ManualClock::new();
    let mut g = create(&t.store(), &r, &c);
    let h = register(&mut g, &r.workers[&worker_id(8)], 8, 40, false, true);
    let a = task("domain-a", 1);
    let ga = signed_grant(&a, 1);
    let pa = propose(&mut g, &a, &ga);
    let hold = held(g.admit(&a, &ga, &pa).unwrap());
    g.dispatch_once(&a, &ga, &mut SimTransport::default())
        .unwrap();
    let ack = ack_for(&hold);
    let (ws, ss) = ack_signatures(8, &ack);
    let receipt = g.ack(&h, &ack, &ws, &ss).unwrap();
    drop(g);
    let path = t.store().join("state.v1");
    let bytes = std::fs::read(&path).unwrap();
    let mut disk: serde_json::Value = serde_json::from_slice(&bytes[32..]).unwrap();
    let last = disk["last_ms"].as_u64().unwrap();
    assert_eq!(receipt.settled_ms, last);
    let mut future = receipt.clone();
    future.settled_ms = last + 1;
    disk["rows"][0]["receipt"] = serde_json::json!(encode(&future).unwrap());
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
            proof: ReleaseProof::Ack(ack)
        })
    );
    assert_eq!(std::fs::read(&path).unwrap(), before);
}

#[test]
fn f1_independent_checkpoint_rejects_valid_old_snapshot_across_restart() {
    let t = Temp::new();
    let mut r = registry();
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
    let mut r = registry();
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
    let mut r = registry();
    let c = ManualClock::new();
    let mut g = create(&t.store(), &r, &c);
    let h = register(&mut g, &r.workers[&worker_id(8)], 8, 40, false, true);
    let a = task("domain-a", 1);
    let ga = signed_grant(&a, 1);
    let pa = propose(&mut g, &a, &ga);
    let hold = held(g.admit(&a, &ga, &pa).unwrap());
    g.dispatch_once(&a, &ga, &mut SimTransport::default())
        .unwrap();
    let ack = ack_for(&hold);
    let (ws, ss) = ack_signatures(8, &ack);
    g.ack(&h, &ack, &ws, &ss).unwrap();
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
        serde_json::json!({"Ack": encode(&conflicting).unwrap()}),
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
    let mut r = registry();
    let c = ManualClock::new();
    let mut g = create(&t.store(), &r, &c);
    let h = register(&mut g, &r.workers[&worker_id(8)], 8, 40, false, true);
    let a = task("domain-a", 1);
    let ga = signed_grant(&a, 1);
    let pa = propose(&mut g, &a, &ga);
    let hold = held(g.admit(&a, &ga, &pa).unwrap());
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
    let body = RecoveryBinding {
        context: context("domain-a", Purpose::Recovery),
        key: corr.key.clone(),
        lease: corr.lease,
        worker: corr.worker,
        epoch: corr.epoch,
        report: corr.report,
        connection: corr.connection,
        admission_digest: corr.admission_digest,
        resources_digest: corr.resources_digest,
        fence: corr.fence,
        proof_digest: hold.recovery_commitment,
    };
    let binding = SignedRecoveryBinding {
        signature: sign(&body),
        body,
    };
    let proof = Reconciliation {
        correlation: corr.clone(),
        recovery_binding_digest: digest(&binding.body).unwrap(),
        recovery_commitment: hold.recovery_commitment,
        evidence: EvidenceKind::RecoveredStopped,
        evidence_digest: d(60),
    };
    let sig = key(30)
        .sign(&control_message(ControlRole::SupervisorRecovery, GRID, &proof).unwrap())
        .to_bytes();
    let receipt = g
        .reconcile(&binding, &proof, &tr.secret.unwrap(), &sig)
        .unwrap();
    let expected = SettlementReadback {
        proof: ReleaseProof::Recovery(proof),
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
    assert!(g.observe_held(&h, &corr, &mut live).is_err());
    r.revision = 3;
    r.owners.clear();
    r.workers.remove(&worker_id(8));
    g.replace_registry(r).unwrap();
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
    secret: Option<[u8; 32]>,
    intent: Option<DispatchIntent>,
    path: Option<PathBuf>,
}
impl Transport for SimTransport {
    fn enqueue(&mut self, a: Assignment<'_>) -> std::result::Result<(), ()> {
        self.calls += 1;
        self.secret = Some(*a.recovery_secret);
        self.intent = Some(a.intent.clone());
        assert_eq!(a.hold.lease, a.intent.lease);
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
    let r = registry();
    let c = ManualClock::new();
    let mut g = create(&temp.store(), &r, &c);
    let h8 = register(&mut g, &r.workers[&worker_id(8)], 8, 40, false, true);
    let _h9 = register(&mut g, &r.workers[&worker_id(9)], 9, 41, false, true);
    let a = task("domain-a", 1);
    let b = task("domain-b", 2);
    let ga = signed_grant(&a, 1);
    let gb = signed_grant(&b, 2);
    let before = std::fs::read(temp.store().join("state.v1")).unwrap();
    assert_eq!(g.catalogue(&a, &ga).unwrap().len(), 1);
    let pa = propose(&mut g, &a, &ga);
    let pb = propose(&mut g, &b, &gb);
    assert_eq!(
        std::fs::read(temp.store().join("state.v1")).unwrap(),
        before
    );
    assert_ne!(pa.body.worker, pb.body.worker);
    assert!(pa.body.resources.overlaps(&pb.body.resources));
    let hold = held(g.admit(&a, &ga, &pa).unwrap());
    assert_eq!(g.admit(&b, &gb, &pb).unwrap(), AdmissionOutcome::Denied);
    assert_eq!(
        g.admit(&b, &gb, &pb).unwrap(),
        AdmissionOutcome::CredentialReplay
    );
    assert_eq!(g.entry(&b, &gb).unwrap().unwrap().state, TaskState::Failed);
    assert!(g.catalogue(&b, &gb).unwrap().is_empty());
    assert_eq!(
        g.consume_existing(&b, &signed_grant(&b, 3)).unwrap(),
        AdmissionOutcome::Existing
    );
    let mut changed = b.clone();
    changed.requirement.inputs.0[0].content = d(99);
    assert_eq!(
        g.consume_existing(&changed, &signed_grant(&changed, 4))
            .unwrap(),
        AdmissionOutcome::Conflict
    );
    let mut tr = SimTransport {
        path: Some(temp.store()),
        ..Default::default()
    };
    g.dispatch_once(&a, &ga, &mut tr).unwrap();
    assert_eq!(tr.calls, 1);
    assert!(g.dispatch_once(&a, &ga, &mut tr).is_err());
    assert_eq!(tr.calls, 1);
    let ack = ack_for(&hold);
    let (ws, ss) = ack_signatures(8, &ack);
    let mut wrong = ack.clone();
    wrong.correlation.epoch = EpochId([99; 16]);
    let (wrong_w, wrong_s) = ack_signatures(8, &wrong);
    assert!(g.ack(&h8, &wrong, &wrong_w, &wrong_s).is_err());
    assert!(g.ack(&h8, &ack, &ws, &[0; 64]).is_err());
    let no = NoDispatchProof {
        correlation: ack.correlation.clone(),
        intent_digest: Some(digest(tr.intent.as_ref().unwrap()).unwrap()),
        evidence: EvidenceKind::NeverEnqueued,
        evidence_digest: d(80),
    };
    let no_sig = key(30)
        .sign(&control_message(ControlRole::SupervisorNeverEnqueued, GRID, &no).unwrap())
        .to_bytes();
    assert!(
        g.never_enqueued(&no, &no_sig).is_err(),
        "known enqueue contradicts no-enqueue"
    );
    let receipt = g.ack(&h8, &ack, &ws, &ss).unwrap();
    let next = task("domain-b", 5);
    let gn = signed_grant(&next, 5);
    let pn = propose(&mut g, &next, &gn);
    let next_hold = held(g.admit(&next, &gn, &pn).unwrap());
    assert!(next_hold.fence > hold.fence);
    assert_eq!(g.ack(&h8, &ack, &ws, &ss).unwrap(), receipt);
    assert!(g.catalogue(&a, &ga).unwrap().is_empty());
    assert_eq!(g.entry(&next, &gn).unwrap().unwrap().state, TaskState::Held);
    assert_eq!(
        g.consume_existing(&b, &signed_grant(&b, 6)).unwrap(),
        AdmissionOutcome::Existing
    );
}
#[test]
fn global_issuer_jti_not_partitioned_by_domain() {
    let t = Temp::new();
    let r = registry();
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
fn deterministic_exact_profile_hard_and_soft() {
    let t = Temp::new();
    let mut r = registry();
    let c = ManualClock::new();
    r.workers.insert(worker_id(9), worker(9, "domain-a", 6));
    r.workers.insert(worker_id(10), worker(10, "domain-a", 7));
    r.supervisors.insert(worker_id(10), key(32).verifying_key());
    let mut g = create(&t.store(), &r, &c);
    register(&mut g, &r.workers[&worker_id(10)], 10, 42, true, false);
    register(&mut g, &r.workers[&worker_id(9)], 9, 41, true, true);
    register(&mut g, &r.workers[&worker_id(8)], 8, 40, false, true);
    let a = task("domain-a", 1);
    let ga = signed_grant(&a, 1);
    assert_eq!(propose(&mut g, &a, &ga).body.worker, worker_id(9));
    let mut without = a.clone();
    without.requirement.affinities = List(vec![]);
    let gw = signed_grant(&without, 2);
    assert_eq!(propose(&mut g, &without, &gw).body.worker, worker_id(8));
    let mut impossible = a.clone();
    impossible.requirement.resources.minimum.0[0].amount = 2000;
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
    let r = registry();
    let c = ManualClock::new();
    let mut g = create(&t.store(), &r, &c);
    let challenge = g.challenge(worker_id(8)).unwrap();
    let ann = announce(&r.workers[&worker_id(8)], 8, 40, false, true);
    assert!(g
        .register(
            &challenge,
            ann.clone(),
            &key(9)
                .sign(&registration_message(&challenge, &ann).unwrap())
                .to_bytes()
        )
        .is_err());
    let sig = key(8)
        .sign(&registration_message(&challenge, &ann).unwrap())
        .to_bytes();
    let handle = g.register(&challenge, ann.clone(), &sig).unwrap();
    assert!(g.register(&challenge, ann, &sig).is_err());
    assert!(g.heartbeat(&handle, 1, &[0; 64]).is_err());
    let heartbeat = key(8).sign(&heartbeat_message(GRID, &handle, 1)).to_bytes();
    g.heartbeat(&handle, 1, &heartbeat).unwrap();
    assert!(g.heartbeat(&handle, 1, &heartbeat).is_err());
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
    foreign.epoch = EpochId([99; 16]);
    let foreign = signed_admission(foreign);
    assert!(g.admit(&a, &ga, &foreign).is_err());
    let mut frame = encode(&a).unwrap();
    frame.push(0);
    assert!(matches!(
        g.admit_frames(&frame, &encode(&ga).unwrap(), &encode(&pa).unwrap()),
        Err(GridError::Core(loxi_core::Error::Trailing))
    ));
    let mut frame = encode(&ga).unwrap();
    frame[5] = 2;
    assert!(g
        .admit_frames(&encode(&a).unwrap(), &frame, &encode(&pa).unwrap())
        .is_err());
    held(
        g.admit_frames(
            &encode(&a).unwrap(),
            &encode(&ga).unwrap(),
            &encode(&pa).unwrap(),
        )
        .unwrap(),
    );
}
#[test]
fn report_freshness_heartbeat_expiry_and_clock_regression() {
    let t = Temp::new();
    let r = registry();
    let c = ManualClock::new();
    let mut g = create(&t.store(), &r, &c);
    let h = register(&mut g, &r.workers[&worker_id(8)], 8, 40, false, true);
    let a = task("domain-a", 1);
    let ga = signed_grant(&a, 1);
    c.set(NOW + 1000);
    assert!(g.catalogue(&a, &ga).unwrap().is_empty());
    let sig = key(8).sign(&heartbeat_message(GRID, &h, 1)).to_bytes();
    g.heartbeat(&h, 1, &sig).unwrap();
    assert_eq!(g.catalogue(&a, &ga).unwrap().len(), 1);
    c.set(NOW + 5000);
    let sig = key(8).sign(&heartbeat_message(GRID, &h, 2)).to_bytes();
    g.heartbeat(&h, 2, &sig).unwrap();
    assert!(
        g.catalogue(&a, &ga).unwrap().is_empty(),
        "heartbeat cannot refresh report"
    );
    c.set(NOW + 4999);
    assert!(g.catalogue(&a, &ga).is_err());
    c.set(NOW + 5000);
    assert!(
        g.catalogue(&a, &ga).is_err(),
        "clock rollback latches trust closed"
    );
}
#[test]
fn post_flush_expiry_never_enqueues_and_keeps_hold() {
    let t = Temp::new();
    let r = registry();
    let c = ManualClock::new();
    let mut g = create(&t.store(), &r, &c);
    register(&mut g, &r.workers[&worker_id(8)], 8, 40, false, true);
    register(&mut g, &r.workers[&worker_id(9)], 9, 41, false, true);
    let a = task("domain-a", 1);
    let ga = signed_grant(&a, 1);
    let pa = propose(&mut g, &a, &ga);
    held(g.admit(&a, &ga, &pa).unwrap());
    c.queue([NOW, NOW, NOW, pa.body.dispatch_deadline_ms]);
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
    let b = task("domain-b", 2);
    let gb = signed_grant(&b, 2);
    assert!(g.catalogue(&b, &gb).unwrap().is_empty());
}
#[test]
fn registry_revocation_and_stale_snapshot_block_new_effects() {
    let t = Temp::new();
    let r = registry();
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
    g.replace_registry(next.clone()).unwrap();
    assert!(g.entry(&a, &ga).is_err());
    let mut tr = SimTransport::default();
    assert!(g.dispatch_once(&a, &ga, &mut tr).is_err());
    assert_eq!(tr.calls, 0);
    assert_eq!(g.cancellation_requests().unwrap().len(), 1);
    let mut revoked_readd = r.clone();
    revoked_readd.revision = 3;
    assert!(
        g.replace_registry(revoked_readd).is_err(),
        "revoked session cannot reappear"
    );
    assert!(g.catalogue(&a, &ga).is_err());
    next.revision = 4;
    next.confirmed_through_ms = NOW - 1;
    assert!(
        g.replace_registry(next).is_err(),
        "regressive watermark rejected"
    );
}
#[test]
fn cancel_disconnect_watchdog_do_not_free_and_no_dispatch_after_cancel() {
    let t = Temp::new();
    let r = registry();
    let c = ManualClock::new();
    let mut g = create(&t.store(), &r, &c);
    let handle = register(&mut g, &r.workers[&worker_id(8)], 8, 40, false, true);
    register(&mut g, &r.workers[&worker_id(9)], 9, 41, false, true);
    let a = task("domain-a", 1);
    let ga = signed_grant(&a, 1);
    let pa = propose(&mut g, &a, &ga);
    let hold = held(g.admit(&a, &ga, &pa).unwrap());
    g.cancel(&a, &ga).unwrap();
    assert_eq!(
        g.entry(&a, &ga).unwrap().unwrap().state,
        TaskState::CancelRequested
    );
    let mut tr = SimTransport::default();
    assert!(g.dispatch_once(&a, &ga, &mut tr).is_err());
    g.disconnect(&handle).unwrap();
    assert_eq!(g.entry(&a, &ga).unwrap().unwrap().state, TaskState::Unknown);
    assert!(g.challenge(worker_id(8)).is_err());
    let b = task("domain-b", 2);
    let gb = signed_grant(&b, 2);
    assert!(g.catalogue(&b, &gb).unwrap().is_empty());
    let no = NoDispatchProof {
        correlation: LeaseCorrelation::from_hold(&hold).unwrap(),
        intent_digest: None,
        evidence: EvidenceKind::NeverEnqueued,
        evidence_digest: d(80),
    };
    let worker_sig = key(8)
        .sign(&control_message(ControlRole::SupervisorNeverEnqueued, GRID, &no).unwrap())
        .to_bytes();
    assert!(g.never_enqueued(&no, &worker_sig).is_err());
    let supervisor = key(30)
        .sign(&control_message(ControlRole::SupervisorNeverEnqueued, GRID, &no).unwrap())
        .to_bytes();
    let receipt = g.never_enqueued(&no, &supervisor).unwrap();
    assert_eq!(g.never_enqueued(&no, &supervisor).unwrap(), receipt);
    assert_eq!(g.catalogue(&b, &gb).unwrap().len(), 1);
    let pb = propose(&mut g, &b, &gb);
    held(g.admit(&b, &gb, &pb).unwrap());
    g.dispatch_once(&b, &gb, &mut tr).unwrap();
    c.mono.set(500);
    assert_eq!(g.watchdog().unwrap(), 1);
    assert_eq!(g.entry(&b, &gb).unwrap().unwrap().state, TaskState::Unknown);
}
#[test]
fn uncertain_transport_reopen_and_recovery_after_owner_revocation() {
    let t = Temp::new();
    let r = registry();
    let c = ManualClock::new();
    let mut g = create(&t.store(), &r, &c);
    register(&mut g, &r.workers[&worker_id(8)], 8, 40, false, true);
    let a = task("domain-a", 1);
    let ga = signed_grant(&a, 1);
    let pa = propose(&mut g, &a, &ga);
    let hold = held(g.admit(&a, &ga, &pa).unwrap());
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
    c.set(41_000);
    r2.confirmed_through_ms = 41_000;
    r2.owners.clear();
    r2.workers.remove(&worker_id(8));
    let mut g = reopen(&t.store(), r2.clone(), c.clone(), 41_000).unwrap();
    let corr = LeaseCorrelation::from_hold(&hold).unwrap();
    let mut recovery_context = context("domain-a", Purpose::Recovery);
    recovery_context.validity = Validity {
        issued_ms: 40_500,
        expires_ms: 60_000,
    };
    let body = RecoveryBinding {
        context: recovery_context,
        key: corr.key.clone(),
        lease: corr.lease,
        worker: corr.worker,
        epoch: corr.epoch,
        report: corr.report,
        connection: corr.connection,
        admission_digest: corr.admission_digest,
        resources_digest: corr.resources_digest,
        fence: corr.fence,
        proof_digest: hold.recovery_commitment,
    };
    let binding = SignedRecoveryBinding {
        signature: sign(&body),
        body,
    };
    let proof = Reconciliation {
        correlation: corr,
        recovery_binding_digest: digest(&binding.body).unwrap(),
        recovery_commitment: hold.recovery_commitment,
        evidence: EvidenceKind::RecoveredStopped,
        evidence_digest: d(60),
    };
    let sig = key(30)
        .sign(&control_message(ControlRole::SupervisorRecovery, GRID, &proof).unwrap())
        .to_bytes();
    assert!(g.reconcile(&binding, &proof, &[0; 32], &sig).is_err());
    assert!(g
        .reconcile(&binding, &proof, &tr.secret.unwrap(), &[0; 64])
        .is_err());
    let receipt = g
        .reconcile(&binding, &proof, &tr.secret.unwrap(), &sig)
        .unwrap();
    assert_eq!(
        g.reconcile(&binding, &proof, &tr.secret.unwrap(), &sig)
            .unwrap(),
        receipt
    );
    assert!(g.cancellation_requests().unwrap().is_empty());
    drop(g);
    let mut r3 = r2;
    r3.revision = 3;
    c.set(51_000);
    r3.confirmed_through_ms = 51_000;
    let mut g = reopen(&t.store(), r3, c.clone(), 51_000).unwrap();
    assert_eq!(
        g.reconcile(&binding, &proof, &tr.secret.unwrap(), &sig)
            .unwrap(),
        receipt
    );
}
#[test]
fn store_exclusive_reopen_rollback_and_pending_fail_closed() {
    let t = Temp::new();
    let r = registry();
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
    let r = registry();
    let c = ManualClock::new();
    let mut g = create(&t.store(), &r, &c);
    register(&mut g, &r.workers[&worker_id(8)], 8, 40, false, true);
    let a = task("domain-a", 1);
    let ga = signed_grant(&a, 1);
    let pa = propose(&mut g, &a, &ga);
    held(g.admit(&a, &ga, &pa).unwrap());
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
    let r = registry();
    let c = ManualClock::new();
    let mut g = create(&path.join("journal"), &r, &c);
    register(&mut g, &r.workers[&worker_id(8)], 8, 40, false, true);
    let a = task("domain-a", 1);
    let ga = signed_grant(&a, 1);
    let pa = propose(&mut g, &a, &ga);
    held(g.admit(&a, &ga, &pa).unwrap());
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
    let mut r = registry();
    r.revision = 2;
    let c = ManualClock::new();
    c.set(NOW + 10_000);
    r.confirmed_through_ms = NOW + 10_000;
    let mut g = reopen(&t.store(), r.clone(), c, NOW + 10_000).unwrap();
    let a = task("domain-a", 1);
    let ga = signed_grant(&a, 1);
    assert_eq!(g.entry(&a, &ga).unwrap().unwrap().state, TaskState::Unknown);
    assert_eq!(
        g.consume_existing(&a, &signed_grant(&a, 2)).unwrap(),
        AdmissionOutcome::Existing
    );
    let mut tr = SimTransport::default();
    assert!(g.dispatch_once(&a, &ga, &mut tr).is_err());
    assert_eq!(tr.calls, 0);
    assert!(g.challenge(worker_id(8)).is_err());
    register(&mut g, &r.workers[&worker_id(9)], 9, 41, false, true);
    let b = task("domain-b", 2);
    let gb = signed_grant(&b, 3);
    assert!(g.catalogue(&b, &gb).unwrap().is_empty());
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
    let mut r = registry();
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
    let body = g.propose(&t, &grant, ctx).unwrap();
    let admission = SignedAdmission {
        signature: loxi_core::Signature(List(signer.sign(&encode(&body).unwrap()).to_vec())),
        body,
    };
    held(g.admit(&t, &grant, &admission).unwrap());
}
#[test]
fn key_role_and_generation_history_survive_reopen() {
    let t = Temp::new();
    let r = registry();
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
    for p in newer.profiles.values_mut() {
        p.offer.policy_generation = 2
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
    swapped
        .supervisors
        .insert(worker_id(8), key(8).verifying_key());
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
    for p in rotated.profiles.values_mut() {
        p.offer.policy_generation = 3
    }
    g.replace_registry(rotated.clone()).unwrap();
    let a = task("domain-a", 1);
    let ga = signed_grant(&a, 1);
    assert!(g.catalogue(&a, &ga).is_err());
    let mut readd = rotated;
    readd.revision = 5;
    readd
        .keys
        .insert((ISSUER, KEY), PublicKey::Ed25519(key(1).verifying_key()));
    assert!(
        g.replace_registry(readd).is_err(),
        "retired authority key cannot be reactivated"
    );
}
#[test]
fn registry_watermark_expiry_and_outage_are_independent_of_report() {
    let t = Temp::new();
    let mut r = registry();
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
    g.replace_registry(r.clone()).unwrap();
    assert_eq!(g.catalogue(&a, &ga).unwrap().len(), 1);
    g.invalidate_registry().unwrap();
    assert!(
        g.catalogue(&a, &ga).is_err(),
        "source outage latches closed before TTL"
    );
    r.revision = 3;
    c.set(NOW + 101);
    r.confirmed_through_ms = NOW + 101;
    g.replace_registry(r).unwrap();
    assert_eq!(g.catalogue(&a, &ga).unwrap().len(), 1);
}
#[test]
fn review_p1_1_expired_watermark_cannot_resurrect_after_restart() {
    let t = Temp::new();
    let mut r = registry();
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
        held(reopened.admit(&a, &ga, &pa).unwrap());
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
    held(g.admit(&a, &ga, &pa).unwrap());
    g.dispatch_once(&a, &ga, &mut tr).unwrap();
    assert_eq!(tr.calls, 1, "fresh evidence can restore service");
}
#[test]
fn review_p1_1_observed_high_water_and_hold_survive_restart() {
    let t = Temp::new();
    let mut r = registry();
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
    assert!(g.replace_registry(r.clone()).is_err());
    r.confirmed_through_ms = NOW + 200;
    g.replace_registry(r.clone()).unwrap();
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
        g.consume_existing(&a, &signed_grant(&a, 1)).unwrap(),
        AdmissionOutcome::CredentialReplay
    );
    assert_eq!(
        g.consume_existing(&a, &signed_grant(&a, 2)).unwrap(),
        AdmissionOutcome::Existing
    );
    assert!(g.challenge(worker_id(8)).is_err());
    register(&mut g, &r.workers[&worker_id(9)], 9, 41, false, true);
    let b = task("domain-b", 2);
    let gb = signed_grant(&b, 3);
    assert!(g.catalogue(&b, &gb).unwrap().is_empty());
    let mut tr = SimTransport::default();
    assert!(g.dispatch_once(&a, &ga, &mut tr).is_err());
    assert_eq!(tr.calls, 0);
}
#[test]
fn review_p1_1_failed_closure_persistence_poison_and_reopen_fail_closed() {
    let t = Temp::new();
    let mut r = registry();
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
        g.replace_registry(r.clone()),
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
    let mut r = registry();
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
        held(reopened.admit(&a, &ga, &pa).unwrap());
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
    let mut r = registry();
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
    held(g.admit(&a, &ga, &pa).unwrap());
    let mut tr = SimTransport::default();
    g.dispatch_once(&a, &ga, &mut tr).unwrap();
    assert_eq!(tr.calls, 1);
}
#[test]
fn review_p1_2_rsa_unchecked_public_key_rejected() {
    use rsa::{BigUint, RsaPublicKey};
    let n = (BigUint::from(1u8) << 2047usize) + BigUint::from(1u8);
    assert!(RsaPublicKey::new_with_max_size(n.clone(), BigUint::from(1u8), 8192).is_err());
    let mut r = registry();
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
    let mut r = registry();
    let c = ManualClock::new();
    r.supervisors.insert(worker_id(9), key(30).verifying_key());
    let mut g = create(&t.store(), &r, &c);
    r.revision = 2;
    r.supervisors.insert(worker_id(8), key(32).verifying_key());
    g.replace_registry(r.clone()).unwrap();
    drop(g);
    r.revision = 3;
    c.set(NOW + 10_000);
    r.confirmed_through_ms = NOW + 10_000;
    let mut resurrected = r.clone();
    resurrected
        .supervisors
        .insert(worker_id(8), key(30).verifying_key());
    assert!(
        reopen(&t.store(), resurrected, c.clone(), NOW + 10_000).is_err(),
        "retired supervisor scope resurrected"
    );
    // Same timestamp/revision, but legitimate scope succeeds: not a time gate.
    let mut g = reopen(&t.store(), r.clone(), c.clone(), NOW + 10_000).unwrap();
    for (worker, domain, supervisor, nonce) in [(9, "domain-b", 30, 1), (8, "domain-a", 32, 2)] {
        register(
            &mut g,
            &r.workers[&worker_id(worker)],
            worker,
            40 + nonce,
            false,
            true,
        );
        let a = task(domain, nonce);
        let ga = signed_grant(&a, nonce);
        let pa = propose(&mut g, &a, &ga);
        let h = held(g.admit(&a, &ga, &pa).unwrap());
        let proof = NoDispatchProof {
            correlation: LeaseCorrelation::from_hold(&h).unwrap(),
            intent_digest: None,
            evidence: EvidenceKind::NeverEnqueued,
            evidence_digest: d(80),
        };
        let msg = control_message(ControlRole::SupervisorNeverEnqueued, GRID, &proof).unwrap();
        if worker == 8 {
            assert!(g
                .never_enqueued(&proof, &key(30).sign(&msg).to_bytes())
                .is_err());
        }
        g.never_enqueued(&proof, &key(supervisor).sign(&msg).to_bytes())
            .unwrap();
    }
}
