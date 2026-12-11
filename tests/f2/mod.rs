//! Synthetic authority and local nonblocking effect fixtures only.
use ed25519_dalek::Signer;
use loxi_core::*;
use loxi_orchestrator::{Error as GridError, Result as GridResult, *};
use sha2::{Digest as _, Sha256};
use std::{
    path::{Path, PathBuf},
    sync::{atomic::AtomicU8, Arc},
};
#[path = "../support/mod.rs"]
#[allow(dead_code)]
mod support;
use support::{d, key, q, ManualClock, Temp, GRID, NOW};
fn worker_id(n: u8) -> WorkerId {
    WorkerId([n; 16])
}
fn sign<T: Canonical>(body: &T) -> loxi_core::Signature {
    support::signature(body)
}
fn context(domain: &str, purpose: Purpose) -> CredentialContext {
    support::context(domain, purpose, Audience::Grid)
}
fn target(access: DataAccess) -> DataTarget {
    let f = support::fixture("domain-a", "execute");
    match access {
        DataAccess::Read => f.read_target,
        DataAccess::StageWrite => f.stage_target,
        DataAccess::PublishResult => panic!("not a data ticket"),
    }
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
fn reopen(path: &Path, r: Registry, c: ManualClock, utc: u64) -> GridResult<Grid<ManualClock>> {
    Grid::open_with_time(
        path,
        r,
        c,
        &ReopenTimeTrust::new(key(95).verifying_key(), 5000).unwrap(),
        &mut support::TimeFixture(utc),
    )
}

const DATA: ServiceId = ServiceId([22; 16]);
const DATA_ISSUER: AuthorityId = AuthorityId([1; 16]);
const DATA_KEY: KeyId = KeyId([3; 16]);
const INPUT: &[u8] = b"payload";
const OUTPUT: &[u8] = b"output";

fn f2_registry(temp: &Temp) -> Registry {
    f2_registry_duration(temp, Some(500))
}
fn f2_registry_duration(temp: &Temp, cap: Option<u64>) -> Registry {
    let custody = Arc::new(support::Custody {
        dir: temp.custody(),
        mode: AtomicU8::new(0),
    });
    let f = support::fixture_for_duration("domain-a", "execute", 8, 3, 27, cap);
    let f2 = support::fixture_for_duration("domain-a", "execute", 9, 4, 28, cap);
    let mut r = support::registry(&f, custody.clone());
    let r2 = support::registry(&f2, custody);
    r.workers.extend(r2.workers);
    r.control_keys.extend(r2.control_keys);
    r.keys.insert(
        (DATA_ISSUER, DATA_KEY),
        PublicKey::Ed25519(key(44).verifying_key()),
    );
    for p in r.policies.values_mut() {
        for k in &mut p.keys.0 {
            if matches!(
                k.purpose,
                Purpose::DataAccess | Purpose::StageWrite | Purpose::ResultPublication
            ) {
                k.key = DATA_KEY;
            }
        }
    }
    refresh_registry(&mut r);
    r
}
fn payload(id: u8, bytes: &[u8]) -> PayloadRef {
    PayloadRef {
        id: d(id),
        content: Digest(Sha256::digest(bytes).into()),
        schema: q("domain-a", if id == 15 { "output" } else { "input" }),
        schema_digest: d(if id == 15 { 14 } else { 13 }),
        bytes: bytes.len() as u64,
    }
}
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
            clock.0.set(*time);
        }
        if let Some((clock, time)) = &self.after_mono {
            clock.1.set(*time);
        }
        if self.deny_after {
            return Err(GridError::Unauthorized);
        }
        Ok(())
    }
}

struct F2Assignment {
    handle: SessionHandle,
    task: TaskRequest,
    grant: SignedOwnerGrant,
    admission: SignedAdmission,
    hold: Hold,
    intent: DispatchIntent,
    barrier: SignedControl,
}
impl F2Assignment {
    fn request(&self) -> LiveEffectRequest<'_> {
        LiveEffectRequest {
            handle: &self.handle,
            task: &self.task,
            grant: &self.grant,
            admission: &self.admission,
            hold: &self.hold,
            intent: &self.intent,
        }
    }
    fn corr(&self) -> LeaseCorrelation {
        LeaseCorrelation::from_hold(&self.hold).unwrap()
    }
}
fn fixture() -> (Temp, Registry, ManualClock, Grid<ManualClock>, F2Assignment) {
    let temp = Temp::new();
    let registry = f2_registry(&temp);
    let clock = ManualClock::new();
    let mut grid = Grid::create(&temp.store(), registry.clone(), clock.clone()).unwrap();
    let a = prepare(&temp, &registry, &mut grid, true);
    (temp, registry, clock, grid, a)
}
fn prepare<C: Clock>(
    temp: &Temp,
    _registry: &Registry,
    grid: &mut Grid<C>,
    local: bool,
) -> F2Assignment {
    prepare_duration(
        temp,
        grid,
        local,
        Some(500),
        ContinuationMode::StopOnAuthorityLoss,
        None,
    )
}
fn prepare_duration<C: Clock>(
    temp: &Temp,
    grid: &mut Grid<C>,
    local: bool,
    cap: Option<u64>,
    continuation: ContinuationMode,
    result_target: Option<DataTarget>,
) -> F2Assignment {
    let f = support::fixture_for_duration("domain-a", "execute", 8, 3, 27, cap);
    support::register(grid, &f, f.snapshot.clone(), NOW);
    let mut task = f.task.clone();
    task.requirement.policy.duration.max_execution_ms = cap;
    task.requirement.policy.continuation = continuation;
    task.requirement.result_target = result_target;
    task.requirement.inputs.0[0] = payload(14, INPUT);
    let grant = support::grant(&task, 1);
    let offer = grid.catalogue(&task, &grant).unwrap().remove(0);
    let body = grid
        .propose(
            &task,
            &grant,
            context("domain-a", Purpose::Admission),
            &offer,
        )
        .unwrap();
    let admission = SignedAdmission {
        signature: sign(&body),
        body,
    };
    let AdmissionOutcome::Pending(hold) = grid.admit(&task, &grant, &admission).unwrap() else {
        panic!()
    };
    let mut c = support::Confirm {
        calls: 0,
        response: None,
        now: NOW,
        fail: false,
    };
    assert_eq!(
        grid.confirm_once(&task, &grant, &mut c).unwrap(),
        ConfirmationOutcome::Confirmed
    );
    let mut snapshot = f.snapshot.clone();
    snapshot.seq = 2;
    snapshot.custody_rev = 2;
    support::add_charge(&mut snapshot, &hold, ChargeState::Confirmed);
    let handle = support::register(grid, &f, snapshot, NOW);
    if local {
        grid.dispatch_local_once(&task, &grant).unwrap();
    } else {
        let mut transport = support::Start::default();
        grid.dispatch_once(&task, &grant, &mut transport).unwrap();
        assert_eq!(transport.calls, 1);
    }
    let correlation = LeaseCorrelation::from_hold(&hold).unwrap();
    let mut observation = ReadGate::new(
        &temp.store(),
        1,
        ReadScope::WorkerHeld(correlation.clone()),
        NOW,
    );
    let view = grid.observe_held(&correlation, &mut observation).unwrap();
    let intent = view.intent;
    let barrier = support::barrier_for(&task, &intent, &view.start, NOW);
    F2Assignment {
        handle,
        task,
        grant,
        admission,
        hold,
        intent,
        barrier,
    }
}
fn sign_ticket(body: DataTicket) -> SignedDataTicket {
    let signature = loxi_core::Signature(List(
        key(44).sign(&encode(&body).unwrap()).to_bytes().to_vec(),
    ));
    SignedDataTicket { body, signature }
}
fn ticket(a: &F2Assignment, id: u8, access: DataAccess, payload: PayloadRef) -> SignedDataTicket {
    let mut context = context(
        "domain-a",
        if access == DataAccess::Read {
            Purpose::DataAccess
        } else {
            Purpose::StageWrite
        },
    );
    context.issuer = DATA_ISSUER;
    context.key = DATA_KEY;
    context.audience = Audience::DataPlane;
    context.audience_id = DATA;
    context.validity = Validity {
        issued_ms: NOW,
        expires_ms: NOW + 400,
    };
    sign_ticket(DataTicket {
        context,
        ticket: TicketId([id; 16]),
        correlation: a.corr(),
        confirmation_digest: a.intent.confirmation_digest,
        intent_digest: digest(&a.intent).unwrap(),
        start_evidence_digest: (access == DataAccess::StageWrite)
            .then(|| digest(&a.barrier).unwrap()),
        phase: if access == DataAccess::Read {
            DataPhase::PreBarrierRead
        } else {
            DataPhase::Active
        },
        max_execution_ms: a.intent.max_execution_ms,
        target: digest(&target(access)).unwrap(),
        limit_bytes: 64,
        access,
        payload,
    })
}
fn scope(a: &F2Assignment, action: EffectAction) -> EffectScope {
    EffectScope {
        correlation: a.corr(),
        owner_session: a.grant.body.session,
        semantic_digest: a.task.semantic_digest().unwrap(),
        intent_digest: digest(&a.intent).unwrap(),
        start_evidence_digest: match &action {
            EffectAction::Issue(t, _) | EffectAction::Read(t, _) | EffectAction::Stage(t, _) => {
                t.start_evidence_digest
            }
            _ => Some(digest(&a.barrier).unwrap()),
        },
        action,
    }
}
fn issue_scope(a: &F2Assignment, t: &SignedDataTicket) -> EffectScope {
    scope(a, EffectAction::Issue(t.body.clone(), digest(t).unwrap()))
}
fn read_scope(a: &F2Assignment, t: &SignedDataTicket) -> EffectScope {
    scope(a, EffectAction::Read(t.body.clone(), digest(t).unwrap()))
}
fn stage_scope(a: &F2Assignment, t: &SignedDataTicket) -> EffectScope {
    scope(a, EffectAction::Stage(t.body.clone(), digest(t).unwrap()))
}
fn start_scope(a: &F2Assignment, t: &SignedDataTicket) -> EffectScope {
    scope(a, EffectAction::Start(vec![digest(t).unwrap()]))
}
struct Gate {
    scope: EffectScope,
    checkpoint: ReadCheckpoint,
    sample: ReadTime,
    phase: DataPhase,
    calls: usize,
    deny_at: Option<usize>,
    omit: bool,
    suppress: bool,
    deny_after: bool,
    advance: Option<(usize, ManualClock, u64, u64)>,
    rollback: Option<(PathBuf, Vec<u8>)>,
}
impl Gate {
    fn new(temp: &Temp, revision: u64, scope: EffectScope, now: u64) -> Self {
        let checkpoint = ReadCheckpoint {
            grid: GRID,
            registry_revision: revision,
            snapshot: Digest(
                Sha256::digest(std::fs::read(temp.store().join("state.v1")).unwrap()).into(),
            ),
        };
        let phase = match &scope.action {
            EffectAction::Issue(t, _) | EffectAction::Read(t, _) | EffectAction::Stage(t, _) => {
                t.phase
            }
            EffectAction::Start(..) => DataPhase::FirstEffectRead,
            _ => DataPhase::Active,
        };
        Self {
            scope,
            checkpoint,
            phase,
            sample: ReadTime {
                observed_ms: now,
                expires_ms: now + 50,
            },
            calls: 0,
            deny_at: None,
            omit: false,
            suppress: false,
            deny_after: false,
            advance: None,
            rollback: None,
        }
    }
}
impl EffectAccess for Gate {
    fn revalidate(
        &mut self,
        scope: &EffectScope,
        _records: &EffectRecords<'_>,
        checkpoint: &ReadCheckpoint,
    ) -> GridResult<EffectObservation> {
        self.calls += 1;
        if scope != &self.scope
            || checkpoint != &self.checkpoint
            || self.deny_at == Some(self.calls)
        {
            return Err(GridError::Unauthorized);
        }
        if let Some((at, clock, utc, mono)) = &self.advance {
            if *at == self.calls {
                clock.0.set(*utc);
                clock.1.set(*mono);
            }
        }
        Ok(EffectObservation {
            time: self.sample,
            phase: self.phase,
            first_effect_accepted_ms: (self.phase == DataPhase::Active).then_some(NOW),
            current_scope_horizon_ms: self.sample.observed_ms + 1000,
        })
    }
    fn mediate(
        &mut self,
        _: &EffectScope,
        _records: &EffectRecords<'_>,
        effect: &mut dyn FnMut() -> GridResult<()>,
    ) -> GridResult<()> {
        effect()?;
        if self.phase == DataPhase::FirstEffectRead {
            self.phase = DataPhase::Active;
        }
        Ok(())
    }
}
impl EffectAuthority for Gate {
    fn with_effect(
        &mut self,
        scope: &EffectScope,
        _records: &EffectRecords<'_>,
        op: impl FnOnce(&mut dyn EffectAccess) -> GridResult<()>,
    ) -> GridResult<()> {
        if scope != &self.scope {
            return Err(GridError::Unauthorized);
        }
        let result = if self.omit { Ok(()) } else { op(self) };
        if let Some((path, bytes)) = &self.rollback {
            std::fs::write(path, bytes).unwrap();
        }
        if self.deny_after {
            return Err(GridError::Unauthorized);
        }
        if self.suppress {
            return Ok(());
        }
        result
    }
}

#[derive(Default)]
struct Provider {
    reads: usize,
    stages: usize,
    fail_read: bool,
    fail_stage: bool,
    bad_content: bool,
    allow_late: bool,
    publications: usize,
}
impl LocalDataProvider for Provider {
    fn read(&mut self, effect: LocalDataEffect<'_>, max_bytes: usize) -> GridResult<Vec<u8>> {
        self.reads += 1;
        assert_eq!(effect.correlation.placement.worker, worker_id(8));
        assert_eq!(*effect.payload, payload(14, INPUT));
        assert_eq!(max_bytes, INPUT.len());
        if !self.allow_late {
            assert!(effect.deadline_ms <= NOW + 400);
            assert!(effect.monotonic_deadline_ms <= 500);
        }
        if self.fail_read {
            return Err(GridError::TransportUnknown);
        }
        Ok(if self.bad_content {
            b"invalid".to_vec()
        } else {
            INPUT.to_vec()
        })
    }
    fn stage(&mut self, effect: LocalDataEffect<'_>, bytes: &[u8]) -> GridResult<()> {
        self.stages += 1;
        assert_eq!(effect.correlation.placement.worker, worker_id(8));
        assert_eq!(*effect.payload, payload(15, OUTPUT));
        assert_eq!(bytes, OUTPUT);
        if self.fail_stage {
            return Err(GridError::TransportUnknown);
        }
        Ok(())
    }
    fn publish(
        &mut self,
        _: &SignedResultCommit,
        _: &DataTarget,
        _: u64,
        _: u64,
    ) -> GridResult<()> {
        self.publications += 1;
        Ok(())
    }
}
#[derive(Default)]
struct Starter {
    calls: usize,
    fail: bool,
}
impl LocalStarter for Starter {
    fn start(&mut self, effect: LocalStartEffect<'_>) -> GridResult<()> {
        self.calls += 1;
        assert_eq!(effect.profile, &effect.task.requirement.profile);
        assert_eq!(effect.correlation.placement.worker, worker_id(8));
        assert_eq!(effect.inputs, &[INPUT]);
        assert_eq!(effect.runtime_deadline_ms, Some(NOW + 500));
        assert_eq!(effect.max_execution_ms, Some(500));
        assert!(effect.deadline_ms <= effect.runtime_deadline_ms.unwrap());
        assert!(effect.monotonic_deadline_ms <= 500);
        if self.fail {
            return Err(GridError::TransportUnknown);
        }
        Ok(())
    }
}
fn issue<C: Clock>(g: &mut Grid<C>, temp: &Temp, a: &F2Assignment, ticket: &SignedDataTicket) {
    let mut gate = Gate::new(temp, 1, issue_scope(a, ticket), NOW);
    assert_eq!(
        g.issue_local_ticket(
            &a.request(),
            ticket,
            DATA,
            ticket.body.access,
            &target(ticket.body.access),
            &ticket.body.payload,
            &mut gate
        )
        .unwrap(),
        *ticket
    );
    assert_eq!(gate.calls, 3);
}
fn read<C: Clock>(
    g: &mut Grid<C>,
    temp: &Temp,
    a: &F2Assignment,
    ticket: &SignedDataTicket,
    provider: &mut Provider,
) -> Vec<u8> {
    let mut gate = Gate::new(temp, 1, read_scope(a, ticket), NOW);
    let bytes = g
        .read_local(
            &a.request(),
            ticket,
            DATA,
            &target(ticket.body.access),
            &ticket.body.payload,
            &mut gate,
            provider,
        )
        .unwrap();
    assert_eq!(gate.calls, 3);
    bytes
}
fn start<C: Clock>(
    g: &mut Grid<C>,
    temp: &Temp,
    a: &F2Assignment,
    ticket: &SignedDataTicket,
    bytes: &[u8],
    starter: &mut Starter,
) -> GridResult<()> {
    let mut gate = Gate::new(temp, 1, start_scope(a, ticket), NOW);
    g.start_local_once(
        &a.request(),
        DATA,
        &[LocalInput {
            ticket,
            target: &target(DataAccess::Read),
            bytes,
        }],
        &mut gate,
        starter,
    )
}
fn unknown(g: &mut Grid<ManualClock>, a: &F2Assignment) {
    assert_eq!(
        g.entry(&a.task, &a.grant).unwrap().unwrap().state,
        TaskState::Unknown
    );
    assert_eq!(g.cancellation_requests().unwrap(), vec![a.corr()]);
}

#[test]
fn exact_issue_read_start_stage_one_shot_and_no_release() {
    let (temp, _, _, mut g, a) = fixture();
    let read_ticket = ticket(&a, 1, DataAccess::Read, payload(14, INPUT));
    let stage_ticket = ticket(&a, 2, DataAccess::StageWrite, payload(15, OUTPUT));
    let mut provider = Provider::default();
    let mut starter = Starter::default();
    let mut gate = Gate::new(&temp, 1, read_scope(&a, &read_ticket), NOW);
    assert!(g
        .read_local(
            &a.request(),
            &read_ticket,
            DATA,
            &target(read_ticket.body.access),
            &read_ticket.body.payload,
            &mut gate,
            &mut provider
        )
        .is_err());
    assert_eq!(provider.reads, 0);
    issue(&mut g, &temp, &a, &read_ticket);

    let mut gate = Gate::new(&temp, 1, issue_scope(&a, &read_ticket), NOW);
    assert!(matches!(
        g.issue_local_ticket(
            &a.request(),
            &read_ticket,
            DATA,
            DataAccess::Read,
            &target(read_ticket.body.access),
            &read_ticket.body.payload,
            &mut gate
        ),
        Err(GridError::Replay)
    ));
    assert!(start(&mut g, &temp, &a, &read_ticket, INPUT, &mut starter).is_err());
    let mut gate = Gate::new(&temp, 1, stage_scope(&a, &stage_ticket), NOW);
    assert!(g
        .stage_local(
            &a.request(),
            &stage_ticket,
            DATA,
            &target(stage_ticket.body.access),
            &stage_ticket.body.payload,
            OUTPUT,
            &mut gate,
            &mut provider
        )
        .is_err());
    assert_eq!(provider.stages, 0);
    let bytes = read(&mut g, &temp, &a, &read_ticket, &mut provider);
    assert_eq!(bytes, INPUT);
    let mut gate = Gate::new(&temp, 1, read_scope(&a, &read_ticket), NOW);
    assert!(matches!(
        g.read_local(
            &a.request(),
            &read_ticket,
            DATA,
            &target(read_ticket.body.access),
            &read_ticket.body.payload,
            &mut gate,
            &mut provider
        ),
        Err(GridError::Replay)
    ));
    assert!(start(&mut g, &temp, &a, &read_ticket, b"changed", &mut starter).is_err());
    g.record_barrier(&a.barrier, None).unwrap();
    let before = std::fs::read(temp.store().join("state.v1")).unwrap();
    start(&mut g, &temp, &a, &read_ticket, &bytes, &mut starter).unwrap();
    issue(&mut g, &temp, &a, &stage_ticket);
    assert!(matches!(
        start(&mut g, &temp, &a, &read_ticket, &bytes, &mut starter),
        Err(GridError::Replay)
    ));
    let mut gate = Gate::new(&temp, 1, stage_scope(&a, &stage_ticket), NOW);
    gate.deny_at = Some(2); // independent quota/content authority denied
    assert!(g
        .stage_local(
            &a.request(),
            &stage_ticket,
            DATA,
            &target(stage_ticket.body.access),
            &stage_ticket.body.payload,
            OUTPUT,
            &mut gate,
            &mut provider
        )
        .is_err());
    assert_eq!(provider.stages, 0);
    let mut gate = Gate::new(&temp, 1, stage_scope(&a, &stage_ticket), NOW);
    g.stage_local(
        &a.request(),
        &stage_ticket,
        DATA,
        &target(stage_ticket.body.access),
        &stage_ticket.body.payload,
        OUTPUT,
        &mut gate,
        &mut provider,
    )
    .unwrap();
    let mut gate = Gate::new(&temp, 1, stage_scope(&a, &stage_ticket), NOW);
    assert!(matches!(
        g.stage_local(
            &a.request(),
            &stage_ticket,
            DATA,
            &target(stage_ticket.body.access),
            &stage_ticket.body.payload,
            OUTPUT,
            &mut gate,
            &mut provider
        ),
        Err(GridError::Replay)
    ));
    assert_eq!((provider.reads, starter.calls, provider.stages), (1, 1, 1));
    assert_eq!(
        std::fs::read(temp.store().join("state.v1")).unwrap(),
        before
    );
    assert_eq!(
        g.entry(&a.task, &a.grant).unwrap().unwrap().state,
        TaskState::Dispatched
    );
    assert!(g.dispatch_local_once(&a.task, &a.grant).is_err());
}

#[test]
fn wrong_signature_rights_audience_ref_fence_session_and_nonce_rejected() {
    let (temp, _registry, _, mut g, a) = fixture();
    let good = ticket(&a, 1, DataAccess::Read, payload(14, INPUT));
    let mut invalid = good.clone();
    invalid.signature = loxi_core::Signature(List(vec![0; 64]));
    let mut cases = vec![invalid];
    for mutation in 0..7 {
        let mut body = good.body.clone();
        match mutation {
            0 => body.context.audience_id = ServiceId([45; 16]),
            1 => {
                body.access = DataAccess::StageWrite;
                body.phase = DataPhase::Active;
                body.start_evidence_digest = Some(digest(&a.barrier).unwrap());
                body.context.purpose = Purpose::StageWrite;
                body.target = digest(&target(DataAccess::StageWrite)).unwrap();
                body.payload = payload(15, OUTPUT);
            }
            2 => body.payload.id = d(99),
            3 => body.correlation.fence += 1,
            4 => body.correlation.placement.report = ReportId([99; 16]),
            5 => {
                body.context.validity.expires_ms = NOW + 501;
                body.max_execution_ms = Some(501);
            }
            _ => body.context.key = KeyId([99; 16]),
        }
        cases.push(sign_ticket(body));
    }
    for candidate in cases {
        let mut gate = Gate::new(&temp, 1, issue_scope(&a, &candidate), NOW);
        assert!(g
            .issue_local_ticket(
                &a.request(),
                &candidate,
                DATA,
                DataAccess::Read,
                &target(good.body.access),
                &good.body.payload,
                &mut gate
            )
            .is_err());
    }
    let f2 = support::fixture_for("domain-a", "execute", 9, 4, 28);
    let wrong_handle = support::register(&mut g, &f2, f2.snapshot.clone(), NOW);
    let mut req = a.request();
    req.handle = &wrong_handle;
    let mut gate = Gate::new(&temp, 1, issue_scope(&a, &good), NOW);
    assert!(g
        .issue_local_ticket(
            &req,
            &good,
            DATA,
            DataAccess::Read,
            &target(good.body.access),
            &good.body.payload,
            &mut gate
        )
        .is_err());
    let mut other_grant = a.grant.clone();
    other_grant.body.session = d(19);
    other_grant.signature = sign(&other_grant.body);
    let mut req = a.request();
    req.grant = &other_grant;
    let mut foreign_scope = issue_scope(&a, &good);
    foreign_scope.owner_session = d(19);
    let mut gate = Gate::new(&temp, 1, foreign_scope, NOW);
    assert!(g
        .issue_local_ticket(
            &req,
            &good,
            DATA,
            DataAccess::Read,
            &target(good.body.access),
            &good.body.payload,
            &mut gate
        )
        .is_err());
    issue(&mut g, &temp, &a, &good);
    let mut conflicting = good.body.clone();
    conflicting.context.validity.expires_ms -= 1;
    let conflicting = sign_ticket(conflicting);
    let mut gate = Gate::new(&temp, 1, issue_scope(&a, &conflicting), NOW);
    assert!(matches!(
        g.issue_local_ticket(
            &a.request(),
            &conflicting,
            DATA,
            DataAccess::Read,
            &target(conflicting.body.access),
            &conflicting.body.payload,
            &mut gate
        ),
        Err(GridError::Replay)
    ));
    let mut provider = Provider::default();
    let mut gate = Gate::new(&temp, 1, read_scope(&a, &good), NOW);
    assert!(g
        .read_local(
            &a.request(),
            &good,
            ServiceId([45; 16]),
            &target(good.body.access),
            &good.body.payload,
            &mut gate,
            &mut provider
        )
        .is_err());
    assert_eq!(provider.reads, 0);
    assert_eq!(read(&mut g, &temp, &a, &good, &mut provider), INPUT);
}

#[test]
fn cancellation_revocation_settlement_and_reopen_invalidate_old_tickets() {
    for mode in 0..4 {
        let (temp, mut registry, clock, mut g, a) = fixture();
        let t = ticket(&a, 1, DataAccess::Read, payload(14, INPUT));
        issue(&mut g, &temp, &a, &t);
        let mut provider = Provider::default();
        let bytes = read(&mut g, &temp, &a, &t, &mut provider);
        let next = ticket(&a, 2, DataAccess::Read, payload(14, INPUT));
        issue(&mut g, &temp, &a, &next);
        match mode {
            0 => {
                g.cancel(&a.task, &a.grant).unwrap();
            }
            1 => {
                registry.revision = 2;
                registry.owners.clear();
                refresh_registry(&mut registry);
                g.replace_registry(registry.clone()).unwrap();
            }
            2 => {
                g.record_barrier(&a.barrier, None).unwrap();
                let ack = TerminalAck {
                    correlation: a.corr(),
                    confirmation_digest: a.intent.confirmation_digest,
                    intent_digest: digest(&a.intent).unwrap(),
                    start_evidence_digest: Some(digest(&a.barrier).unwrap()),
                    terminal: TerminalState::Completed,
                    evidence: EvidenceKind::OriginalProcessStopped,
                    evidence_digest: d(50),
                    result: Some(d(51)),
                    stopped_custody_rev: 4,
                    stopped_ms: NOW,
                };
                g.settle(
                    ReleaseProof::Ack(support::control(
                        ControlBody::TerminalAck(ack),
                        a.hold.placement.host,
                        NOW,
                        NOW + 200,
                    )),
                    None,
                )
                .unwrap();
            }
            _ => {
                drop(g);
                registry.revision = 2;
                registry.confirmed_through_ms = NOW + 10_000;
                clock.0.set(NOW + 10_000);
                refresh_registry(&mut registry);
                g = reopen(&temp.store(), registry.clone(), clock.clone(), NOW + 10_000).unwrap();
            }
        }
        let rev = registry.revision;
        let now = clock.0.get();
        let mut gate = Gate::new(&temp, rev, read_scope(&a, &next), now);
        assert!(g
            .read_local(
                &a.request(),
                &next,
                DATA,
                &target(next.body.access),
                &next.body.payload,
                &mut gate,
                &mut provider
            )
            .is_err());
        let mut gate = Gate::new(&temp, rev, start_scope(&a, &t), now);
        let mut starter = Starter::default();
        assert!(g
            .start_local_once(
                &a.request(),
                DATA,
                &[LocalInput {
                    ticket: &t,
                    target: &target(DataAccess::Read),
                    bytes: &bytes
                }],
                &mut gate,
                &mut starter
            )
            .is_err());
        assert_eq!((provider.reads, starter.calls), (1, 0));
        if mode != 2 {
            assert_eq!(g.cancellation_requests().unwrap(), vec![a.corr()]);
        }
    }
}

#[test]
fn omitted_suppressed_denial_and_clock_expiry_before_effect_never_call_provider() {
    for mode in 0..5 {
        let (temp, _, clock, mut g, a) = fixture();
        let t = ticket(&a, 1, DataAccess::Read, payload(14, INPUT));
        issue(&mut g, &temp, &a, &t);
        let mut gate = Gate::new(&temp, 1, read_scope(&a, &t), NOW);
        match mode {
            0 => gate.omit = true,
            1 => {
                gate.deny_at = Some(2);
                gate.suppress = true;
            }
            2 => gate.advance = Some((2, clock.clone(), NOW + 50, 0)),
            3 => gate.advance = Some((2, clock.clone(), NOW, 50)),
            _ => gate.deny_at = Some(1),
        }
        let mut provider = Provider::default();
        let before = std::fs::read(temp.store().join("state.v1")).unwrap();
        assert!(g
            .read_local(
                &a.request(),
                &t,
                DATA,
                &target(t.body.access),
                &t.body.payload,
                &mut gate,
                &mut provider
            )
            .is_err());
        assert_eq!(provider.reads, 0);
        assert_eq!(
            std::fs::read(temp.store().join("state.v1")).unwrap(),
            before
        );
    }
}

#[test]
fn lost_read_or_postgate_denial_never_discloses_and_retains_hold() {
    for mode in 0..5 {
        let (temp, _, clock, mut g, a) = fixture();
        let t = ticket(&a, 1, DataAccess::Read, payload(14, INPUT));
        issue(&mut g, &temp, &a, &t);
        let mut gate = Gate::new(&temp, 1, read_scope(&a, &t), NOW);
        let mut provider = Provider::default();
        match mode {
            0 => gate.deny_after = true,
            1 => {
                gate.deny_at = Some(3);
                gate.suppress = true;
            }
            2 => {
                provider.fail_read = true;
                gate.suppress = true;
            }
            3 => provider.bad_content = true,
            _ => gate.advance = Some((3, clock.clone(), NOW + 50, 0)),
        }
        assert!(matches!(
            g.read_local(
                &a.request(),
                &t,
                DATA,
                &target(t.body.access),
                &t.body.payload,
                &mut gate,
                &mut provider
            ),
            Err(GridError::TransportUnknown)
        ));
        unknown(&mut g, &a);
        let mut gate = Gate::new(&temp, 1, read_scope(&a, &t), clock.0.get());
        assert!(g
            .read_local(
                &a.request(),
                &t,
                DATA,
                &target(t.body.access),
                &t.body.payload,
                &mut gate,
                &mut provider
            )
            .is_err());
        assert_eq!(provider.reads, 1);
    }
}

#[test]
fn lost_start_or_stage_is_uncertain_and_never_replays() {
    for mode in 0..4 {
        let (temp, _, _, mut g, a) = fixture();
        let t = ticket(&a, 1, DataAccess::Read, payload(14, INPUT));
        issue(&mut g, &temp, &a, &t);
        let mut provider = Provider::default();
        let bytes = read(&mut g, &temp, &a, &t, &mut provider);
        let mut starter = Starter::default();
        g.record_barrier(&a.barrier, None).unwrap();
        if mode < 2 {
            let mut gate = Gate::new(&temp, 1, start_scope(&a, &t), NOW);
            if mode == 0 {
                starter.fail = true;
                gate.suppress = true;
            } else {
                gate.deny_after = true;
            }
            assert!(matches!(
                g.start_local_once(
                    &a.request(),
                    DATA,
                    &[LocalInput {
                        ticket: &t,
                        target: &target(DataAccess::Read),
                        bytes: &bytes
                    }],
                    &mut gate,
                    &mut starter
                ),
                Err(GridError::TransportUnknown)
            ));
            assert!(start(&mut g, &temp, &a, &t, &bytes, &mut starter).is_err());
            assert_eq!(starter.calls, 1);
        } else {
            start(&mut g, &temp, &a, &t, &bytes, &mut starter).unwrap();
            let s = ticket(&a, 2, DataAccess::StageWrite, payload(15, OUTPUT));
            issue(&mut g, &temp, &a, &s);
            let mut gate = Gate::new(&temp, 1, stage_scope(&a, &s), NOW);
            if mode == 2 {
                provider.fail_stage = true;
                gate.suppress = true;
            } else {
                gate.deny_after = true;
            }
            assert!(matches!(
                g.stage_local(
                    &a.request(),
                    &s,
                    DATA,
                    &target(s.body.access),
                    &s.body.payload,
                    OUTPUT,
                    &mut gate,
                    &mut provider
                ),
                Err(GridError::TransportUnknown)
            ));
            let mut gate = Gate::new(&temp, 1, stage_scope(&a, &s), NOW);
            assert!(g
                .stage_local(
                    &a.request(),
                    &s,
                    DATA,
                    &target(s.body.access),
                    &s.body.payload,
                    OUTPUT,
                    &mut gate,
                    &mut provider
                )
                .is_err());
            assert_eq!(provider.stages, 1);
        }
        unknown(&mut g, &a);
    }
}

#[test]
fn outer_rollback_poison_prevents_overwrite_even_on_denial_or_omission() {
    for attempted in [false, true] {
        let (temp, _, _, mut g, a) = fixture();
        let t = ticket(&a, 1, DataAccess::Read, payload(14, INPUT));
        issue(&mut g, &temp, &a, &t);
        let path = temp.store().join("state.v1");
        let mut disk: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()[32..]).unwrap();
        // Validly checksummed incompatible snapshot; this fixture is not
        // independent anti-rollback evidence.
        disk["last_ms"] = (NOW + 1).into();
        let body = serde_json::to_vec(&disk).unwrap();
        let mut altered = Sha256::digest(&body).to_vec();
        altered.extend(body);
        let mut gate = Gate::new(&temp, 1, read_scope(&a, &t), NOW);
        gate.rollback = Some((path.clone(), altered.clone()));
        gate.omit = !attempted;
        gate.deny_after = true;
        let mut provider = Provider::default();
        let result = g.read_local(
            &a.request(),
            &t,
            DATA,
            &target(t.body.access),
            &t.body.payload,
            &mut gate,
            &mut provider,
        );
        if attempted {
            assert!(matches!(result, Err(GridError::TransportUnknown)));
        } else {
            assert!(matches!(result, Err(GridError::Corrupt)));
        }
        assert_eq!(provider.reads, usize::from(attempted));
        assert!(matches!(
            g.cancellation_requests(),
            Err(GridError::Poisoned)
        ));
        assert_eq!(std::fs::read(&path).unwrap(), altered);
    }
}

#[test]
fn transport_dispatch_cannot_enter_f2_and_local_dispatch_is_one_shot() {
    let temp = Temp::new();
    let registry = f2_registry(&temp);
    let clock = ManualClock::new();
    let mut g = Grid::create(&temp.store(), registry.clone(), clock.clone()).unwrap();
    let a = prepare(&temp, &registry, &mut g, false);
    let t = ticket(&a, 1, DataAccess::Read, payload(14, INPUT));
    let mut gate = Gate::new(&temp, 1, issue_scope(&a, &t), NOW);
    assert!(matches!(
        g.issue_local_ticket(
            &a.request(),
            &t,
            DATA,
            DataAccess::Read,
            &target(t.body.access),
            &t.body.payload,
            &mut gate
        ),
        Err(GridError::Unauthorized)
    ));
    assert!(g.dispatch_local_once(&a.task, &a.grant).is_err());
    let (temp, _, _, mut g, a) = fixture();
    let before = std::fs::read(temp.store().join("state.v1")).unwrap();
    assert!(g.dispatch_local_once(&a.task, &a.grant).is_err());
    let mut tr = support::Start::default();
    assert!(g.dispatch_once(&a.task, &a.grant, &mut tr).is_err());
    assert_eq!(tr.calls, 0);
    assert_eq!(
        std::fs::read(temp.store().join("state.v1")).unwrap(),
        before
    );
}

#[test]
fn ticket_and_runtime_deadlines_are_exclusive_even_with_fresh_authority() {
    for at in [NOW + 400, NOW + 500] {
        let (temp, _, clock, mut g, a) = fixture();
        let t = ticket(&a, 1, DataAccess::Read, payload(14, INPUT));
        issue(&mut g, &temp, &a, &t);
        clock.0.set(at);
        let mut gate = Gate::new(&temp, 1, read_scope(&a, &t), at);
        let mut provider = Provider::default();
        assert!(g
            .read_local(
                &a.request(),
                &t,
                DATA,
                &target(t.body.access),
                &t.body.payload,
                &mut gate,
                &mut provider
            )
            .is_err());
        assert_eq!(provider.reads, 0);
        assert!(g.dispatch_local_once(&a.task, &a.grant).is_err());
    }
}

struct ThreadClock;
impl Clock for ThreadClock {
    fn now_ms(&self) -> GridResult<u64> {
        Ok(NOW)
    }
    fn monotonic_ms(&self) -> GridResult<u64> {
        Ok(0)
    }
}

#[test]
fn simultaneous_local_starts_linearize_once_under_grid_mutex() {
    use std::sync::{Barrier, Mutex};
    let temp = Temp::new();
    let registry = f2_registry(&temp);
    let mut g = Grid::create(&temp.store(), registry.clone(), ThreadClock).unwrap();
    let a = prepare(&temp, &registry, &mut g, true);
    let t = ticket(&a, 1, DataAccess::Read, payload(14, INPUT));
    issue(&mut g, &temp, &a, &t);
    let bytes = read(&mut g, &temp, &a, &t, &mut Provider::default());
    g.record_barrier(&a.barrier, None).unwrap();
    let g = Mutex::new(g);
    let barrier = Barrier::new(2);
    let results = std::thread::scope(|s| {
        let contender = || {
            barrier.wait(); // outside the Grid/authority lock
            let mut grid = g.lock().unwrap();
            let mut starter = Starter::default();
            let result = start(&mut grid, &temp, &a, &t, &bytes, &mut starter);
            (result, starter.calls)
        };
        let first = s.spawn(contender);
        let second = s.spawn(contender);
        [first.join().unwrap(), second.join().unwrap()]
    });
    assert_eq!(results.iter().filter(|(r, _)| r.is_ok()).count(), 1);
    assert_eq!(
        results
            .iter()
            .filter(|(r, _)| matches!(r, Err(GridError::Replay)))
            .count(),
        1
    );
    assert_eq!(results.iter().map(|(_, n)| n).sum::<usize>(), 1);
    assert_eq!(
        g.lock()
            .unwrap()
            .entry(&a.task, &a.grant)
            .unwrap()
            .unwrap()
            .state,
        TaskState::Dispatched
    );
}

#[test]
fn cumulative_stage_quota_cannot_be_reset_by_new_ticket() {
    let (temp, _, _, mut g, a) = fixture();
    let read_ticket = ticket(&a, 1, DataAccess::Read, payload(14, INPUT));
    let mut provider = Provider::default();
    let mut starter = Starter::default();
    issue(&mut g, &temp, &a, &read_ticket);
    let bytes = read(&mut g, &temp, &a, &read_ticket, &mut provider);
    g.record_barrier(&a.barrier, None).unwrap();
    start(&mut g, &temp, &a, &read_ticket, &bytes, &mut starter).unwrap();
    let allowed = 64 / OUTPUT.len();
    for i in 0..=allowed {
        let t = ticket(
            &a,
            (i + 2) as u8,
            DataAccess::StageWrite,
            payload(15, OUTPUT),
        );
        issue(&mut g, &temp, &a, &t);
        let mut gate = Gate::new(&temp, 1, stage_scope(&a, &t), NOW);
        let result = g.stage_local(
            &a.request(),
            &t,
            DATA,
            &target(t.body.access),
            &t.body.payload,
            OUTPUT,
            &mut gate,
            &mut provider,
        );
        if i < allowed {
            result.unwrap();
        } else {
            assert!(matches!(result, Err(GridError::Limit)));
        }
    }
    assert_eq!(provider.stages, allowed);
}

#[test]
fn first_effect_read_is_independent_of_prior_acceptance_and_phase_never_rebound() {
    let (temp, _, _, mut g, a) = fixture();
    let pre = ticket(&a, 1, DataAccess::Read, payload(14, INPUT));
    issue(&mut g, &temp, &a, &pre);
    g.record_barrier(&a.barrier, None).unwrap();
    let mut provider = Provider::default();
    let mut gate = Gate::new(&temp, 1, read_scope(&a, &pre), NOW);
    assert!(g
        .read_local(
            &a.request(),
            &pre,
            DATA,
            &target(DataAccess::Read),
            &pre.body.payload,
            &mut gate,
            &mut provider
        )
        .is_err());
    assert_eq!(provider.reads, 0);
    let mut body = pre.body.clone();
    body.ticket = TicketId([2; 16]);
    body.phase = DataPhase::FirstEffectRead;
    body.start_evidence_digest = Some(digest(&a.barrier).unwrap());
    let first = sign_ticket(body);
    issue(&mut g, &temp, &a, &first);
    assert_eq!(read(&mut g, &temp, &a, &first, &mut provider), INPUT);
    let mut gate = Gate::new(&temp, 1, read_scope(&a, &first), NOW);
    gate.phase = DataPhase::Active;
    assert!(g
        .read_local(
            &a.request(),
            &first,
            DATA,
            &target(DataAccess::Read),
            &first.body.payload,
            &mut gate,
            &mut provider
        )
        .is_err());
    assert_eq!(provider.reads, 1);
}

#[test]
fn fresh_active_ticket_after_original_ttl_and_24h_with_or_without_cap() {
    for (cap, elapsed) in [
        (Some(2 * 60 * 60 * 1000), 301_000),
        (Some(48 * 60 * 60 * 1000), 86_400_000),
        (None, 86_400_000),
    ] {
        let temp = Temp::new();
        let mut registry = f2_registry_duration(&temp, cap);
        let clock = ManualClock::new();
        let mut grid = Grid::create(&temp.store(), registry.clone(), clock.clone()).unwrap();
        let a = prepare_duration(
            &temp,
            &mut grid,
            true,
            cap,
            ContinuationMode::OriginalProcessOnly,
            None,
        );
        grid.record_barrier(&a.barrier, None).unwrap();
        let mut first = ticket(&a, 10, DataAccess::Read, payload(14, INPUT)).body;
        first.phase = DataPhase::FirstEffectRead;
        first.start_evidence_digest = Some(digest(&a.barrier).unwrap());
        let first = sign_ticket(first);
        issue(&mut grid, &temp, &a, &first);
        let mut provider = Provider::default();
        assert_eq!(read(&mut grid, &temp, &a, &first, &mut provider), INPUT);
        clock.0.set(NOW + elapsed);
        clock.1.set(elapsed);
        // Independent fresh watermark; original owner, offer and role7 have expired.
        registry.revision += 1;
        registry.confirmed_through_ms = NOW + elapsed;
        refresh_registry(&mut registry);
        grid.replace_registry(registry).unwrap();
        assert!(grid.cancellation_requests().unwrap().is_empty());
        let mut body = first.body.clone();
        body.phase = DataPhase::Active;
        body.ticket = TicketId([11; 16]);
        body.context.validity = Validity {
            issued_ms: NOW + elapsed,
            expires_ms: NOW + elapsed + 400,
        };
        let active = sign_ticket(body);
        let mut gate = Gate::new(&temp, 2, issue_scope(&a, &active), NOW + elapsed);
        assert_eq!(
            grid.issue_local_ticket(
                &a.request(),
                &active,
                DATA,
                DataAccess::Read,
                &target(DataAccess::Read),
                &active.body.payload,
                &mut gate
            )
            .unwrap(),
            active
        );
        let mut gate = Gate::new(&temp, 2, read_scope(&a, &active), NOW + elapsed);
        provider.allow_late = true;
        assert_eq!(
            grid.read_local(
                &a.request(),
                &active,
                DATA,
                &target(DataAccess::Read),
                &active.body.payload,
                &mut gate,
                &mut provider
            )
            .unwrap(),
            INPUT
        );
        assert_eq!(provider.reads, 2);
        assert!(grid.dispatch_local_once(&a.task, &a.grant).is_err());
    }
}

#[test]
fn short_cap_crossed_monotonically_during_gate_denies_first_effect() {
    let temp = Temp::new();
    let registry = f2_registry_duration(&temp, Some(1));
    let clock = ManualClock::new();
    let mut g = Grid::create(&temp.store(), registry, clock.clone()).unwrap();
    let a = prepare_duration(
        &temp,
        &mut g,
        true,
        Some(1),
        ContinuationMode::OriginalProcessOnly,
        None,
    );
    g.record_barrier(&a.barrier, None).unwrap();
    let mut body = ticket(&a, 12, DataAccess::Read, payload(14, INPUT)).body;
    body.phase = DataPhase::FirstEffectRead;
    body.start_evidence_digest = Some(digest(&a.barrier).unwrap());
    body.context.validity.expires_ms = NOW + 1;
    let t = sign_ticket(body);
    issue(&mut g, &temp, &a, &t);
    let mut gate = Gate::new(&temp, 1, read_scope(&a, &t), NOW);
    gate.advance = Some((2, clock.clone(), NOW, 1));
    let mut provider = Provider::default();
    assert!(g
        .read_local(
            &a.request(),
            &t,
            DATA,
            &target(DataAccess::Read),
            &t.body.payload,
            &mut gate,
            &mut provider
        )
        .is_err());
    assert_eq!(provider.reads, 0);
    assert!(g.entry(&a.task, &a.grant).unwrap().is_some());
}

#[test]
fn publication_requires_exact_original_target_fresh_scope_and_separate_commit() {
    let temp = Temp::new();
    let registry = f2_registry(&temp);
    let clock = ManualClock::new();
    let mut g = Grid::create(&temp.store(), registry, clock.clone()).unwrap();
    let mut output = target(DataAccess::StageWrite);
    output.access = DataAccess::PublishResult;
    output.scope_descriptor = d(92);
    let a = prepare_duration(
        &temp,
        &mut g,
        true,
        Some(500),
        ContinuationMode::OriginalProcessOnly,
        Some(output.clone()),
    );
    let mut ctx = context("domain-a", Purpose::ResultPublication);
    ctx.audience = Audience::DataPlane;
    ctx.audience_id = DATA;
    ctx.key = DATA_KEY;
    ctx.validity = Validity {
        issued_ms: NOW,
        expires_ms: NOW + 400,
    };
    let body = ResultCommit {
        context: ctx,
        commit: TicketId([91; 16]),
        correlation: a.corr(),
        confirmation_digest: a.intent.confirmation_digest,
        intent_digest: digest(&a.intent).unwrap(),
        start_evidence_digest: digest(&a.barrier).unwrap(),
        target: digest(&output).unwrap(),
        payload: payload(15, OUTPUT),
        staged_digest: d(93),
    };
    let commit = SignedResultCommit {
        signature: loxi_core::Signature(List(
            key(44).sign(&encode(&body).unwrap()).to_bytes().to_vec(),
        )),
        body,
    };
    let mut provider = Provider::default();
    let make_gate = |temp: &Temp| {
        Gate::new(
            temp,
            1,
            scope(
                &a,
                EffectAction::Publish(commit.body.clone(), digest(&commit).unwrap()),
            ),
            NOW,
        )
    };
    let mut gate = make_gate(&temp);
    assert!(g
        .publish_local(
            &a.request(),
            &commit,
            DATA,
            &output,
            &mut gate,
            &mut provider
        )
        .is_err());
    g.record_barrier(&a.barrier, None).unwrap();
    let mut gate = make_gate(&temp);
    gate.phase = DataPhase::FirstEffectRead;
    assert!(g
        .publish_local(
            &a.request(),
            &commit,
            DATA,
            &output,
            &mut gate,
            &mut provider
        )
        .is_err());
    let mut first = ticket(&a, 13, DataAccess::Read, payload(14, INPUT)).body;
    first.phase = DataPhase::FirstEffectRead;
    first.start_evidence_digest = Some(digest(&a.barrier).unwrap());
    let first = sign_ticket(first);
    issue(&mut g, &temp, &a, &first);
    read(&mut g, &temp, &a, &first, &mut provider);
    let stage = ticket(&a, 14, DataAccess::StageWrite, payload(15, OUTPUT));
    issue(&mut g, &temp, &a, &stage);
    let mut gate = Gate::new(&temp, 1, stage_scope(&a, &stage), NOW);
    g.stage_local(
        &a.request(),
        &stage,
        DATA,
        &target(DataAccess::StageWrite),
        &stage.body.payload,
        OUTPUT,
        &mut gate,
        &mut provider,
    )
    .unwrap();
    let mut gate = make_gate(&temp);
    assert!(g
        .publish_local(
            &a.request(),
            &commit,
            DATA,
            &target(DataAccess::StageWrite),
            &mut gate,
            &mut provider
        )
        .is_err());
    let mut gate = make_gate(&temp);
    g.publish_local(
        &a.request(),
        &commit,
        DATA,
        &output,
        &mut gate,
        &mut provider,
    )
    .unwrap();
    let mut gate = make_gate(&temp);
    assert!(g
        .publish_local(
            &a.request(),
            &commit,
            DATA,
            &output,
            &mut gate,
            &mut provider
        )
        .is_err());
    assert_eq!(provider.publications, 1);
    assert!(g.entry(&a.task, &a.grant).unwrap().is_some());
}

struct RevocationEvidence(AtomicU8);
impl RegistryEvidence for RevocationEvidence {
    fn invocation_revocation(
        &self,
        _: &InvocationRecords<'_>,
        _: u64,
        _: u64,
        _: u64,
    ) -> GridResult<InvocationRevocation> {
        match self.0.load(std::sync::atomic::Ordering::SeqCst) {
            0 => Ok(InvocationRevocation::Clear),
            1 => Ok(InvocationRevocation::ExplicitlyRevoked),
            _ => Err(GridError::Unauthorized),
        }
    }
    fn snapshot(
        &self,
        i: &ResourceInventory,
        r: &SignedControl,
        s: &NodeSnapshot,
        now: u64,
    ) -> GridResult<()> {
        support::Evidence.snapshot(i, r, s, now)
    }
    fn execution(
        &self,
        p: &RegisteredProfile,
        i: &ResourceInventory,
        s: &NodeSnapshot,
        e: &ExecutorDescriptor,
        x: &AuthorizedExecution,
        provider: &ProviderPolicy,
        t: &TaskRequest,
        now: u64,
    ) -> GridResult<()> {
        support::Evidence.execution(p, i, s, e, x, provider, t, now)
    }
}

#[test]
fn explicit_revocation_and_authority_loss_distinguish_continuation_without_release() {
    for (mode, status, stop) in [
        (ContinuationMode::OriginalProcessOnly, 2, false),
        (ContinuationMode::StopOnAuthorityLoss, 2, true),
        (ContinuationMode::OriginalProcessOnly, 1, true),
        (ContinuationMode::StopOnAuthorityLoss, 1, true),
    ] {
        let temp = Temp::new();
        let mut registry = f2_registry_duration(&temp, None);
        let evidence = Arc::new(RevocationEvidence(AtomicU8::new(0)));
        registry.evidence = evidence.clone();
        let clock = ManualClock::new();
        let mut g = Grid::create(&temp.store(), registry, clock).unwrap();
        let a = prepare_duration(&temp, &mut g, true, None, mode, None);
        g.record_barrier(&a.barrier, None).unwrap();
        let mut first = ticket(&a, 21, DataAccess::Read, payload(14, INPUT)).body;
        first.phase = DataPhase::FirstEffectRead;
        first.start_evidence_digest = Some(digest(&a.barrier).unwrap());
        let first = sign_ticket(first);
        issue(&mut g, &temp, &a, &first);
        read(&mut g, &temp, &a, &first, &mut Provider::default());
        evidence
            .0
            .store(status, std::sync::atomic::Ordering::SeqCst);
        g.watchdog().unwrap();
        assert_eq!(g.cancellation_requests().unwrap().contains(&a.corr()), stop);
        assert_eq!(
            g.entry(&a.task, &a.grant).unwrap().unwrap().state,
            TaskState::Unknown
        );
        let mut body = first.body.clone();
        body.phase = DataPhase::Active;
        body.ticket = TicketId([22; 16]);
        let active = sign_ticket(body);
        let mut gate = Gate::new(&temp, 1, issue_scope(&a, &active), NOW);
        assert!(g
            .issue_local_ticket(
                &a.request(),
                &active,
                DATA,
                DataAccess::Read,
                &target(DataAccess::Read),
                &active.body.payload,
                &mut gate
            )
            .is_err());
    }
}

struct CancelGate {
    allow: bool,
    calls: usize,
    corr: LeaseCorrelation,
}
impl ProviderCancelAccess for CancelGate {
    fn revalidate(
        &mut self,
        original: &InvocationRecords<'_>,
        p: &ProviderPolicy,
        c: &CancelCommand,
        _: &ReadCheckpoint,
    ) -> GridResult<ReadTime> {
        self.calls += 1;
        if !self.allow || c.correlation != self.corr || p.host != original.hold.placement.host {
            return Err(GridError::Unauthorized);
        }
        Ok(ReadTime {
            observed_ms: NOW,
            expires_ms: NOW + 50,
        })
    }
}
impl ProviderCancelAuthority for CancelGate {
    fn with_cancel(
        &mut self,
        _: &InvocationRecords<'_>,
        _: &ProviderPolicy,
        _: &CancelCommand,
        operation: impl FnOnce(&mut dyn ProviderCancelAccess) -> GridResult<()>,
    ) -> GridResult<()> {
        operation(self)
    }
}

#[test]
fn provider_admin_uses_same_role8_under_fresh_exact_delegation() {
    let (_temp, _registry, _clock, mut g, a) = fixture();
    let corr = a.corr();
    let mut gate = CancelGate {
        allow: false,
        calls: 0,
        corr: corr.clone(),
    };
    assert!(g.cancel_provider(&corr, &mut gate).is_err());
    assert!(g.cancellation_requests().unwrap().is_empty());
    gate.allow = true;
    let signed = g.cancel_provider(&corr, &mut gate).unwrap();
    let ControlBody::CancelCommand(body) = signed.message.body else {
        panic!()
    };
    assert_eq!(body.correlation, corr);
    assert_eq!(gate.calls, 4);
    assert_eq!(g.cancellation_requests().unwrap(), vec![corr]);
}

#[test]
fn lost_barrier_ack_requires_exact_history_and_fresh_some_before_never_effected_release() {
    let (temp, mut registry, clock, mut g, a) = fixture();
    clock.0.set(NOW + 1000);
    clock.1.set(1000);
    let at = NOW + 1000;
    let custody = support::Custody {
        dir: temp.custody(),
        mode: AtomicU8::new(0),
    };
    let secret = custody.secret(&a.hold);
    let unknown = support::recovery(
        &a.hold,
        at,
        Some(a.intent.confirmation_digest),
        Some(digest(&a.intent).unwrap()),
    );
    let proof = ReleaseProof::NeverDispatched(support::control(
        ControlBody::NoDispatchProof(NoDispatchProof {
            correlation: a.corr(),
            confirmation_digest: Some(a.intent.confirmation_digest),
            rejection_digest: None,
            intent_digest: Some(digest(&a.intent).unwrap()),
            start_evidence_digest: Some(digest(&a.barrier).unwrap()),
            evidence: EvidenceKind::NeverEffected,
            evidence_digest: d(94),
            stopped_custody_rev: 4,
            stopped_ms: at,
        }),
        a.hold.placement.host,
        at,
        at + 400,
    ));
    assert!(g.settle(proof.clone(), Some((&unknown, &secret))).is_err());
    // The original role14 has expired. Its exact wrapper may be recovered,
    // but only with fresh authorized status and the original preimage.
    assert!(g.record_barrier(&a.barrier, None).is_err());
    g.record_barrier(&a.barrier, Some((&unknown, &secret)))
        .unwrap();
    assert!(g.settle(proof.clone(), Some((&unknown, &secret))).is_err());
    let mut known = unknown.body.clone();
    known.start_evidence_digest = Some(digest(&a.barrier).unwrap());
    let known = SignedRecoveryBinding {
        signature: sign(&known),
        body: known,
    };
    let signed = g.settle(proof.clone(), Some((&known, &secret))).unwrap();
    let ControlBody::SettlementReceipt(receipt) = &signed.message.body else {
        panic!()
    };
    assert_eq!(
        receipt.start_evidence_digest,
        Some(digest(&a.barrier).unwrap())
    );
    assert_eq!(receipt.proof_digest, proof.proof_digest().unwrap());
    drop(g);
    registry.revision += 1;
    registry.confirmed_through_ms = NOW + 11_000;
    refresh_registry(&mut registry);
    clock.0.set(NOW + 11_000);
    clock.1.set(11_000);
    let mut g = reopen(&temp.store(), registry, clock, NOW + 11_000).unwrap();
    let mut gate = ReadGate::new(
        &temp.store(),
        2,
        ReadScope::WorkerSettlement(a.corr()),
        NOW + 11_000,
    );
    let original = g
        .read_worker_settlement(&a.corr(), &mut gate)
        .unwrap()
        .unwrap();
    assert_eq!(original.proof, proof);
    assert_eq!(original.receipt, signed);
}
