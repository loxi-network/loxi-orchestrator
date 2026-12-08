//! Synthetic authority and local nonblocking effect fixtures only.
use super::*;

const DATA: ServiceId = ServiceId([44; 16]);
const DATA_ISSUER: AuthorityId = AuthorityId([2; 16]);
const DATA_KEY: KeyId = KeyId([3; 16]);
const INPUT: &[u8] = b"payload";
const OUTPUT: &[u8] = b"output";

fn f2_registry() -> Registry {
    let mut r = registry();
    r.keys.insert(
        (DATA_ISSUER, DATA_KEY),
        PublicKey::Ed25519(key(44).verifying_key()),
    );
    for policy in r.policies.values_mut() {
        policy.keys.0.push(KeyScope {
            issuer: DATA_ISSUER,
            key: DATA_KEY,
            algorithm: SignatureAlgorithm::Ed25519,
            audience: Audience::DataPlane,
            audience_id: DATA,
            purpose: Purpose::DataAccess,
        });
    }
    r
}
fn payload(id: u8, bytes: &[u8]) -> PayloadRef {
    PayloadRef {
        id: d(id),
        content: Digest(Sha256::digest(bytes).into()),
        schema: q("domain-a", "input"),
        bytes: bytes.len() as u64,
    }
}
struct F2Assignment {
    handle: SessionHandle,
    task: TaskRequest,
    grant: SignedOwnerGrant,
    admission: SignedAdmission,
    hold: Hold,
    intent: DispatchIntent,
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
    let registry = f2_registry();
    let clock = ManualClock::new();
    let mut grid = create(&temp.store(), &registry, &clock);
    let a = prepare(&temp, &registry, &mut grid, true);
    (temp, registry, clock, grid, a)
}
fn prepare<C: Clock>(
    temp: &Temp,
    registry: &Registry,
    grid: &mut Grid<C>,
    local: bool,
) -> F2Assignment {
    let challenge = grid.challenge(worker_id(8)).unwrap();
    let announcement = announce(&registry.workers[&worker_id(8)], 8, 40, false, true);
    let signature = key(8)
        .sign(&registration_message(&challenge, &announcement).unwrap())
        .to_bytes();
    let handle = grid.register(&challenge, announcement, &signature).unwrap();
    let mut task = task("domain-a", 1);
    task.requirement.inputs.0[0] = payload(14, INPUT);
    let grant = signed_grant(&task, 1);
    let admission = signed_admission(
        grid.propose(&task, &grant, context("domain-a", Purpose::Admission))
            .unwrap(),
    );
    let hold = held(grid.admit(&task, &grant, &admission).unwrap());
    if local {
        grid.dispatch_local_once(&task, &grant).unwrap();
    } else {
        let mut transport = SimTransport::default();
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
    let intent = grid
        .observe_held(&handle, &correlation, &mut observation)
        .unwrap()
        .intent;
    F2Assignment {
        handle,
        task,
        grant,
        admission,
        hold,
        intent,
    }
}
fn sign_ticket(body: DataTicket) -> SignedDataTicket {
    let signature = loxi_core::Signature(List(
        key(44).sign(&encode(&body).unwrap()).to_bytes().to_vec(),
    ));
    SignedDataTicket { body, signature }
}
fn ticket(a: &F2Assignment, id: u8, access: DataAccess, payload: PayloadRef) -> SignedDataTicket {
    let mut context = context("domain-a", Purpose::DataAccess);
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
        key: a.task.key.clone(),
        grant: a.grant.body.grant,
        admission_digest: digest(&a.admission.body).unwrap(),
        lease: a.hold.lease,
        worker: a.hold.worker,
        epoch: a.hold.epoch,
        report: a.hold.report,
        connection: a.hold.connection,
        profile: a.admission.body.profile.clone(),
        resources_digest: digest(&a.hold.resources).unwrap(),
        fence: a.hold.fence,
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
        Self {
            scope,
            checkpoint,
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
        checkpoint: &ReadCheckpoint,
    ) -> GridResult<ReadTime> {
        self.calls += 1;
        if scope != &self.scope
            || checkpoint != &self.checkpoint
            || self.deny_at == Some(self.calls)
        {
            return Err(GridError::Unauthorized);
        }
        if let Some((at, clock, utc, mono)) = &self.advance {
            if *at == self.calls {
                clock.set(*utc);
                clock.mono.set(*mono);
            }
        }
        Ok(self.sample)
    }
}
impl EffectAuthority for Gate {
    fn with_effect(
        &mut self,
        scope: &EffectScope,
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
}
impl LocalDataProvider for Provider {
    fn read(&mut self, effect: LocalDataEffect<'_>, max_bytes: usize) -> GridResult<Vec<u8>> {
        self.reads += 1;
        assert_eq!(effect.correlation.worker, worker_id(8));
        assert_eq!(*effect.payload, payload(14, INPUT));
        assert_eq!(max_bytes, INPUT.len());
        assert!(effect.deadline_ms <= NOW + 400);
        assert!(effect.monotonic_deadline_ms <= 500);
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
        assert_eq!(effect.correlation.worker, worker_id(8));
        assert_eq!(*effect.payload, payload(15, OUTPUT));
        assert_eq!(bytes, OUTPUT);
        if self.fail_stage {
            return Err(GridError::TransportUnknown);
        }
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
        assert_eq!(effect.correlation.worker, worker_id(8));
        assert_eq!(effect.inputs, &[INPUT]);
        assert_eq!(effect.runtime_deadline_ms, NOW + 500);
        assert_eq!(effect.runtime_monotonic_deadline_ms, 500);
        assert!(effect.deadline_ms <= effect.runtime_deadline_ms);
        assert!(effect.monotonic_deadline_ms <= effect.runtime_monotonic_deadline_ms);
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
        &[LocalInput { ticket, bytes }],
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
    let before = std::fs::read(temp.store().join("state.v1")).unwrap();
    let mut gate = Gate::new(&temp, 1, read_scope(&a, &read_ticket), NOW);
    assert!(g
        .read_local(
            &a.request(),
            &read_ticket,
            DATA,
            &read_ticket.body.payload,
            &mut gate,
            &mut provider
        )
        .is_err());
    assert_eq!(provider.reads, 0);
    issue(&mut g, &temp, &a, &read_ticket);
    issue(&mut g, &temp, &a, &stage_ticket);
    let mut gate = Gate::new(&temp, 1, issue_scope(&a, &read_ticket), NOW);
    assert!(matches!(
        g.issue_local_ticket(
            &a.request(),
            &read_ticket,
            DATA,
            DataAccess::Read,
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
            &read_ticket.body.payload,
            &mut gate,
            &mut provider
        ),
        Err(GridError::Replay)
    ));
    assert!(start(&mut g, &temp, &a, &read_ticket, b"changed", &mut starter).is_err());
    start(&mut g, &temp, &a, &read_ticket, &bytes, &mut starter).unwrap();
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
    assert!(g.catalogue(&a.task, &a.grant).unwrap().is_empty());
}

#[test]
fn wrong_signature_rights_audience_ref_fence_session_and_nonce_rejected() {
    let (temp, registry, _, mut g, a) = fixture();
    let good = ticket(&a, 1, DataAccess::Read, payload(14, INPUT));
    let mut invalid = good.clone();
    invalid.signature = loxi_core::Signature(List(vec![0; 64]));
    let mut cases = vec![invalid];
    for mutation in 0..7 {
        let mut body = good.body.clone();
        match mutation {
            0 => body.context.audience_id = ServiceId([45; 16]),
            1 => body.access = DataAccess::StageWrite,
            2 => body.payload.id = d(99),
            3 => body.fence += 1,
            4 => body.report = ReportId([99; 16]),
            5 => body.context.validity.expires_ms = NOW + 501,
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
                &good.body.payload,
                &mut gate
            )
            .is_err());
    }
    let wrong_handle = register(&mut g, &registry.workers[&worker_id(9)], 9, 41, false, true);
    let mut req = a.request();
    req.handle = &wrong_handle;
    let mut gate = Gate::new(&temp, 1, issue_scope(&a, &good), NOW);
    assert!(g
        .issue_local_ticket(
            &req,
            &good,
            DATA,
            DataAccess::Read,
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
            &good.body.payload,
            &mut gate
        )
        .is_err());
    issue(&mut g, &temp, &a, &good);
    let conflicting = ticket(&a, 1, DataAccess::StageWrite, payload(15, OUTPUT));
    let mut gate = Gate::new(&temp, 1, issue_scope(&a, &conflicting), NOW);
    assert!(matches!(
        g.issue_local_ticket(
            &a.request(),
            &conflicting,
            DATA,
            DataAccess::StageWrite,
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
            0 => g.cancel(&a.task, &a.grant).unwrap(),
            1 => {
                registry.revision = 2;
                registry.owners.clear();
                g.replace_registry(registry.clone()).unwrap();
            }
            2 => {
                let ack = ack_for(&a.hold);
                let (ws, ss) = ack_signatures(8, &ack);
                g.ack(&a.handle, &ack, &ws, &ss).unwrap();
            }
            _ => {
                drop(g);
                registry.revision = 2;
                registry.confirmed_through_ms = NOW + 10_000;
                clock.set(NOW + 10_000);
                g = reopen(&temp.store(), registry.clone(), clock.clone(), NOW + 10_000).unwrap();
            }
        }
        let rev = registry.revision;
        let now = clock.wall.get();
        let mut gate = Gate::new(&temp, rev, read_scope(&a, &next), now);
        assert!(g
            .read_local(
                &a.request(),
                &next,
                DATA,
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
                &t.body.payload,
                &mut gate,
                &mut provider
            ),
            Err(GridError::TransportUnknown)
        ));
        unknown(&mut g, &a);
        let mut gate = Gate::new(&temp, 1, read_scope(&a, &t), clock.wall.get());
        assert!(g
            .read_local(
                &a.request(),
                &t,
                DATA,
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
fn legacy_dispatch_cannot_enter_f2_and_local_dispatch_is_one_shot() {
    let temp = Temp::new();
    let registry = f2_registry();
    let clock = ManualClock::new();
    let mut g = create(&temp.store(), &registry, &clock);
    let a = prepare(&temp, &registry, &mut g, false);
    let t = ticket(&a, 1, DataAccess::Read, payload(14, INPUT));
    let mut gate = Gate::new(&temp, 1, issue_scope(&a, &t), NOW);
    assert!(matches!(
        g.issue_local_ticket(
            &a.request(),
            &t,
            DATA,
            DataAccess::Read,
            &t.body.payload,
            &mut gate
        ),
        Err(GridError::Unauthorized)
    ));
    assert!(g.dispatch_local_once(&a.task, &a.grant).is_err());
    let (temp, _, _, mut g, a) = fixture();
    let before = std::fs::read(temp.store().join("state.v1")).unwrap();
    assert!(g.dispatch_local_once(&a.task, &a.grant).is_err());
    let mut tr = SimTransport::default();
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
        clock.set(at);
        let mut gate = Gate::new(&temp, 1, read_scope(&a, &t), at);
        let mut provider = Provider::default();
        assert!(g
            .read_local(
                &a.request(),
                &t,
                DATA,
                &t.body.payload,
                &mut gate,
                &mut provider
            )
            .is_err());
        assert_eq!(provider.reads, 0);
        assert!(g.catalogue(&a.task, &a.grant).unwrap().is_empty());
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
    let registry = f2_registry();
    let mut g = Grid::create(&temp.store(), registry.clone(), ThreadClock).unwrap();
    let a = prepare(&temp, &registry, &mut g, true);
    let t = ticket(&a, 1, DataAccess::Read, payload(14, INPUT));
    issue(&mut g, &temp, &a, &t);
    let bytes = read(&mut g, &temp, &a, &t, &mut Provider::default());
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
