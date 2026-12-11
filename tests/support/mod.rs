//! Synthetic contract integration fixtures. No production evidence or Node process.
use ed25519_dalek::{Signer, SigningKey};
use loxi_core::*;
use loxi_orchestrator::{Error, Result, *};
use sha2::{Digest as _, Sha256};
use std::{
    cell::Cell,
    collections::{BTreeMap, BTreeSet},
    io::Write,
    path::PathBuf,
    rc::Rc,
    sync::{
        atomic::{AtomicU8, Ordering},
        Arc,
    },
};
pub const NOW: u64 = 10_000;
pub const GRID: ServiceId = ServiceId([21; 16]);
pub const WORKER: WorkerId = WorkerId([8; 16]);
// Structural setup based on the pinned Core fixture 43848642, adapted only in tests.
pub fn n(s: &str) -> Name {
    Name::new(s).unwrap()
}
pub fn q(domain: &str, name: &str) -> QualifiedId {
    QualifiedId {
        domain: n(domain),
        name: n(name),
        version: 1,
    }
}
pub fn d(byte: u8) -> Digest {
    Digest([byte; 32])
}
pub fn window() -> Validity {
    Validity {
        issued_ms: 9000,
        expires_ms: 30_000,
    }
}
pub fn context(domain: &str, purpose: Purpose, audience: Audience) -> CredentialContext {
    CredentialContext {
        domain: n(domain),
        issuer: AuthorityId([1; 16]),
        key: KeyId([2; 16]),
        algorithm: SignatureAlgorithm::Ed25519,
        audience,
        audience_id: ServiceId([if audience == Audience::Grid { 21 } else { 22 }; 16]),
        purpose,
        policy_generation: 1,
        validity: window(),
    }
}
pub fn bounds() -> ResourceBounds {
    ResourceBounds {
        axes: List(vec![
            AxisBounds {
                kind: ResourceKind::Cpu,
                unit: Unit::Millicores,
                min: 500,
                max: 2000,
            },
            AxisBounds {
                kind: ResourceKind::Ram,
                unit: Unit::Bytes,
                min: 1024,
                max: 8192,
            },
        ]),
    }
}
pub fn observed(value: u64) -> ObservationValue {
    ObservationValue {
        state: BudgetState::Known,
        reason: BudgetUnknownReason::Known,
        quantity: value,
        provenance: Some(d(60)),
    }
}
pub fn unknown(reason: BudgetUnknownReason) -> ObservationValue {
    ObservationValue {
        state: BudgetState::Unknown,
        reason,
        quantity: 0,
        provenance: None,
    }
}
#[derive(Clone)]
pub struct Fixture {
    pub profile: ProfileIdentity,
    pub manifest: Manifest,
    pub task: TaskRequest,
    pub inventory: ResourceInventory,
    pub policy: DomainPolicy,
    pub provider_policy: ProviderPolicy,
    pub snapshot: NodeSnapshot,
    pub executor: ExecutorDescriptor,
    pub provision: ProvisionPlan,
    pub authorization: ExecutionAuthorization,
    pub claim: ResourceClaim,
    pub read_target: DataTarget,
    pub stage_target: DataTarget,
}
pub fn duration_acceptance() -> DurationAcceptance {
    DurationAcceptance {
        max_execution_ms: None,
        allow_unbounded: true,
        max_estimate_ms: None,
        allow_unknown_estimate: true,
    }
}
pub fn fixture(domain: &str, op: &str) -> Fixture {
    fixture_for(domain, op, 8, 3, 27)
}
pub fn fixture_for(domain: &str, op: &str, worker_id: u8, host_id: u8, executor: u8) -> Fixture {
    fixture_for_duration(domain, op, worker_id, host_id, executor, Some(2000))
}
pub fn fixture_for_duration(
    domain: &str,
    op: &str,
    worker_id: u8,
    host_id: u8,
    executor: u8,
    cap: Option<u64>,
) -> Fixture {
    let operation = q(domain, op);
    let host = HostId([host_id; 16]);
    let pool = PoolId([4; 16]);
    let worker = WorkerId([worker_id; 16]);
    let grid = ServiceId([21; 16]);
    let executor_id = ExecutorId([executor; 16]);
    let epoch = EpochId([9; 16]);
    let report_id = ReportId([10; 16]);
    let connection = ConnectionId([19; 16]);
    let topology = ResourceTopology {
        host,
        generation: 1,
        pools: List(vec![PoolDescriptor {
            pool,
            mode: PoolMode::Quota,
            axes: List(vec![ResourceKind::Cpu, ResourceKind::Ram]),
        }]),
        aliases: List(vec![
            AliasDescriptor {
                alias: ResourceId([5; 16]),
                logical_kind: ResourceKind::Cpu,
                pool,
                physical_kind: ResourceKind::Cpu,
            },
            AliasDescriptor {
                alias: ResourceId([6; 16]),
                logical_kind: ResourceKind::Ram,
                pool,
                physical_kind: ResourceKind::Ram,
            },
            AliasDescriptor {
                alias: ResourceId([7; 16]),
                logical_kind: ResourceKind::Cpu,
                pool,
                physical_kind: ResourceKind::Cpu,
            },
        ]),
    };
    let topology_digest = digest(&topology).unwrap();
    let budget = ResourceBudget {
        host,
        topology_digest,
        rows: List(vec![BudgetRow {
            pool,
            axes: List(vec![
                AxisBudget {
                    kind: ResourceKind::Cpu,
                    state: BudgetState::Known,
                    reason: BudgetUnknownReason::Known,
                    value: 4000,
                },
                AxisBudget {
                    kind: ResourceKind::Ram,
                    state: BudgetState::Known,
                    reason: BudgetUnknownReason::Known,
                    value: 16384,
                },
            ]),
        }]),
    };
    let claim = ResourceClaim {
        host,
        topology_digest,
        pools: List(vec![PoolCharge {
            pool,
            axes: List(vec![
                ResourceAmount {
                    kind: ResourceKind::Cpu,
                    unit: Unit::Millicores,
                    amount: 1000,
                },
                ResourceAmount {
                    kind: ResourceKind::Ram,
                    unit: Unit::Bytes,
                    amount: 4096,
                },
            ]),
        }]),
    };
    let grid_charges = ResourceLedgerView {
        host,
        topology_digest,
        charges: List(vec![]),
    };
    let evidence = List(vec![PoolEvidence {
        pool,
        axes: List(
            [(ResourceKind::Cpu, 4000), (ResourceKind::Ram, 16384)]
                .into_iter()
                .map(|(kind, value)| AxisEvidence {
                    kind,
                    physical: observed(value),
                    observed: unknown(BudgetUnknownReason::NotMeasured),
                    authorized: observed(value),
                    enforceable: observed(value),
                    safe_envelope: observed(value),
                })
                .collect(),
        ),
    }]);
    let mut snapshot = NodeSnapshot {
        host,
        worker,
        grid,
        authority_epoch: 1,
        epoch,
        report: report_id,
        connection,
        seq: 1,
        custody_rev: 1,
        topology_digest,
        node_policy_rev: 1,
        node_policy_digest: d(33),
        started_ms: 9000,
        finished_ms: 9100,
        expires_ms: 14000,
        remaining_local_ttl_ms: 4900,
        remaining: remaining(&topology, &budget, &grid_charges).unwrap().pools,
        budget,
        evidence,
        charges: grid_charges.clone(),
        charges_digest: digest(&grid_charges).unwrap(),
        states: List(vec![]),
    };
    let inventory = ResourceInventory {
        issuer: AuthorityId([25; 16]),
        worker,
        host,
        generation: 1,
        validity: window(),
        topology,
    };
    let input = SchemaSpec {
        schema: q(domain, "input"),
        definition: d(13),
        max_bytes: 128,
    };
    let output = SchemaSpec {
        schema: q(domain, "output"),
        definition: d(14),
        max_bytes: 128,
    };
    let read_target = DataTarget {
        service: ServiceId([22; 16]),
        access: DataAccess::Read,
        schema: input.schema.clone(),
        schema_digest: input.definition,
        scope_descriptor: d(54),
    };
    let stage_target = DataTarget {
        service: ServiceId([22; 16]),
        access: DataAccess::StageWrite,
        schema: output.schema.clone(),
        schema_digest: output.definition,
        scope_descriptor: d(55),
    };
    let permissions = List(vec![
        Permission {
            kind: PermissionKind::DataRead,
            target: digest(&read_target).unwrap(),
            limit: 64,
        },
        Permission {
            kind: PermissionKind::DataStage,
            target: digest(&stage_target).unwrap(),
            limit: 64,
        },
    ]);
    let guarantees = List(
        [
            GuaranteeKind::CpuLimit,
            GuaranteeKind::MemoryLimit,
            GuaranteeKind::FsBoundary,
            GuaranteeKind::NetworkBoundary,
            GuaranteeKind::TimeLimit,
            GuaranteeKind::DescendantBoundary,
            GuaranteeKind::OriginalStop,
        ]
        .into_iter()
        .enumerate()
        .filter(|(_, kind)| *kind != GuaranteeKind::TimeLimit || cap.is_some())
        .map(|(i, kind)| GuaranteeRef {
            kind,
            scheme: d(80 + i as u8),
        })
        .collect(),
    );
    let runtime = RuntimeSpec {
        runtime: q("runtime", "test"),
        binary: d(40),
        descriptor: d(41),
        platform: n("test"),
        arch: n("test"),
        abi: q("runtime", "abi"),
        format: n("test"),
    };
    let manifest = Manifest {
        module: q(domain, "module"),
        operation: operation.clone(),
        schema: q(domain, "profile"),
        main: ArtifactSpec {
            kind: ArtifactKind::Module,
            content: d(11),
            bytes: 10,
            descriptor: d(12),
            identity: q(domain, "artifact"),
            provenance: d(39),
        },
        entrypoint: n("run"),
        dependencies: List(vec![Dependency {
            artifact: ArtifactSpec {
                kind: ArtifactKind::Data,
                content: d(42),
                bytes: 4,
                descriptor: d(43),
                identity: q(domain, "dependency"),
                provenance: d(44),
            },
            children: List(vec![]),
        }]),
        root_children: List(vec![0]),
        runtime: runtime.clone(),
        inputs: List(vec![input.clone()]),
        parameters: None,
        output: output.clone(),
        bounds: bounds(),
        permissions: permissions.clone(),
        guarantees,
        verification_method: q(domain, "verify"),
        verification_descriptor: d(45),
    };
    let profile = ProfileIdentity {
        schema: manifest.schema.clone(),
        artifact: manifest.main.content,
        descriptor: manifest.main.descriptor,
        capabilities: List(vec![operation.clone()]),
        operation: operation.clone(),
        manifest_digest: digest(&manifest).unwrap(),
        runtime: runtime.clone(),
        bounds: bounds(),
        permissions: permissions.clone(),
        guarantees: manifest.guarantees.clone(),
    };
    let profile_ref = profile.reference().unwrap();
    let provider_policy = ProviderPolicy {
        host,
        provider_authority: AuthorityId([25; 16]),
        generation: 1,
        base_policy_digest: d(33),
        rules: List(vec![ProviderRule {
            operation: operation.clone(),
            module: manifest.module.clone(),
            profile: profile_ref.clone(),
            executor: executor_id,
            bounds: bounds(),
            permissions: permissions.clone(),
            required_guarantees: List(vec![]),
            duration: duration_acceptance(),
            continuation: List(vec![
                ContinuationMode::OriginalProcessOnly,
                ContinuationMode::StopOnAuthorityLoss,
            ]),
        }]),
    };
    snapshot.node_policy_digest = digest(&provider_policy).unwrap();
    let executor = ExecutorDescriptor {
        host,
        executor: executor_id,
        registration_rev: 1,
        runtime,
        limits: bounds(),
        permissions,
        guarantees: List(
            profile
                .guarantees
                .0
                .iter()
                .map(|g| GuaranteeEvidence {
                    kind: g.kind,
                    scheme: g.scheme,
                    evidence: d(61),
                    validity: window(),
                })
                .collect(),
        ),
        source_kinds: List(vec![SourceKind::Cached, SourceKind::LocalPackage]),
        policy_digest: snapshot.node_policy_digest,
        validity: window(),
    };
    let provision = ProvisionPlan {
        host,
        executor: executor_id,
        descriptor_digest: digest(&executor).unwrap(),
        profile: profile_ref.clone(),
        manifest_digest: digest(&manifest).unwrap(),
        items: List(vec![
            ProvisionItem {
                artifact: manifest.main.content,
                source_kind: SourceKind::LocalPackage,
                source_descriptor: d(50),
                consent: GrantId([15; 16]),
            },
            ProvisionItem {
                artifact: manifest.dependencies.0[0].artifact.content,
                source_kind: SourceKind::LocalPackage,
                source_descriptor: d(51),
                consent: GrantId([16; 16]),
            },
        ]),
        validity: window(),
    };
    let task = TaskRequest {
        key: IdempotencyKey {
            domain: n(domain),
            owner: Owner {
                authority: AuthorityId([1; 16]),
                kind: OwnerKind::Client,
                subject: OwnerId([6; 16]),
            },
            request: RequestId([7; 16]),
        },
        requirement: Requirement {
            operation: operation.clone(),
            profile: profile_ref.clone(),
            required: List(vec![operation.clone()]),
            resources: bounds(),
            inputs: List(vec![PayloadRef {
                id: d(16),
                content: d(17),
                schema: input.schema.clone(),
                schema_digest: input.definition,
                bytes: 7,
            }]),
            parameters: None,
            result_target: None,
            start_window: window(),
            policy: ExecutionPolicy {
                retry: RetryPolicy::Never,
                payment: PaymentPolicy::FreeOnly,
                duration: DurationTerms {
                    estimate_ms: Some(1800),
                    max_execution_ms: cap,
                },
                continuation: ContinuationMode::OriginalProcessOnly,
            },
        },
    };
    let policy = DomainPolicy {
        domain: n(domain),
        authority: task.key.owner.authority,
        generation: 1,
        operations: List(vec![operation.clone()]),
        profile_schemas: List(vec![profile.schema.clone()]),
        profiles: List(vec![profile_ref.identity]),
        capabilities: List(vec![operation.clone()]),
        payload_schemas: List(vec![input.schema, output.schema]),
        keys: List(
            [
                (Purpose::OwnerGrant, Audience::Grid),
                (Purpose::Admission, Audience::Grid),
                (Purpose::Recovery, Audience::Grid),
                (Purpose::DataAccess, Audience::DataPlane),
                (Purpose::StageWrite, Audience::DataPlane),
                (Purpose::ResultPublication, Audience::DataPlane),
            ]
            .into_iter()
            .map(|(purpose, audience)| {
                let c = context(domain, purpose, audience);
                KeyScope {
                    issuer: c.issuer,
                    key: c.key,
                    algorithm: c.algorithm,
                    audience: c.audience,
                    audience_id: c.audience_id,
                    purpose: c.purpose,
                }
            })
            .collect(),
        ),
        execution: ExecutionAcceptance {
            retry: RetryPolicy::Never,
            payment: PaymentPolicy::FreeOnly,
            duration: duration_acceptance(),
            continuation: List(vec![
                ContinuationMode::OriginalProcessOnly,
                ContinuationMode::StopOnAuthorityLoss,
            ]),
        },
        freshness: FreshnessPolicy {
            report_ttl_ms: 20000,
            heartbeat_ttl_ms: 10000,
            issuance_skew_ms: 0,
        },
    };
    let authorization = ExecutionAuthorization {
        issuer: AuthorityId([24; 16]),
        grid,
        authority_epoch: 1,
        host,
        worker,
        executor: executor_id,
        profile: profile_ref.clone(),
        operation: operation.clone(),
        manifest_digest: digest(&manifest).unwrap(),
        descriptor_digest: digest(&executor).unwrap(),
        provision_digest: digest(&provision).unwrap(),
        inventory_digest: digest(&inventory).unwrap(),
        topology_digest,
        registry_rev: 1,
        node_policy_rev: 1,
        node_policy_digest: snapshot.node_policy_digest,
        domain_policy_digest: digest(&policy).unwrap(),
        required_axes: List(vec![
            RequiredAxis {
                kind: ResourceKind::Cpu,
                pool,
            },
            RequiredAxis {
                kind: ResourceKind::Ram,
                pool,
            },
        ]),
        bounds: bounds(),
        time_limit: profile
            .guarantees
            .0
            .iter()
            .find(|g| g.kind == GuaranteeKind::TimeLimit)
            .cloned(),
        validity: window(),
    };
    Fixture {
        profile,
        manifest,
        task,
        inventory,
        policy,
        provider_policy,
        snapshot,
        executor,
        provision,
        authorization,
        claim,
        read_target,
        stage_target,
    }
}
pub fn key(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}
pub fn signature<T: Canonical>(x: &T) -> Signature {
    Signature(List(key(1).sign(&encode(x).unwrap()).to_bytes().to_vec()))
}
pub fn signed(message: ControlMessage, k: u8) -> SignedControl {
    let signature = Signature(List(
        key(k)
            .sign(&control_signing_bytes(&message).unwrap())
            .to_bytes()
            .to_vec(),
    ));
    SignedControl { message, signature }
}
pub fn family(role: ControlRole, host: HostId) -> u8 {
    match role {
        ControlRole::NodeReport => host.0[0] + 5,
        ControlRole::ExecutionAuthorization => 24,
        ControlRole::NodeConfirmation | ControlRole::NoDispatch | ControlRole::ExecutionBarrier => {
            25
        }
        ControlRole::StopAck | ControlRole::Reconcile => 30,
        _ => 26,
    }
}
pub fn scope(role: ControlRole, host: HostId) -> ControlScope {
    let k = family(role, host);
    let node = ServiceId([host.0[0] + 20; 16]);
    let (sender, recipient) = match role {
        ControlRole::NodeReport
        | ControlRole::NodeConfirmation
        | ControlRole::NoDispatch
        | ControlRole::ExecutionBarrier
        | ControlRole::StopAck
        | ControlRole::Reconcile => (node, GRID),
        ControlRole::ExecutionAuthorization => (ServiceId([24; 16]), GRID),
        _ => (GRID, node),
    };
    ControlScope {
        role,
        issuer: AuthorityId([k; 16]),
        key: KeyId([k; 16]),
        algorithm: SignatureAlgorithm::Ed25519,
        grid: GRID,
        authority_epoch: 1,
        host,
        sender,
        recipient,
    }
}
pub fn control(body: ControlBody, host: HostId, now: u64, end: u64) -> SignedControl {
    let role = body.role();
    let s = scope(role, host);
    let mut nonce = [0; 32];
    getrandom::getrandom(&mut nonce).unwrap();
    signed(
        ControlMessage {
            context: ControlContext {
                role,
                issuer: s.issuer,
                key: s.key,
                algorithm: s.algorithm,
                grid: s.grid,
                authority_epoch: s.authority_epoch,
                host,
                sender: s.sender,
                recipient: s.recipient,
                nonce: Digest(nonce),
                validity: Validity {
                    issued_ms: now,
                    expires_ms: end,
                },
            },
            body,
        },
        family(role, host),
    )
}
pub struct Evidence;
impl RegistryEvidence for Evidence {
    fn invocation_revocation(
        &self,
        _: &InvocationRecords<'_>,
        _: u64,
        _: u64,
        _: u64,
    ) -> Result<InvocationRevocation> {
        Ok(InvocationRevocation::Clear)
    }
    fn snapshot(
        &self,
        i: &ResourceInventory,
        r: &SignedControl,
        s: &NodeSnapshot,
        _: u64,
    ) -> Result<()> {
        // Synthetic trust seam: only structural binding, not real provenance.
        assert_eq!(i.host, s.host);
        assert!(matches!(&r.message.body, ControlBody::NodeReport(_)));
        Ok(())
    }
    fn execution(
        &self,
        _: &RegisteredProfile,
        _: &ResourceInventory,
        _: &NodeSnapshot,
        _: &ExecutorDescriptor,
        _: &AuthorizedExecution,
        _: &ProviderPolicy,
        _: &TaskRequest,
        _: u64,
    ) -> Result<()> {
        Ok(())
    }
}
pub struct SignerFixture;
impl GridControlSigner for SignerFixture {
    fn sign(&self, m: &ControlMessage) -> Result<Signature> {
        Ok(signed(m.clone(), 26).signature)
    }
}
pub struct Temp(pub PathBuf);
impl Temp {
    pub fn new() -> Self {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target/test-state");
        std::fs::create_dir_all(&root).unwrap();
        let mut nonce = [0u8; 16];
        getrandom::getrandom(&mut nonce).unwrap();
        let path = root.join(nonce.iter().map(|x| format!("{x:02x}")).collect::<String>());
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
    pub fn store(&self) -> PathBuf {
        self.0.join("journal")
    }
    pub fn custody(&self) -> PathBuf {
        self.0.join("external-recovery")
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
pub fn commitment(s: &[u8; 32]) -> Digest {
    let mut h = Sha256::new();
    h.update(b"LOXI-GRID-RECOVERY\0\x01");
    h.update(s);
    Digest(h.finalize().into())
}
pub struct Custody {
    pub dir: PathBuf,
    pub mode: AtomicU8,
}
impl Custody {
    pub fn path(&self, h: &Hold) -> PathBuf {
        self.dir.join(
            h.lease
                .0
                .iter()
                .map(|x| format!("{x:02x}"))
                .collect::<String>(),
        )
    }
    pub fn secret(&self, h: &Hold) -> [u8; 32] {
        let bytes = std::fs::read(self.path(h)).unwrap();
        let mut secret = [0; 32];
        secret.copy_from_slice(&bytes[..32]);
        assert_eq!(commitment(&secret), h.recovery_commitment);
        secret
    }
}
impl RecoveryCustody for Custody {
    fn persist_and_verify(
        &self,
        a: &SignedAdmission,
        h: &Hold,
        r: &SignedControl,
        s: &[u8; 32],
    ) -> Result<()> {
        if self.mode.load(Ordering::SeqCst) == 1 {
            return Err(Error::Unauthorized);
        }
        h.bind(&a.body)?;
        let ControlBody::ConfirmRequest(req) = &r.message.body else {
            return Err(Error::Invalid);
        };
        req.bind(h, &a.body)?;
        if commitment(s) != h.recovery_commitment {
            return Err(Error::Unauthorized);
        }
        let mut bytes = s.to_vec();
        for frame in [encode(a)?, encode(h)?, encode(r)?] {
            bytes.extend_from_slice(&(frame.len() as u64).to_be_bytes());
            bytes.extend_from_slice(&frame);
        }
        std::fs::create_dir_all(&self.dir).map_err(|_| Error::Corrupt)?;
        let path = self.path(h);
        let mut f = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&path)
            .map_err(|_| Error::Corrupt)?;
        f.write_all(&bytes).map_err(|_| Error::Corrupt)?;
        f.sync_all().map_err(|_| Error::Corrupt)?;
        std::fs::File::open(&self.dir)
            .and_then(|f| f.sync_all())
            .map_err(|_| Error::Corrupt)?;
        if self.mode.load(Ordering::SeqCst) == 2 {
            return Err(Error::Corrupt);
        }
        if std::fs::read(&path).map_err(|_| Error::Corrupt)? != bytes {
            return Err(Error::Corrupt);
        }
        // Only the subprocess test enables this mode: abrupt exit after
        // external durable custody, before Grid may commit Pending.
        if self.mode.load(Ordering::SeqCst) == 3 {
            std::process::exit(73);
        }
        Ok(())
    }
}
#[derive(Clone)]
pub struct ManualClock(pub Rc<Cell<u64>>, pub Rc<Cell<u64>>);
impl ManualClock {
    pub fn new() -> Self {
        Self(Rc::new(Cell::new(NOW)), Rc::new(Cell::new(0)))
    }
}
impl Clock for ManualClock {
    fn now_ms(&self) -> Result<u64> {
        Ok(self.0.get())
    }
    fn monotonic_ms(&self) -> Result<u64> {
        Ok(self.1.get())
    }
}
pub fn registry(f: &Fixture, c: Arc<Custody>) -> Registry {
    let roles = [
        ControlRole::RegistrationChallenge,
        ControlRole::NodeReport,
        ControlRole::ExecutionAuthorization,
        ControlRole::GridObservation,
        ControlRole::ConfirmRequest,
        ControlRole::NodeConfirmation,
        ControlRole::StartCommand,
        ControlRole::CancelCommand,
        ControlRole::StopAck,
        ControlRole::Reconcile,
        ControlRole::NoDispatch,
        ControlRole::SettlementReceipt,
        ControlRole::RecoveryFenceRequest,
        ControlRole::ExecutionBarrier,
    ];
    let mut scopes = roles
        .into_iter()
        .map(|r| scope(r, f.inventory.host))
        .collect::<Vec<_>>();
    scopes.sort_by_key(|s| encode(s).unwrap());
    let w = WorkerPolicy {
        provider_policy: f.provider_policy.clone(),
        inventory: f.inventory.clone(),
        node_service: ServiceId([f.inventory.host.0[0] + 20; 16]),
        domains: BTreeSet::from([f.task.key.domain.clone()]),
        executors: vec![f.executor.clone()],
        executions: vec![AuthorizedExecution {
            authorization: control(
                ControlBody::ExecutionAuthorization(f.authorization.clone()),
                f.inventory.host,
                NOW,
                30_000,
            ),
            provision: f.provision.clone(),
            claim: f.claim.clone(),
        }],
        scopes: List(scopes),
    };
    Registry {
        grid: GRID,
        authority_epoch: 1,
        revision: 1,
        confirmed_through_ms: NOW,
        revocation: RevocationFreshness {
            max_staleness_ms: 10_000,
        },
        policies: BTreeMap::from([(f.policy.domain.clone(), f.policy.clone())]),
        keys: BTreeMap::from([(
            (AuthorityId([1; 16]), KeyId([2; 16])),
            PublicKey::Ed25519(key(1).verifying_key()),
        )]),
        control_keys: [f.inventory.worker.0[0], 24, 25, 26, 30]
            .into_iter()
            .map(|n| {
                (
                    (AuthorityId([n; 16]), KeyId([n; 16])),
                    PublicKey::Ed25519(key(n).verifying_key()),
                )
            })
            .collect(),
        owners: vec![OwnerSession {
            owner: f.task.key.owner.clone(),
            session: d(18),
            expires_ms: 30_000,
        }],
        profiles: BTreeMap::from([(
            f.profile.reference().unwrap().identity,
            RegisteredProfile {
                profile: f.profile.clone(),
                manifest: f.manifest.clone(),
            },
        )]),
        workers: BTreeMap::from([(f.inventory.worker, w)]),
        evidence: Arc::new(Evidence),
        signer: Arc::new(SignerFixture),
        recovery_custody: c,
    }
}
pub fn register<C: Clock>(
    g: &mut Grid<C>,
    f: &Fixture,
    s: NodeSnapshot,
    now: u64,
) -> SessionHandle {
    let signed_challenge = g.challenge(s.worker).unwrap();
    register_against(g, f, s, now, signed_challenge)
}
pub fn register_against<C: Clock>(
    g: &mut Grid<C>,
    f: &Fixture,
    mut s: NodeSnapshot,
    now: u64,
    signed_challenge: SignedControl,
) -> SessionHandle {
    let ControlBody::RegistrationChallenge(c) = &signed_challenge.message.body else {
        panic!()
    };
    s.connection = c.connection;
    s.report = ReportId([s.seq as u8; 16]);
    s.started_ms = now;
    s.finished_ms = now;
    s.expires_ms = now + 5000;
    s.remaining_local_ttl_ms = 5000;
    s.charges_digest = digest(&s.charges).unwrap();
    s.remaining = remaining(&f.inventory.topology, &s.budget, &s.charges)
        .unwrap()
        .pools;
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
        executors: List(vec![ExecutorRef {
            executor: f.executor.executor,
            descriptor_digest: digest(&f.executor).unwrap(),
        }]),
        snapshot_digest: digest(&s).unwrap(),
    };
    let r = NodeReport {
        challenge_digest: digest(c).unwrap(),
        host: s.host,
        worker: s.worker,
        grid: s.grid,
        authority_epoch: s.authority_epoch,
        epoch: s.epoch,
        report: s.report,
        connection: s.connection,
        seq: s.seq,
        registry_rev: c.registry_rev,
        announcement_digest: digest(&a).unwrap(),
        snapshot_digest: digest(&s).unwrap(),
        issued_ms: now,
    };
    let sr = control(ControlBody::NodeReport(r), s.host, now, now + 5000);
    g.register(&signed_challenge, &sr, a, s).unwrap()
}
pub fn grant(t: &TaskRequest, nonce: u8) -> SignedOwnerGrant {
    let body = OwnerGrant {
        context: context(&t.key.domain.0 .0, Purpose::OwnerGrant, Audience::Grid),
        grant: GrantId([nonce; 16]),
        key: t.key.clone(),
        requirement_digest: t.semantic_digest().unwrap(),
        session: d(18),
    };
    SignedOwnerGrant {
        signature: signature(&body),
        body,
    }
}
pub fn propose(
    g: &mut Grid<ManualClock>,
    t: &TaskRequest,
    gr: &SignedOwnerGrant,
) -> SignedAdmission {
    let offer = g.catalogue(t, gr).unwrap().remove(0);
    let body = g
        .propose(
            t,
            gr,
            context(&t.key.domain.0 .0, Purpose::Admission, Audience::Grid),
            &offer,
        )
        .unwrap();
    SignedAdmission {
        signature: signature(&body),
        body,
    }
}
pub fn pending(
    g: &mut Grid<ManualClock>,
    t: &TaskRequest,
    gr: &SignedOwnerGrant,
    a: &SignedAdmission,
) -> Hold {
    let AdmissionOutcome::Pending(h) = g.admit(t, gr, a).unwrap() else {
        panic!("expected Pending")
    };
    h
}
pub struct Confirm {
    pub calls: usize,
    pub response: Option<SignedControl>,
    pub now: u64,
    pub fail: bool,
}
impl ConfirmationTransport for Confirm {
    fn confirm(&mut self, a: ConfirmationAssignment<'_>) -> Result<SignedControl> {
        self.calls += 1;
        let ControlBody::ConfirmRequest(r) = &a.request.message.body else {
            panic!()
        };
        let c = NodeConfirmation {
            correlation: r.correlation.clone(),
            request_digest: digest(r)?,
            outcome: ConfirmationOutcomeKind::Confirmed,
            committed_ms: self.now,
            previous_custody_rev: r.expected_custody_rev,
            committed_custody_rev: r.expected_custody_rev + 1,
            recovery_fence_digest: None,
            evidence_digest: d(67),
        };
        let signed = control(
            ControlBody::NodeConfirmation(c),
            a.hold.placement.host,
            self.now,
            self.now + 500,
        );
        self.response = Some(signed.clone());
        if self.fail {
            Err(Error::TransportUnknown)
        } else {
            Ok(signed)
        }
    }
}
// Synthetic signed Node evidence: explicitly delivered by tests, never
// inferred by Grid from successful transport.
pub fn barrier_for(
    task: &TaskRequest,
    i: &DispatchIntent,
    start: &SignedControl,
    at: u64,
) -> SignedControl {
    control(
        ControlBody::ExecutionBarrier(ExecutionBarrier {
            correlation: i.correlation.clone(),
            confirmation_digest: i.confirmation_digest,
            intent_digest: digest(i).unwrap(),
            start_command_digest: digest(start).unwrap(),
            execution_policy_digest: digest(&task.requirement.policy).unwrap(),
            barrier_ms: at,
            runtime_deadline_ms: execution_deadline(at, i.max_execution_ms).unwrap(),
            barrier_custody_rev: i.confirmed_custody_rev + 1,
            evidence_digest: d(83),
        }),
        i.correlation.placement.host,
        at,
        at + 500,
    )
}
#[derive(Default)]
pub struct Start {
    pub calls: usize,
    pub intent: Option<DispatchIntent>,
}
impl Transport for Start {
    fn enqueue(&mut self, a: Assignment<'_>) -> std::result::Result<(), ()> {
        self.calls += 1;
        self.intent = Some(a.intent.clone());
        Ok(())
    }
}
pub fn add_charge(s: &mut NodeSnapshot, h: &Hold, state: ChargeState) {
    let charge = ChargeRow {
        grid: h.placement.grid,
        authority_epoch: h.placement.authority_epoch,
        lease: h.lease,
        invocation: h.invocation,
        fence: h.fence,
        claim: h.resources.clone(),
    };
    s.charges.charges.0.push(charge.clone());
    s.charges.charges.0.sort_by_key(|r| r.key());
    s.states.0.push(ChargeStatus {
        grid: charge.grid,
        authority_epoch: charge.authority_epoch,
        lease: charge.lease,
        state,
    });
    s.states.0.sort_by_key(|r| r.key());
}
pub struct TimeFixture(pub u64);
impl ReopenTimeAuthority for TimeFixture {
    fn attest(&mut self, c: &ReopenTimeChallenge) -> Result<ReopenTimeEvidence> {
        let end = self.0 + 2000;
        Ok(ReopenTimeEvidence {
            observed_ms: self.0,
            expires_ms: end,
            signature: key(95)
                .sign(&reopen_time_message(c, self.0, end))
                .to_bytes(),
        })
    }
}
pub fn reopened(temp: &Temp, mut r: Registry, clock: &ManualClock, now: u64) -> Grid<ManualClock> {
    r.revision += 1;
    r.confirmed_through_ms = now;
    for w in r.workers.values_mut() {
        for x in &mut w.executions {
            let ControlBody::ExecutionAuthorization(mut body) =
                x.authorization.message.body.clone()
            else {
                panic!()
            };
            body.registry_rev = r.revision;
            x.authorization = control(
                ControlBody::ExecutionAuthorization(body),
                w.inventory.host,
                now,
                now + 5000,
            );
        }
    }
    clock.0.set(now);
    clock.1.set(0);
    Grid::open_with_time(
        &temp.store(),
        r,
        clock.clone(),
        &ReopenTimeTrust::new(key(95).verifying_key(), 5000).unwrap(),
        &mut TimeFixture(now),
    )
    .unwrap()
}
pub fn recovery(h: &Hold, now: u64, c: Option<Digest>, i: Option<Digest>) -> SignedRecoveryBinding {
    let mut ctx = context(&h.key.domain.0 .0, Purpose::Recovery, Audience::Grid);
    ctx.validity = Validity {
        issued_ms: now,
        expires_ms: now + 500,
    };
    let body = RecoveryBinding {
        context: ctx,
        correlation: LeaseCorrelation::from_hold(h).unwrap(),
        confirmation_digest: c,
        intent_digest: i,
        start_evidence_digest: None,
        proof_digest: h.recovery_commitment,
    };
    SignedRecoveryBinding {
        signature: signature(&body),
        body,
    }
}
pub struct Fence {
    pub calls: usize,
    pub now: u64,
    pub response: Option<SignedControl>,
}
impl RecoveryTransport for Fence {
    fn fence_never_confirmed(&mut self, a: RecoveryAssignment<'_>) -> Result<SignedControl> {
        self.calls += 1;
        let ControlBody::ConfirmRequest(req) = &a.confirm_request.message.body else {
            panic!()
        };
        let ControlBody::RecoveryFenceRequest(f) = &a.fence.message.body else {
            panic!()
        };
        assert_eq!(f.confirm_request_digest, digest(req)?);
        let c = NodeConfirmation {
            correlation: f.correlation.clone(),
            request_digest: digest(req)?,
            previous_custody_rev: 3,
            committed_custody_rev: 4,
            outcome: ConfirmationOutcomeKind::NeverConfirmed,
            committed_ms: self.now,
            evidence_digest: d(81),
            recovery_fence_digest: Some(digest(f)?),
        };
        let s = control(
            ControlBody::NodeConfirmation(c),
            a.hold.placement.host,
            self.now,
            self.now + 200,
        );
        self.response = Some(s.clone());
        Ok(s)
    }
}
