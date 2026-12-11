use crate::{
    auth::*,
    store::{
        quarantine, RecoveryAttempt, Row, State, Store, MAX_NONCES, MAX_RECOVERY_ATTEMPTS, MAX_ROWS,
    },
    Error, Result,
};
use loxi_core::*;
use sha2::{Digest as _, Sha256};
use std::{
    collections::BTreeMap,
    path::Path,
    time::{Instant, SystemTime, UNIX_EPOCH},
};
mod live_gate;
pub use live_gate::*;

pub trait Clock {
    fn now_ms(&self) -> Result<u64>;
    fn monotonic_ms(&self) -> Result<u64>;
}
pub struct SystemClock(Instant);
impl Default for SystemClock {
    fn default() -> Self {
        Self(Instant::now())
    }
}
impl Clock for SystemClock {
    fn now_ms(&self) -> Result<u64> {
        let ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Error::Stale)?
            .as_millis();
        u64::try_from(ms).map_err(|_| Error::Stale)
    }
    fn monotonic_ms(&self) -> Result<u64> {
        u64::try_from(self.0.elapsed().as_millis()).map_err(|_| Error::Stale)
    }
}

/// Trusted operator configuration, separate from the registry and journal.
/// The pin must identify an independent authenticated time authority whose
/// UTC is non-regressive across Grid restarts (including during failed writes).
/// No local clock, registry watermark or worker may act as this authority.
pub struct ReopenTimeTrust {
    key: ed25519_dalek::VerifyingKey,
    max_age_ms: u64,
}
impl ReopenTimeTrust {
    pub fn new(key: ed25519_dalek::VerifyingKey, max_age_ms: u64) -> Result<Self> {
        if key.is_weak() || !(1..=60_000).contains(&max_age_ms) {
            return Err(Error::TimeEvidenceInvalid);
        }
        Ok(Self { key, max_age_ms })
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReopenTimeChallenge {
    pub grid: ServiceId,
    pub registry_revision: u64,
    pub nonce: Digest,
}
#[derive(Clone)]
pub struct ReopenTimeEvidence {
    /// Independent current UTC sampled AFTER receipt of this exact challenge.
    pub observed_ms: u64,
    pub expires_ms: u64,
    pub signature: [u8; 64],
}
/// The configured authority must use an independent, current, non-regressive
/// UTC source, not echo caller time or registry completeness. The implementation
/// must sign only after receiving the challenge, never re-sign cached samples.
/// Its time must cover every earlier trusted authorization-time observation,
/// including those lost in a failed journal write. Initial create and the
/// in-process clock must use that same trustworthy UTC time basis.
/// Source continuity and custody of the pinned key are deployment prerequisites;
/// the signature alone cannot prove physical independence or clock correctness.
pub trait ReopenTimeAuthority {
    fn attest(&mut self, challenge: &ReopenTimeChallenge) -> Result<ReopenTimeEvidence>;
}
pub fn reopen_time_message(
    challenge: &ReopenTimeChallenge,
    observed_ms: u64,
    expires_ms: u64,
) -> Vec<u8> {
    let mut out = b"LOXI-GRID-REOPEN-TIME\0\x01".to_vec();
    out.extend(challenge.grid.0);
    out.extend(challenge.registry_revision.to_be_bytes());
    out.extend(challenge.nonce.0);
    out.extend(observed_ms.to_be_bytes());
    out.extend(expires_ms.to_be_bytes());
    out
}
struct VerifiedReopenTime {
    started: Instant,
    evidence: ReopenTimeEvidence,
    max_age_ms: u64,
}
impl VerifiedReopenTime {
    fn check(&self, local_now: u64) -> Result<()> {
        let e = &self.evidence;
        let ttl = e
            .expires_ms
            .checked_sub(e.observed_ms)
            .ok_or(Error::TimeEvidenceInvalid)?;
        // The local monotonic interval measures this exchange only; it is
        // never evidence of time continuity across processes.
        if ttl == 0
            || ttl > self.max_age_ms
            || self.started.elapsed() >= std::time::Duration::from_millis(ttl)
            || local_now < e.observed_ms
            || local_now >= e.expires_ms
        {
            return Err(Error::TimeEvidenceInvalid);
        }
        Ok(())
    }
}
fn random<const N: usize>() -> Result<[u8; N]> {
    let mut value = [0; N];
    getrandom::getrandom(&mut value).map_err(|_| Error::Invalid)?;
    if value == [0; N] {
        return Err(Error::Invalid);
    }
    Ok(value)
}
fn plus(a: u64, b: u64) -> Result<u64> {
    a.checked_add(b).ok_or(Error::Limit)
}
fn recovery_commitment(secret: &[u8; 32]) -> Digest {
    let mut h = Sha256::new();
    h.update(b"LOXI-GRID-RECOVERY\0\x01");
    h.update(secret);
    Digest(h.finalize().into())
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionHandle {
    worker: WorkerId,
    epoch: EpochId,
    report: ReportId,
    connection: ConnectionId,
}
impl SessionHandle {
    pub fn worker(&self) -> WorkerId {
        self.worker
    }
    pub fn connection(&self) -> ConnectionId {
        self.connection
    }
    pub fn epoch(&self) -> EpochId {
        self.epoch
    }
    pub fn report(&self) -> ReportId {
        self.report
    }
}
#[derive(Clone)]
struct Session {
    handle: SessionHandle,
    challenge: SignedControl,
    report: SignedControl,
    announcement: WorkerAnnouncement,
    snapshot: NodeSnapshot,
    observation: SignedControl,
    key: Digest,
    // Remote TTL is only an additional upper bound on the local horizon.
    monotonic_deadline: u64,
}
impl Session {
    fn challenge_body(&self) -> Result<&RegistrationChallenge> {
        match &self.challenge.message.body {
            ControlBody::RegistrationChallenge(x) => Ok(x),
            _ => Err(Error::Corrupt),
        }
    }
    fn report_body(&self) -> Result<&NodeReport> {
        match &self.report.message.body {
            ControlBody::NodeReport(x) => Ok(x),
            _ => Err(Error::Corrupt),
        }
    }
    fn observation_body(&self) -> Result<&GridObservation> {
        match &self.observation.message.body {
            ControlBody::GridObservation(x) => Ok(x),
            _ => Err(Error::Corrupt),
        }
    }
}
/// Exact trusted objects used for the signed offer/admission. G_original
/// stays immutable after reservation; live capacity uses a separate G union N.
#[derive(Clone)]
pub struct PlacementSelection {
    pub profile: ProfileIdentity,
    pub manifest: Manifest,
    pub inventory: ResourceInventory,
    pub challenge: SignedControl,
    pub report: SignedControl,
    pub announcement: WorkerAnnouncement,
    pub snapshot: NodeSnapshot,
    pub observation: SignedControl,
    pub executor: ExecutorDescriptor,
    pub provision: ProvisionPlan,
    pub authorization: SignedControl,
    pub offer: Offer,
    pub policy: DomainPolicy,
    pub provider_policy: ProviderPolicy,
    pub original_g: ResourceLedgerView,
}
impl PlacementSelection {
    fn inputs<'a>(
        &'a self,
        task: &'a TaskRequest,
        grant: &'a SignedOwnerGrant,
        owner_expires_ms: u64,
        registry: &Registry,
    ) -> Result<BindingInputs<'a>> {
        let ControlBody::RegistrationChallenge(challenge) = &self.challenge.message.body else {
            return Err(Error::Corrupt);
        };
        let ControlBody::NodeReport(report) = &self.report.message.body else {
            return Err(Error::Corrupt);
        };
        let ControlBody::GridObservation(observation) = &self.observation.message.body else {
            return Err(Error::Corrupt);
        };
        let ControlBody::ExecutionAuthorization(authorization) = &self.authorization.message.body
        else {
            return Err(Error::Corrupt);
        };
        Ok(BindingInputs {
            request: task,
            grant: &grant.body,
            profile: &self.profile,
            manifest: &self.manifest,
            inventory: &self.inventory,
            challenge,
            report,
            announcement: &self.announcement,
            snapshot: &self.snapshot,
            observation,
            executor: &self.executor,
            provision: &self.provision,
            authorization,
            offer: &self.offer,
            policy: &self.policy,
            provider_policy: &self.provider_policy,
            grid_charges: &self.original_g,
            owner_session: grant.body.session,
            owner_expires_ms,
            revocation_freshness: registry.revocation,
            confirmed_through_ms: Some(registry.confirmed_through_ms),
        })
    }
    fn evidence(&self) -> PlacementEvidence<'_> {
        PlacementEvidence {
            challenge: &self.challenge,
            report: &self.report,
            authorization: &self.authorization,
            observation: &self.observation,
        }
    }
}
#[derive(Clone)]
struct Pending {
    body: Admission,
    selection: PlacementSelection,
    monotonic_deadline: u64,
}
#[derive(Clone)]
struct Live {
    task: TaskRequest,
    grant: SignedOwnerGrant,
    admission: SignedAdmission,
    selection: PlacementSelection,
    monotonic_deadline: u64,
    owner_expires_ms: u64,
    local_start: bool,
    local_delivery: Option<live_gate::LocalDelivery>,
}
/// Borrowed, exact original authenticated request for the Node CAS seam.
pub struct ConfirmationAssignment<'a> {
    pub task: &'a TaskRequest,
    pub grant: &'a SignedOwnerGrant,
    pub admission: &'a SignedAdmission,
    pub hold: &'a Hold,
    pub selection: &'a PlacementSelection,
    pub request: &'a SignedControl,
}
pub trait ConfirmationTransport {
    /// Send once to the enrolled Node service. The Node must check its own
    /// durable physical ledger and commit confirmation before responding.
    /// This interface cannot itself create physical custody.
    fn confirm(&mut self, assignment: ConfirmationAssignment<'_>) -> Result<SignedControl>;
}
pub struct Assignment<'a> {
    pub task: &'a TaskRequest,
    pub grant: &'a SignedOwnerGrant,
    pub admission: &'a SignedAdmission,
    pub hold: &'a Hold,
    pub selection: &'a PlacementSelection,
    pub confirm_request: &'a SignedControl,
    pub confirmation: &'a SignedControl,
    pub intent: &'a DispatchIntent,
    pub start: &'a SignedControl,
}
pub trait Transport {
    /// Single send of the original signed StartCommand to its Node;
    /// transport success is not physical enqueue or execution.
    fn enqueue(&mut self, assignment: Assignment<'_>) -> std::result::Result<(), ()>;
}
pub struct RecoveryAssignment<'a> {
    pub hold: &'a Hold,
    pub confirm_request: &'a SignedControl,
    pub recovery: &'a SignedRecoveryBinding,
    pub fence: &'a SignedControl,
}
pub trait RecoveryTransport {
    /// Atomically fence the exact original confirmation at the Node,
    /// or return its authenticated already committed positive confirmation.
    fn fence_never_confirmed(
        &mut self,
        assignment: RecoveryAssignment<'_>,
    ) -> Result<SignedControl>;
}
/// Privileged read authorization scope, not a credential or wire envelope.
/// The gate must authenticate the actual caller and exact session independently.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReadScope {
    WorkerNode(SessionHandle),
    WorkerHeld(LeaseCorrelation),
    WorkerSettlement(LeaseCorrelation),
    Owner {
        key: IdempotencyKey,
        semantic_digest: Digest,
        session: Digest,
    },
}
/// Private commitment of the exact durable snapshot, under the Grid lock.
/// A checksum is not an independent anti-rollback anchor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadCheckpoint {
    pub grid: ServiceId,
    pub registry_revision: u64,
    pub snapshot: Digest,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReadTime {
    pub observed_ms: u64,
    pub expires_ms: u64,
}
pub trait ReadAccess {
    /// Authenticate current scope, revocation and independent current durable
    /// custody (including continuity across restart) and sample independent UTC.
    /// Do not echo the supplied checkpoint or use the Grid clock as evidence.
    fn revalidate(&mut self, scope: &ReadScope, checkpoint: &ReadCheckpoint) -> Result<ReadTime>;
}
/// Mandatory privileged integration. Serialize current caller/session and
/// independent custody authority through the entire callback. No default
/// implementation, no reusable permit, no actual transport or physical gate.
pub trait ReadAuthority {
    fn with_read(
        &mut self,
        scope: &ReadScope,
        operation: impl FnOnce(&mut dyn ReadAccess) -> Result<()>,
    ) -> Result<()>;
}
/// Privileged local cancellation scope. This is not a credential or wire
/// body. The actual provider administrator and its delegation are verified
/// independently, under the authority's serialization boundary.
pub trait ProviderCancelAccess {
    fn revalidate(
        &mut self,
        original: &InvocationRecords<'_>,
        provider: &ProviderPolicy,
        command: &CancelCommand,
        checkpoint: &ReadCheckpoint,
    ) -> Result<ReadTime>;
}
pub trait ProviderCancelAuthority {
    fn with_cancel(
        &mut self,
        original: &InvocationRecords<'_>,
        provider: &ProviderPolicy,
        command: &CancelCommand,
        operation: impl FnOnce(&mut dyn ProviderCancelAccess) -> Result<()>,
    ) -> Result<()>;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkerObservation {
    pub inventory: ResourceInventory,
    pub announcement: WorkerAnnouncement,
    pub snapshot: NodeSnapshot,
    pub challenge: SignedControl,
    pub report: SignedControl,
    pub observation: SignedControl,
}
#[derive(Clone)]
pub struct HeldObservation {
    pub registration: WorkerObservation,
    pub selection: PlacementSelection,
    pub hold: Hold,
    pub confirm_request: SignedControl,
    pub confirmation: SignedControl,
    pub intent: DispatchIntent,
    pub start: SignedControl,
    pub owner_session: Digest,
    pub owner_expires_ms: u64,
    pub max_execution_ms: Option<u64>,
    pub barrier: Option<SignedControl>,
    pub now_ms: u64,
    pub confirmed_through_ms: u64,
    pub revocation: RevocationFreshness,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SettlementReadback {
    pub proof: ReleaseProof,
    pub receipt: SignedControl,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnerReadback {
    pub entry: JournalEntry,
    pub correlation: Option<LeaseCorrelation>,
    pub settlement: Option<SettlementReadback>,
}
#[derive(Clone, Copy)]
struct ReadHorizon {
    utc: u64,
    mono: u64,
}
impl ReadHorizon {
    fn restrict(self, other: Self) -> Self {
        Self {
            utc: self.utc.min(other.utc),
            mono: self.mono.min(other.mono),
        }
    }
}
pub struct Grid<C: Clock> {
    store: Store,
    registry: Registry,
    clock: C,
    last_now: u64,
    last_mono: u64,
    trust_blocked: bool,
    sessions: BTreeMap<WorkerId, Session>,
    challenges: BTreeMap<WorkerId, SignedControl>,
    proposals: BTreeMap<LeaseId, Pending>,
    live: BTreeMap<LeaseId, Live>,
    local_tickets: BTreeMap<(AuthorityId, TicketId), live_gate::TicketRecord>,
    local_usage: BTreeMap<(InvocationId, DataAccess, Digest), u64>,
}
impl<C: Clock> Grid<C> {
    fn read_checkpoint(&mut self) -> Result<ReadCheckpoint> {
        let snapshot = match self.store.current_commitment() {
            Ok(snapshot) => snapshot,
            Err(e) => {
                // Never resume effects from a process whose exact durable
                // snapshot was missing, different or ambiguous.
                self.store.poison();
                return Err(e);
            }
        };
        Ok(ReadCheckpoint {
            grid: self.registry.grid,
            registry_revision: self.registry.revision,
            snapshot,
        })
    }
    fn check_read_time(sample: ReadTime, floor: u64, now: u64) -> Result<()> {
        if sample.observed_ms < floor
            || sample.observed_ms > now
            || now >= sample.expires_ms
            || sample.expires_ms.saturating_sub(sample.observed_ms) > 60_000
        {
            return Err(Error::Stale);
        }
        Ok(())
    }
    // Anchor every applicable local horizon to the time sample taken before
    // validation. A later callback may shorten it, never renew its budget.
    fn read_horizon(&self, now: u64, utc: u64, mono: u64) -> Result<ReadHorizon> {
        let utc = utc.min(self.registry.live(now)?);
        Ok(ReadHorizon {
            utc,
            mono: mono.min(self.deadline_mono(utc, now)?),
        })
    }
    fn guarded_read<T>(
        &mut self,
        scope: &ReadScope,
        authority: &mut impl ReadAuthority,
        read: impl Fn(&Self, u64) -> Result<(T, ReadHorizon)>,
    ) -> Result<T> {
        let checkpoint = self.read_checkpoint()?;
        let floor = self.trusted_now()?;
        let mono_floor = self.last_mono;
        let initial_horizon = self.read_horizon(floor, u64::MAX, u64::MAX)?;
        let mut captured = None;
        let gate_result = authority.with_read(scope, |access| {
            let first = access.revalidate(scope, &checkpoint)?;
            if self.read_checkpoint()? != checkpoint {
                return Err(Error::Corrupt);
            }
            let now = self.trusted_now()?;
            Self::check_read_time(first, floor, now)?;
            // Validate the exact private selection before the second gate.
            let (_, first_horizon) = read(self, now)?;
            let second_floor = self.trusted_now()?;
            let second_mono_floor = self.last_mono;
            Self::check_read_time(first, floor, second_floor)?;
            let second = access.revalidate(scope, &checkpoint)?;
            if self.read_checkpoint()? != checkpoint {
                return Err(Error::Corrupt);
            }
            let now = self.trusted_now()?;
            Self::check_read_time(first, floor, now)?;
            Self::check_read_time(second, second_floor, now)?;
            if self.last_mono - mono_floor >= first.expires_ms - first.observed_ms
                || self.last_mono - second_mono_floor >= second.expires_ms - second.observed_ms
            {
                return Err(Error::Stale);
            }
            let (value, second_horizon) = read(self, now)?;
            captured = Some((
                first,
                second,
                second_floor,
                second_mono_floor,
                initial_horizon
                    .restrict(first_horizon)
                    .restrict(second_horizon),
                value,
            ));
            Ok(())
        });
        // Authorization failure or an omitted callback cannot excuse a loss
        // of durable custody. Check before propagating any gate result or
        // sampling time (which could itself persist a trust closure).
        let after_gate = self.read_checkpoint()?;
        gate_result?;
        let (first, second, second_floor, second_mono_floor, horizon, value) =
            captured.ok_or(Error::Unauthorized)?;
        if after_gate != checkpoint {
            return Err(Error::Corrupt);
        }
        let now = self.trusted_now()?;
        Self::check_read_time(first, floor, now)?;
        Self::check_read_time(second, second_floor, now)?;
        if self.last_mono - mono_floor >= first.expires_ms - first.observed_ms
            || self.last_mono - second_mono_floor >= second.expires_ms - second.observed_ms
        {
            return Err(Error::Stale);
        }
        // RegistryEvidence can run during this last validation. Its success
        // at the supplied time is not a permit to return after that time.
        // Check custody and both clocks AFTER it, without any further
        // authority/evidence callbacks. Return only the value captured in
        // the authorized read, never the one produced outside its scope.
        let last = read(self, now);
        if self.read_checkpoint()? != checkpoint {
            self.store.poison();
            return Err(Error::Corrupt);
        }
        let (_, last_horizon) = last?;
        let horizon = horizon.restrict(last_horizon);
        let now = self.trusted_now()?;
        Self::check_read_time(first, floor, now)?;
        Self::check_read_time(second, second_floor, now)?;
        if now >= horizon.utc
            || self.last_mono >= horizon.mono
            || self.last_mono - mono_floor >= first.expires_ms - first.observed_ms
            || self.last_mono - second_mono_floor >= second.expires_ms - second.observed_ms
        {
            return Err(Error::Stale);
        }
        Ok(value)
    }
    pub fn create(path: &Path, registry: Registry, clock: C) -> Result<Self> {
        let now = clock.now_ms()?;
        let mono = clock.monotonic_ms()?;
        registry.validate(now)?;
        let mut store = Store::create(path)?;
        let mut state = store.state.clone();
        state.grid = Some(registry.grid);
        state.authority_epoch = registry.authority_epoch;
        state.revision = registry.revision;
        state.watermark = registry.confirmed_through_ms;
        state.last_ms = now;
        state.restart_floor_ms = registry.live(now)?;
        state.history.update(&registry, &state.held_hosts())?;
        store.commit(state)?;
        Ok(Self {
            store,
            registry,
            clock,
            last_now: now,
            last_mono: mono,
            trust_blocked: false,
            sessions: BTreeMap::new(),
            challenges: BTreeMap::new(),
            proposals: BTreeMap::new(),
            live: BTreeMap::new(),
            local_tickets: BTreeMap::new(),
            local_usage: BTreeMap::new(),
        })
    }
    /// Legacy/local-clock-only entry point is deliberately non-operational.
    /// Do not open or mutate the journal without independent time evidence.
    pub fn open(_path: &Path, _registry: Registry, _clock: C) -> Result<Self> {
        Err(Error::TimeEvidenceRequired)
    }
    /// Reopen requires a fresh challenge-bound time attestation from the
    /// separately configured authority, in addition to the newer registry.
    /// No sessions, proposals or dispatch permits are reconstructed.
    pub fn open_with_time(
        path: &Path,
        registry: Registry,
        clock: C,
        trust: &ReopenTimeTrust,
        authority: &mut impl ReopenTimeAuthority,
    ) -> Result<Self> {
        let key = &trust.key;
        let pin = PublicKey::Ed25519(*key).fingerprint();
        if registry.keys.values().any(|k| k.fingerprint() == pin)
            || registry
                .control_keys
                .values()
                .any(|k| k.fingerprint() == pin)
        {
            return Err(Error::TimeEvidenceInvalid);
        }
        let challenge = ReopenTimeChallenge {
            grid: registry.grid,
            registry_revision: registry.revision,
            nonce: Digest(random()?),
        };
        let started = Instant::now();
        let evidence = authority
            .attest(&challenge)
            .map_err(|_| Error::TimeEvidenceRequired)?;
        verify_ed(
            key,
            &reopen_time_message(&challenge, evidence.observed_ms, evidence.expires_ms),
            &evidence.signature,
        )
        .map_err(|_| Error::TimeEvidenceInvalid)?;
        let proof = VerifiedReopenTime {
            started,
            evidence,
            max_age_ms: trust.max_age_ms,
        };
        proof.check(clock.now_ms()?)?;
        let mut store = Store::open(path)?;
        if store.state.grid != Some(registry.grid)
            || store.state.authority_epoch != registry.authority_epoch
        {
            return Err(Error::Stale);
        }
        let (now, mono) = match (clock.now_ms(), clock.monotonic_ms()) {
            (Ok(now), Ok(mono)) => (now, mono),
            (wall, _) => {
                let seen = wall.unwrap_or(store.state.last_ms);
                Self::persist_trust_closure(&mut store, seen)?;
                return Err(Error::Stale);
            }
        };
        let required = store
            .state
            .restart_floor_ms
            .max(store.state.last_ms)
            .max(store.state.blocked_watermark_ms.unwrap_or(0));
        proof.check(now)?;
        let validity = registry.validate(now);
        if validity.is_err()
            || registry.revision <= store.state.revision
            || registry.confirmed_through_ms < required
            || proof.evidence.observed_ms < required
            || now < store.state.last_ms
        {
            // Record observed regression/elapsed horizon even if the
            // replacement snapshot is rejected. A valid fresh snapshot that
            // covers the previous horizon need not have zero source latency.
            if now < store.state.last_ms || now >= store.state.restart_floor_ms {
                Self::persist_trust_closure(&mut store, now)?;
            }
            validity?;
            return Err(Error::Stale);
        }
        let mut state = store.state.clone();
        state.revision = registry.revision;
        state.watermark = registry.confirmed_through_ms;
        state.last_ms = now;
        state.restart_floor_ms = registry.live(now)?;
        state.blocked_watermark_ms = None;
        state.history.update(&registry, &state.held_hosts())?;
        let before_commit = clock.now_ms()?;
        proof.check(before_commit)?;
        if before_commit < now || registry.live(before_commit).is_err() {
            return Err(Error::Stale);
        }
        state.last_ms = before_commit;
        store.commit(state)?;
        // An attestation consumed during a slow fsync is not an operational
        // permit. A later attempt must obtain another fresh challenge response.
        let after_commit = clock.now_ms()?;
        let after_mono = clock.monotonic_ms()?;
        proof.check(after_commit)?;
        if after_commit < before_commit || after_mono < mono || registry.live(after_commit).is_err()
        {
            return Err(Error::Stale);
        }
        Ok(Self {
            store,
            registry,
            clock,
            last_now: after_commit,
            last_mono: after_mono,
            trust_blocked: false,
            sessions: BTreeMap::new(),
            challenges: BTreeMap::new(),
            proposals: BTreeMap::new(),
            live: BTreeMap::new(),
            local_tickets: BTreeMap::new(),
            local_usage: BTreeMap::new(),
        })
    }
    fn now(&mut self) -> Result<u64> {
        self.read_checkpoint()?;
        let (now, mono) = match (self.clock.now_ms(), self.clock.monotonic_ms()) {
            (Ok(now), Ok(mono)) => (now, mono),
            (wall, _) => {
                self.close_trust(wall.unwrap_or(self.last_now))?;
                return Err(Error::Stale);
            }
        };
        if now < self.last_now || now < self.store.state.last_ms || mono < self.last_mono {
            self.close_trust(now)?;
            return Err(Error::Stale);
        }
        self.last_now = now;
        self.last_mono = mono;
        if !self.trust_blocked && self.registry.live(now).is_err() {
            self.close_trust(now)?;
        }
        Ok(now)
    }
    fn trusted_now(&mut self) -> Result<u64> {
        let now = self.now()?;
        if self.trust_blocked || self.registry.live(now).is_err() {
            return Err(Error::Stale);
        }
        Ok(now)
    }
    fn commit(&mut self, mut state: State) -> Result<()> {
        state.last_ms = state.last_ms.max(self.last_now);
        if let Some(floor) = state.blocked_watermark_ms.as_mut() {
            *floor = (*floor).max(state.last_ms);
        }
        self.store.commit(state)
    }
    /// Prepare/validate the bounded snapshot first, then check the temporal
    /// boundary at the local linearization point. The exclusive Grid borrow
    /// keeps the registry, membership and resource decisions unchanged.
    fn commit_live(&mut self, state: State, deadline: u64) -> Result<()> {
        let mono = self.deadline_mono(deadline, self.last_now)?;
        self.commit_live_bounded(state, deadline, mono)?;
        self.live_edge(deadline, mono)?;
        Ok(())
    }
    fn commit_live_bounded(&mut self, mut state: State, deadline: u64, mono: u64) -> Result<()> {
        state.last_ms = self.last_now;
        let prepared = self.store.prepare(state)?;
        self.live_edge(deadline, mono)?;
        self.store.commit_prepared(prepared)
    }
    fn deadline_mono(&self, deadline: u64, now: u64) -> Result<u64> {
        let remaining = deadline
            .checked_sub(now)
            .filter(|x| *x != 0)
            .ok_or(Error::Stale)?;
        plus(self.last_mono, remaining)
    }
    fn live_edge(&mut self, deadline: u64, mono: u64) -> Result<u64> {
        let now = self.trusted_now()?;
        if now >= deadline || self.last_mono >= mono {
            return Err(Error::Stale);
        }
        Ok(now)
    }
    /// Trusted operator-only boundary. No request/worker can submit registry state.
    /// Revocation and membership updates serialize with admission and enqueue.
    pub fn replace_registry(&mut self, next: Registry) -> Result<()> {
        let result = self.install_registry(next);
        if result.is_err() {
            self.invalidate_registry()?;
        }
        result
    }
    fn install_registry(&mut self, next: Registry) -> Result<()> {
        let now = self.now()?;
        next.validate(now)?;
        if next.grid != self.registry.grid
            || next.authority_epoch != self.registry.authority_epoch
            || next.revision <= self.registry.revision
            || next.confirmed_through_ms < self.registry.confirmed_through_ms
            || self
                .store
                .state
                .blocked_watermark_ms
                .is_some_and(|floor| next.confirmed_through_ms < floor)
        {
            return Err(Error::Stale);
        }
        let mut state = self.store.state.clone();
        state.revision = next.revision;
        state.watermark = next.confirmed_through_ms;
        state.restart_floor_ms = state.restart_floor_ms.max(next.live(now)?);
        state.blocked_watermark_ms = None;
        state.history.update(&next, &state.held_hosts())?;
        // Preserve fencing; conservatively quarantine all holds on any registry update
        // that invalidates their live binding. Check after replacement below.
        self.commit(state)?;
        self.registry = next;
        self.trust_blocked = false;
        self.challenges.clear();
        self.proposals.clear();
        self.watchdog()?;
        Ok(())
    }
    /// Authoritative source unavailable/incomplete: stop all new effects
    /// immediately, even within the old snapshot TTL. Preserve physical holds.
    pub fn invalidate_registry(&mut self) -> Result<()> {
        self.close_trust(self.last_now)
    }
    fn close_trust(&mut self, seen: u64) -> Result<()> {
        self.trust_blocked = true;
        self.last_now = self.last_now.max(seen);
        self.proposals.clear();
        self.challenges.clear();
        // Retain exact historical local handoffs with a recorded barrier only.
        // This is not a permit; fresh active authority is mandatory after a
        // new verified watermark. Reopen still never reconstructs a handoff.
        self.live.retain(|lease, _| {
            self.store
                .state
                .rows
                .iter()
                .any(|r| r.active().is_some_and(|h| h.lease == *lease) && r.barrier.is_some())
        });
        Self::persist_trust_closure(&mut self.store, self.last_now)
    }
    fn persist_trust_closure(store: &mut Store, seen: u64) -> Result<()> {
        let result = (|| {
            store.check()?;
            let mut state = store.state.clone();
            state.last_ms = state.last_ms.max(seen);
            let required = state
                .last_ms
                .max(plus(state.watermark, 1)?)
                .max(state.blocked_watermark_ms.unwrap_or(0));
            if store.state.blocked_watermark_ms == Some(required)
                && store.state.last_ms == state.last_ms
            {
                return Ok(());
            }
            state.blocked_watermark_ms = Some(required);
            for r in &mut state.rows {
                if r.active().is_some() {
                    if r.barrier.is_some()
                        && r.task.as_ref().is_some_and(|t| {
                            t.requirement.policy.continuation
                                == ContinuationMode::StopOnAuthorityLoss
                        })
                        && !r.stop_requested
                    {
                        r.stop_requested = true;
                        r.entry.revision = plus(r.entry.revision, 1)?;
                    }
                    quarantine(r)?;
                }
            }
            store.commit(state)
        })();
        if result.is_err() {
            // Including prepare/serialization failures: no later local
            // registry update may rehabilitate an uncertain closure.
            store.poison();
        }
        result
    }
    pub fn challenge(&mut self, worker: WorkerId) -> Result<SignedControl> {
        let now = self.trusted_now()?;
        let w = self.registry.workers.get(&worker).ok_or(Error::Missing)?;
        let host = w.inventory.host;
        w.inventory.validity.live(now, 0)?;
        let connection = match self.sessions.get(&worker) {
            Some(s) => s.handle.connection,
            None => ConnectionId(random()?),
        };
        if self
            .challenges
            .get(&worker)
            .is_some_and(|s| s.message.context.validity.expires_ms > now)
        {
            return Err(Error::Busy);
        }
        let nonce = Digest(random()?);
        let validity = Validity {
            issued_ms: now,
            expires_ms: plus(now, 10_000)?
                .min(self.registry.live(now)?)
                .min(w.inventory.validity.expires_ms),
        };
        let c = RegistrationChallenge {
            grid: self.registry.grid,
            authority_epoch: self.registry.authority_epoch,
            host,
            worker,
            connection,
            nonce,
            registry_rev: self.registry.revision,
            validity: validity.clone(),
        };
        let signed = self.registry.sign_control(
            host,
            ControlBody::RegistrationChallenge(c),
            nonce,
            validity.clone(),
            now,
        )?;
        let mut next = self.store.state.clone();
        next.remember_control(&signed)?;
        self.commit_live(next, validity.expires_ms)?;
        if self.trusted_now()? >= validity.expires_ms {
            return Err(Error::Stale);
        }
        self.challenges.insert(worker, signed.clone());
        Ok(signed)
    }
    /// Consume exact signed role2 against the issued role1 challenge. A report
    /// can refresh an existing connection without replacing any original hold.
    pub fn register(
        &mut self,
        challenge: &SignedControl,
        report: &SignedControl,
        announcement: WorkerAnnouncement,
        snapshot: NodeSnapshot,
    ) -> Result<SessionHandle> {
        let now = self.trusted_now()?;
        let ControlBody::RegistrationChallenge(c) = &challenge.message.body else {
            return Err(Error::Invalid);
        };
        let ControlBody::NodeReport(r) = &report.message.body else {
            return Err(Error::Invalid);
        };
        if self.challenges.get(&c.worker) != Some(challenge)
            || c.registry_rev != self.registry.revision
        {
            return Err(Error::Unauthorized);
        }
        self.registry.verify_control(challenge, now)?;
        let key = self.registry.verify_control(report, now)?;
        let w = self
            .registry
            .workers
            .get(&c.worker)
            .ok_or(Error::Unauthorized)?;
        w.inventory.validity.live(now, 0)?;
        r.bind(c, &announcement, &w.inventory, &snapshot)?;
        snapshot.live(now)?;
        if r.issued_ms > now
            || snapshot.node_policy_rev != w.provider_policy.generation
            || snapshot.node_policy_digest != digest(&w.provider_policy)?
            || announcement.executors.0.iter().any(|x| {
                !w.executors.iter().any(|e| {
                    e.executor == x.executor && digest(e).ok() == Some(x.descriptor_digest)
                })
            })
        {
            return Err(Error::Unauthorized);
        }
        if let Some(old) = self.sessions.get(&c.worker) {
            if old.handle.connection != r.connection
                || old.handle.epoch != r.epoch
                || old.key != key
            {
                return Err(Error::Conflict);
            }
        }
        self.registry
            .evidence
            .snapshot(&w.inventory, report, &snapshot, now)?;
        let end = snapshot
            .expires_ms
            .min(plus(now, u64::from(snapshot.remaining_local_ttl_ms))?)
            .min(report.message.context.validity.expires_ms)
            .min(w.inventory.validity.expires_ms)
            .min(self.registry.live(now)?);
        let mono = plus(self.last_mono, end.checked_sub(now).ok_or(Error::Stale)?)?;
        let observation = GridObservation {
            host: r.host,
            worker: r.worker,
            grid: r.grid,
            authority_epoch: r.authority_epoch,
            epoch: r.epoch,
            report: r.report,
            connection: r.connection,
            seq: r.seq,
            registry_rev: r.registry_rev,
            node_report_digest: digest(r)?,
            announcement_digest: digest(&announcement)?,
            inventory_digest: digest(&w.inventory)?,
            snapshot_digest: digest(&snapshot)?,
            authenticated_until_ms: end,
            revocation_until_ms: self.registry.live(now)?,
            reported_ms: r.issued_ms,
            heartbeat_ms: now,
            observed_ms: now,
            eligibility: Eligibility::Eligible,
        };
        observation.bind(r, c, &announcement, &w.inventory, &snapshot)?;
        let signed = self.registry.sign_control(
            c.host,
            ControlBody::GridObservation(observation),
            Digest(random()?),
            Validity {
                issued_ms: now,
                expires_ms: end,
            },
            now,
        )?;
        let mut next = self.store.state.clone();
        next.remember_control(report)?;
        next.remember_control(&signed)?;
        next.history.record_report(&snapshot)?;
        self.commit_live_bounded(next, end, mono)?;
        self.challenges.remove(&c.worker);
        if self.trusted_now()? >= end || self.last_mono >= mono {
            return Err(Error::Stale);
        }
        let handle = SessionHandle {
            worker: r.worker,
            epoch: r.epoch,
            report: r.report,
            connection: r.connection,
        };
        self.sessions.insert(
            c.worker,
            Session {
                handle: handle.clone(),
                challenge: challenge.clone(),
                report: report.clone(),
                announcement,
                snapshot,
                observation: signed,
                key,
                monotonic_deadline: mono,
            },
        );
        Ok(handle)
    }
    /// Disconnect quarantines only active original correlations on this
    /// authenticated connection. No inferred stop or physical release.
    pub fn disconnect(&mut self, handle: &SessionHandle) -> Result<()> {
        self.now()?;
        let s = self.sessions.get(&handle.worker).ok_or(Error::Missing)?;
        if &s.handle != handle {
            return Err(Error::Unauthorized);
        }
        let mut next = self.store.state.clone();
        for r in &mut next.rows {
            if r.active().is_some_and(|h| {
                h.placement.worker == handle.worker && h.placement.connection == handle.connection
            }) {
                quarantine(r)?;
            }
        }
        self.commit(next)?;
        self.sessions.remove(&handle.worker);
        self.challenges.remove(&handle.worker);
        self.live
            .retain(|_, l| l.admission.body.placement.worker != handle.worker);
        Ok(())
    }
    fn observation_session(
        &self,
        handle: &SessionHandle,
        now: u64,
    ) -> Result<(&Session, &WorkerPolicy)> {
        let s = self.sessions.get(&handle.worker).ok_or(Error::Missing)?;
        let w = self
            .registry
            .workers
            .get(&handle.worker)
            .ok_or(Error::Unauthorized)?;
        if &s.handle != handle
            || s.report_body()?.registry_rev != self.registry.revision
            || self.last_mono >= s.monotonic_deadline
        {
            return Err(Error::Stale);
        }
        self.registry.verify_control(&s.report, now)?;
        self.registry.verify_control(&s.observation, now)?;
        self.registry.verify_control_signature(&s.challenge)?;
        s.report_body()?.bind(
            s.challenge_body()?,
            &s.announcement,
            &w.inventory,
            &s.snapshot,
        )?;
        s.observation_body()?.bind(
            s.report_body()?,
            s.challenge_body()?,
            &s.announcement,
            &w.inventory,
            &s.snapshot,
        )?;
        w.inventory.validity.live(now, 0)?;
        s.snapshot.live(now)?;
        self.registry
            .evidence
            .snapshot(&w.inventory, &s.report, &s.snapshot, now)?;
        Ok((s, w))
    }
    fn session_end(&self, s: &Session) -> Result<u64> {
        let ob = s.observation_body()?;
        Ok(ob
            .authenticated_until_ms
            .min(ob.revocation_until_ms)
            .min(s.snapshot.expires_ms)
            .min(s.report.message.context.validity.expires_ms)
            .min(s.observation.message.context.validity.expires_ms))
    }
    fn start_session_end(&self, s: &Session, domain: &Name) -> Result<u64> {
        let ob = s.observation_body()?;
        let p = self.registry.policy(domain)?;
        Ok(self
            .session_end(s)?
            .min(plus(ob.reported_ms, p.freshness.report_ttl_ms)?)
            .min(plus(ob.heartbeat_ms, p.freshness.heartbeat_ttl_ms)?))
    }
    fn session_for_domain(
        &self,
        worker: WorkerId,
        domain: &Name,
        now: u64,
    ) -> Result<(&Session, &WorkerPolicy)> {
        let s = self.sessions.get(&worker).ok_or(Error::Missing)?;
        let (s, w) = self.observation_session(&s.handle, now)?;
        if !w.domains.contains(domain) {
            return Err(Error::Unauthorized);
        }
        let p = self.registry.policy(domain)?;
        s.observation_body()?
            .live(now, p.freshness.report_ttl_ms, p.freshness.heartbeat_ttl_ms)?;
        Ok((s, w))
    }
    /// The only union computation: every active logical charge, plus the
    /// exact authenticated physical snapshot. Missing or foreign evidence
    /// blocks new admissions; receipt-explained N rows still count until N
    /// releases them. Existing live reservations are never added twice.
    fn current_union(
        &self,
        s: &Session,
        w: &WorkerPolicy,
        for_admit: bool,
    ) -> Result<(ResourceLedgerView, ResourceLedgerView)> {
        let n = &s.snapshot.charges;
        let g = self
            .store
            .state
            .ledger(w.inventory.host, digest(&w.inventory.topology)?)?;
        let u = merge_charges(&g, n)?;
        u.bind(&w.inventory.topology)?;
        if for_admit && self.store.state.pending_lane(w.inventory.host) {
            return Err(Error::Busy);
        }
        for nc in &n.charges.0 {
            let status = s
                .snapshot
                .states
                .0
                .iter()
                .find(|x| x.key() == nc.key())
                .ok_or(Error::Corrupt)?;
            if matches!(
                status.state,
                ChargeState::Unknown | ChargeState::Quarantined | ChargeState::CancelRequested
            ) {
                return Err(Error::Busy);
            }
            let row = self
                .store
                .state
                .rows
                .iter()
                .find(|r| {
                    r.hold.as_ref().is_some_and(|h| {
                        h.lease == nc.lease && h.placement.host == w.inventory.host
                    })
                })
                .ok_or(Error::Conflict)?;
            if row.charge()? != *nc {
                return Err(Error::Conflict);
            }
            if row.receipt.is_some() {
                let receipt = row.receipt_body()?.ok_or(Error::Corrupt)?;
                if status.state != ChargeState::StoppedAwaitReceipt
                    || s.snapshot.custody_rev < receipt.stopped_custody_rev
                {
                    return Err(Error::Conflict);
                }
            } else if row.positive()?.is_none() && for_admit {
                return Err(Error::Busy);
            }
        }
        for row in self.store.state.rows.iter().filter(|r| {
            r.active()
                .is_some_and(|h| h.placement.host == w.inventory.host)
        }) {
            if for_admit
                && matches!(
                    row.entry.state,
                    TaskState::Unknown | TaskState::CancelRequested
                )
            {
                return Err(Error::Busy);
            }
            if let Some(c) = row.positive()? {
                if s.snapshot.custody_rev >= c.committed_custody_rev {
                    if !n.charges.0.iter().any(|x| {
                        x.key()
                            == (
                                c.correlation.placement.grid,
                                c.correlation.placement.authority_epoch,
                                c.correlation.lease,
                            )
                    }) {
                        return Err(Error::Conflict);
                    }
                } else if for_admit {
                    return Err(Error::Stale);
                }
            }
        }
        Ok((g, u))
    }
    fn worker_view(s: &Session, w: &WorkerPolicy) -> WorkerObservation {
        WorkerObservation {
            inventory: w.inventory.clone(),
            announcement: s.announcement.clone(),
            snapshot: s.snapshot.clone(),
            challenge: s.challenge.clone(),
            report: s.report.clone(),
            observation: s.observation.clone(),
        }
    }
    pub fn observe_node(
        &mut self,
        handle: &SessionHandle,
        authority: &mut impl ReadAuthority,
    ) -> Result<WorkerObservation> {
        let scope = ReadScope::WorkerNode(handle.clone());
        self.guarded_read(&scope, authority, |g, now| {
            let (s, w) = g.observation_session(handle, now)?;
            // Observation exposes only authenticated current data, not a claim
            // of idle capacity. No G/N state is modified by this read.
            let horizon = g.read_horizon(
                now,
                g.session_end(s)?.min(w.inventory.validity.expires_ms),
                s.monotonic_deadline,
            )?;
            Ok((Self::worker_view(s, w), horizon))
        })
    }
    pub fn observe_held(
        &mut self,
        correlation: &LeaseCorrelation,
        authority: &mut impl ReadAuthority,
    ) -> Result<HeldObservation> {
        let scope = ReadScope::WorkerHeld(correlation.clone());
        self.guarded_read(&scope, authority, |g, now| {
            let row = g.proof_row(correlation)?;
            let hold = row.active().ok_or(Error::Missing)?;
            if !matches!(
                row.entry.state,
                TaskState::DispatchIntent | TaskState::Dispatched
            ) {
                return Err(Error::Unauthorized);
            }
            let l = g.live.get(&hold.lease).ok_or(Error::Stale)?;
            let (s, w) = g.session_for_domain(hold.placement.worker, &hold.key.domain, now)?;
            let i = row.intent.as_ref().ok_or(Error::Corrupt)?;
            let mut end = g
                .start_session_end(s, &hold.key.domain)?
                .min(w.inventory.validity.expires_ms);
            let mut mono = s.monotonic_deadline;
            if row.barrier.is_none() {
                g.bound_hold(hold, l, now)?;
                i.live_start(now)?;
                end = end.min(i.dispatch_deadline_ms).min(
                    row.start
                        .as_ref()
                        .ok_or(Error::Corrupt)?
                        .message
                        .context
                        .validity
                        .expires_ms,
                );
                mono = mono.min(l.monotonic_deadline);
            } else {
                let original = row.start_records()?.ok_or(Error::Corrupt)?;
                let barrier = ExecutionBarrier::bind_signed(
                    row.barrier.as_ref().ok_or(Error::Corrupt)?,
                    &original,
                    now,
                )?;
                let (logical, _) = g.current_union(s, w, false)?;
                let own = row.charge()?;
                if !logical.charges.0.contains(&own) || !s.snapshot.charges.charges.0.contains(&own)
                {
                    return Err(Error::Stale);
                }
                // The original barrier cannot authenticate the current
                // physical phase. A report predating it or contradicting it
                // (including a stopped charge) is not a live observation.
                if s.snapshot.custody_rev < barrier.barrier_custody_rev
                    || !s.snapshot.states.0.iter().any(|status| {
                        status.key() == own.key()
                            && matches!(status.state, ChargeState::Intent | ChargeState::Running)
                    })
                {
                    return Err(Error::Stale);
                }
            }
            let horizon = g.read_horizon(now, end, mono)?;
            Ok((
                HeldObservation {
                    registration: Self::worker_view(s, w),
                    selection: l.selection.clone(),
                    hold: hold.clone(),
                    confirm_request: row.confirm_request.clone().ok_or(Error::Corrupt)?,
                    confirmation: row.confirmation.clone().ok_or(Error::Corrupt)?,
                    intent: i.clone(),
                    start: row.start.clone().ok_or(Error::Corrupt)?,
                    owner_session: row.owner_session,
                    owner_expires_ms: l.owner_expires_ms,
                    max_execution_ms: i.max_execution_ms,
                    barrier: row.barrier.clone(),
                    now_ms: now,
                    confirmed_through_ms: g.registry.confirmed_through_ms,
                    revocation: g.registry.revocation,
                },
                horizon,
            ))
        })
    }
    fn proof_row(&self, c: &LeaseCorrelation) -> Result<&Row> {
        let r = self.store.state.row(&c.key).ok_or(Error::Missing)?;
        if LeaseCorrelation::from_hold(r.hold.as_ref().ok_or(Error::Missing)?)? != *c {
            return Err(Error::Conflict);
        }
        Ok(r)
    }
    fn settlement_readback(row: &Row) -> Result<Option<SettlementReadback>> {
        match (&row.proof, &row.receipt) {
            (Some(p), Some(r)) => Ok(Some(SettlementReadback {
                proof: p.clone(),
                receipt: r.clone(),
            })),
            (None, None) => Ok(None),
            _ => Err(Error::Corrupt),
        }
    }
    pub fn read_owner(
        &mut self,
        task: &TaskRequest,
        grant: &SignedOwnerGrant,
        authority: &mut impl ReadAuthority,
    ) -> Result<Option<OwnerReadback>> {
        let semantic_digest = task.semantic_digest()?;
        let scope = ReadScope::Owner {
            key: task.key.clone(),
            semantic_digest,
            session: grant.body.session,
        };
        self.guarded_read(&scope, authority, |g, now| {
            let owner_end = g.registry.owner(task, grant, now)?;
            let horizon = g.read_horizon(
                now,
                owner_end.min(grant.body.context.validity.expires_ms),
                u64::MAX,
            )?;
            let Some(r) = g.store.state.row(&task.key) else {
                return Ok((None, horizon));
            };
            if r.entry.semantic_digest != semantic_digest || r.owner_session != grant.body.session {
                return Err(Error::Unauthorized);
            }
            Ok((
                Some(OwnerReadback {
                    entry: r.entry.clone(),
                    correlation: r
                        .hold
                        .as_ref()
                        .map(LeaseCorrelation::from_hold)
                        .transpose()?,
                    settlement: Self::settlement_readback(r)?,
                }),
                horizon,
            ))
        })
    }
    pub fn read_worker_settlement(
        &mut self,
        correlation: &LeaseCorrelation,
        authority: &mut impl ReadAuthority,
    ) -> Result<Option<SettlementReadback>> {
        let scope = ReadScope::WorkerSettlement(correlation.clone());
        self.guarded_read(&scope, authority, |g, now| {
            let row = g.proof_row(correlation)?;
            let w = g
                .registry
                .workers
                .get(&correlation.placement.worker)
                .ok_or(Error::Unauthorized)?;
            if w.inventory.host != correlation.placement.host
                || w.node_service
                    != row
                        .confirm_request
                        .as_ref()
                        .ok_or(Error::Corrupt)?
                        .message
                        .context
                        .recipient
            {
                return Err(Error::Unauthorized);
            }
            if !w.scopes.0.iter().any(|scope| {
                scope.role == ControlRole::NodeReport
                    && g.registry
                        .control_keys
                        .get(&(scope.issuer, scope.key))
                        .is_some_and(|key| Some(key.fingerprint()) == row.worker_key)
            }) {
                return Err(Error::Unauthorized);
            }
            // F1 authority authenticates the original worker/correlation and
            // current custody, not merely possession of a historical frame.
            Ok((
                Self::settlement_readback(row)?,
                g.read_horizon(now, u64::MAX, u64::MAX)?,
            ))
        })
    }
    // Discovery has no admission yet. Check the same exact provider rule and
    // guarantee union; admission and the send gate additionally use Core bind.
    fn provider_eligibility(
        w: &WorkerPolicy,
        task: &TaskRequest,
        p: &RegisteredProfile,
        e: &ExecutorDescriptor,
        x: &AuthorizedExecution,
        a: &ExecutionAuthorization,
        snapshot: &NodeSnapshot,
    ) -> Result<List<GuaranteeRef, 11>> {
        let provider = &w.provider_policy;
        provider.validate()?;
        let hash = digest(provider)?;
        let req = &task.requirement;
        if provider.host != w.inventory.host
            || provider.host != e.host
            || provider.host != a.host
            || provider.generation != snapshot.node_policy_rev
            || provider.generation != a.node_policy_rev
            || hash != snapshot.node_policy_digest
            || hash != a.node_policy_digest
            || hash != e.policy_digest
        {
            return Err(Error::Unauthorized);
        }
        let rule = provider
            .rules
            .0
            .iter()
            .find(|r| {
                r.operation == req.operation
                    && r.module == p.manifest.module
                    && r.profile == req.profile
                    && r.executor == e.executor
            })
            .ok_or(Error::Unauthorized)?;
        if !a.bounds.within(&rule.bounds)?
            || !rule.bounds.satisfied_by(&x.claim)?
            || !rule.duration.permits(&req.policy.duration)
            || !rule.continuation.0.contains(&req.policy.continuation)
            || !p.profile.permissions.0.iter().all(|p| {
                rule.permissions
                    .0
                    .iter()
                    .any(|r| r.kind == p.kind && r.target == p.target && r.limit >= p.limit)
            })
        {
            return Err(Error::Unauthorized);
        }
        Ok(effective_guarantees(
            &p.profile,
            rule,
            a,
            &req.policy.duration,
        )?)
    }
    fn selections(
        &self,
        task: &TaskRequest,
        now: u64,
    ) -> Result<Vec<(PlacementSelection, ResourceClaim)>> {
        task.validate()?;
        let profile = self
            .registry
            .profiles
            .get(&task.requirement.profile.identity)
            .ok_or(Error::Unauthorized)?;
        let policy = self.registry.policy(&task.key.domain)?;
        policy.permits_task(task, &profile.profile, &profile.manifest)?;
        let mut selections = Vec::new();
        for worker in self.registry.workers.values() {
            let Ok((s, w)) =
                self.session_for_domain(worker.inventory.worker, &task.key.domain, now)
            else {
                continue;
            };
            let Ok((g, u)) = self.current_union(s, w, true) else {
                continue;
            };
            for x in &w.executions {
                let a = self.registry.execution_body(x)?;
                if a.profile != task.requirement.profile
                    || a.operation != task.requirement.operation
                    || a.registry_rev != self.registry.revision
                    || a.node_policy_rev != s.snapshot.node_policy_rev
                    || a.node_policy_digest != s.snapshot.node_policy_digest
                {
                    continue;
                }
                let e = w
                    .executors
                    .iter()
                    .find(|e| e.executor == a.executor)
                    .ok_or(Error::Corrupt)?;
                if !s
                    .announcement
                    .executors
                    .0
                    .iter()
                    .any(|r| r.executor == e.executor && r.descriptor_digest == a.descriptor_digest)
                    || !task.requirement.resources.satisfied_by(&x.claim)?
                    || !matches!(
                        can_charge(&w.inventory.topology, &s.snapshot.budget, &u, &x.claim),
                        Ok(ChargeDecision::Fits)
                    )
                {
                    continue;
                }
                if self.registry.verify_control(&x.authorization, now).is_err()
                    || self
                        .registry
                        .evidence
                        .execution(
                            profile,
                            &w.inventory,
                            &s.snapshot,
                            e,
                            x,
                            &w.provider_policy,
                            task,
                            now,
                        )
                        .is_err()
                {
                    continue;
                }
                let Ok(guarantees) =
                    Self::provider_eligibility(w, task, profile, e, x, a, &s.snapshot)
                else {
                    continue;
                };
                let ob = s.observation_body()?;
                let end = ob
                    .authenticated_until_ms
                    .min(ob.revocation_until_ms)
                    .min(a.validity.expires_ms)
                    .min(e.validity.expires_ms)
                    .min(x.provision.validity.expires_ms)
                    .min(x.authorization.message.context.validity.expires_ms)
                    .min(plus(ob.reported_ms, policy.freshness.report_ttl_ms)?)
                    .min(plus(ob.heartbeat_ms, policy.freshness.heartbeat_ttl_ms)?)
                    .min(task.requirement.start_window.expires_ms)
                    .min(self.registry.live(now)?);
                let end = guarantees.0.iter().try_fold(end, |end, g| {
                    e.guarantees
                        .0
                        .iter()
                        .find(|v| v.kind == g.kind && v.scheme == g.scheme)
                        .map(|v| end.min(v.validity.expires_ms))
                        .ok_or(Error::Unauthorized)
                });
                let Ok(end) = end else {
                    continue;
                };
                if end <= now
                    || e.bind_profile(&profile.profile, now, end).is_err()
                    || e.bind_guarantees(&guarantees, now, end).is_err()
                {
                    continue;
                }
                let placement = Placement {
                    grid: self.registry.grid,
                    authority_epoch: self.registry.authority_epoch,
                    host: w.inventory.host,
                    worker: w.inventory.worker,
                    executor: e.executor,
                    epoch: s.snapshot.epoch,
                    report: s.snapshot.report,
                    connection: s.snapshot.connection,
                    seq: s.snapshot.seq,
                    registry_rev: self.registry.revision,
                    inventory_digest: digest(&w.inventory)?,
                    topology_digest: digest(&w.inventory.topology)?,
                    snapshot_digest: digest(&s.snapshot)?,
                    expected_custody_rev: s.snapshot.custody_rev,
                    node_policy_rev: s.snapshot.node_policy_rev,
                    node_policy_digest: s.snapshot.node_policy_digest,
                    announcement_digest: digest(&s.announcement)?,
                    node_report_digest: digest(s.report_body()?)?,
                    observation_digest: digest(ob)?,
                    descriptor_digest: digest(e)?,
                    manifest_digest: digest(&profile.manifest)?,
                    provision_digest: digest(&x.provision)?,
                    authorization_digest: digest(a)?,
                    grid_ledger_digest: digest(&g)?,
                    claim_digest: digest(&x.claim)?,
                };
                let offer = Offer {
                    profile: task.requirement.profile.clone(),
                    operation: task.requirement.operation.clone(),
                    duration: task.requirement.policy.duration.clone(),
                    continuation: task.requirement.policy.continuation,
                    capabilities: profile.profile.capabilities.clone(),
                    resources: task.requirement.resources.clone(),
                    placement,
                    validity: Validity {
                        issued_ms: now,
                        expires_ms: end,
                    },
                    policy_generation: policy.generation,
                };
                offer.validate()?;
                selections.push((
                    PlacementSelection {
                        profile: profile.profile.clone(),
                        manifest: profile.manifest.clone(),
                        inventory: w.inventory.clone(),
                        challenge: s.challenge.clone(),
                        report: s.report.clone(),
                        announcement: s.announcement.clone(),
                        snapshot: s.snapshot.clone(),
                        observation: s.observation.clone(),
                        executor: e.clone(),
                        provision: x.provision.clone(),
                        authorization: x.authorization.clone(),
                        offer,
                        policy: policy.clone(),
                        provider_policy: w.provider_policy.clone(),
                        original_g: g.clone(),
                    },
                    x.claim.clone(),
                ));
            }
        }
        // Technical lexicographic order only, no score, fallback or semantic selection.
        selections.sort_by(|(a, ac), (b, bc)| {
            (
                a.offer.placement.host,
                a.offer.placement.executor,
                encode(ac).unwrap_or_default(),
            )
                .cmp(&(
                    b.offer.placement.host,
                    b.offer.placement.executor,
                    encode(bc).unwrap_or_default(),
                ))
        });
        Ok(selections)
    }
    /// Translate a UTC cap using the original authenticated observation and
    /// its local monotonic anchor. Never renew the budget at a later call.
    fn offer_horizon(&self, offer: &Offer, cap: u64) -> Result<ReadHorizon> {
        let p = &offer.placement;
        let s = self.sessions.get(&p.worker).ok_or(Error::Stale)?;
        let ob = s.observation_body()?;
        if p.grid != self.registry.grid
            || p.authority_epoch != self.registry.authority_epoch
            || p.registry_rev != self.registry.revision
            || p.host != ob.host
            || p.worker != ob.worker
            || p.grid != ob.grid
            || p.authority_epoch != ob.authority_epoch
            || p.registry_rev != ob.registry_rev
            || p.epoch != s.handle.epoch
            || p.report != s.handle.report
            || p.connection != s.handle.connection
            || p.seq != ob.seq
            || p.observation_digest != digest(ob)?
            || p.node_report_digest != ob.node_report_digest
            || p.announcement_digest != ob.announcement_digest
            || p.inventory_digest != ob.inventory_digest
            || p.snapshot_digest != ob.snapshot_digest
        {
            return Err(Error::Stale);
        }
        let end = ob.authenticated_until_ms;
        let utc = cap.min(offer.validity.expires_ms).min(end);
        let mono = Self::observation_mono_cap(end, s.monotonic_deadline, utc)?;
        if utc <= self.last_now || mono <= self.last_mono {
            return Err(Error::Stale);
        }
        Ok(ReadHorizon { utc, mono })
    }
    fn observation_mono_cap(end: u64, mono_end: u64, utc: u64) -> Result<u64> {
        let delta = end.checked_sub(utc).ok_or(Error::Stale)?;
        mono_end.checked_sub(delta).ok_or(Error::Stale)
    }
    /// Exact comparison of all non-temporal fields, with no fallback.
    /// The unsigned selected bytes establish no proof of previous issuance.
    fn select_offer(
        &self,
        task: &TaskRequest,
        selected: &Offer,
        now: u64,
    ) -> Result<(PlacementSelection, ResourceClaim)> {
        selected.validate()?;
        selected.validity.live(now, 0)?;
        let mut found = None;
        for (mut selection, claim) in self.selections(task, now)? {
            if selected.validity.expires_ms > selection.offer.validity.expires_ms {
                continue;
            }
            selection.offer.validity = selected.validity.clone();
            if selection.offer != *selected {
                continue;
            }
            if found.is_some() {
                return Err(Error::Conflict);
            }
            self.offer_horizon(selected, selected.validity.expires_ms)?;
            found = Some((selection, claim));
        }
        found.ok_or(Error::Busy)
    }
    /// Offers are exact read-only snapshots. Availability is checked again
    /// at proposal and admit, not promised by the catalogue.
    pub fn catalogue(
        &mut self,
        task: &TaskRequest,
        grant: &SignedOwnerGrant,
    ) -> Result<Vec<Offer>> {
        let now = self.trusted_now()?;
        let owner_end = self.registry.owner(task, grant, now)?;
        let mono_start = self.last_mono;
        self.read_checkpoint()?;
        let candidates = self.selections(task, now)?;
        let current = self.trusted_now()?;
        let owner_end = owner_end.min(self.registry.owner(task, grant, current)?);
        let revocation_end = self.registry.live(current)?;
        self.read_checkpoint()?;
        let current = self.trusted_now()?;
        let mut offers = Vec::new();
        for (selection, _) in candidates {
            let mut offer = selection.offer;
            let end = offer
                .validity
                .expires_ms
                .min(owner_end)
                .min(grant.body.context.validity.expires_ms)
                .min(revocation_end);
            offer.validity.expires_ms = end;
            // The existing call-local cap can only shorten the immutable
            // observation horizon (e.g. UTC advanced faster than mono).
            let local_mono = end
                .checked_sub(now)
                .and_then(|remaining| mono_start.checked_add(remaining));
            if offer.validity.live(current, 0).is_ok()
                && self.offer_horizon(&offer, end).is_ok()
                && local_mono.is_some_and(|mono| self.last_mono < mono)
            {
                offers.push(offer);
            }
        }
        Ok(offers)
    }
    pub fn propose(
        &mut self,
        task: &TaskRequest,
        grant: &SignedOwnerGrant,
        context: CredentialContext,
        selected_offer: &Offer,
    ) -> Result<Admission> {
        let now = self.trusted_now()?;
        let mono_start = self.last_mono;
        let owner_end = self.registry.owner(task, grant, now)?;
        let policy = self.registry.policy(&task.key.domain)?;
        policy.permits_credential(&context)?;
        if context.purpose != Purpose::Admission
            || context.audience != Audience::Grid
            || context.audience_id != self.registry.grid
        {
            return Err(Error::Unauthorized);
        }
        context
            .validity
            .live(now, policy.freshness.issuance_skew_ms)?;
        if self.store.state.nonces.contains(&grant.body.replay_key()?)
            || self.store.state.row(&task.key).is_some()
        {
            return Err(Error::Conflict);
        }
        self.proposals.retain(|_, p| {
            p.body.dispatch_deadline_ms > now && p.monotonic_deadline > self.last_mono
        });
        if self.proposals.len() >= MAX_ROWS {
            return Err(Error::Limit);
        }
        self.read_checkpoint()?;
        let (selection, claim) = self.select_offer(task, selected_offer, now)?;
        let deadline = selection
            .offer
            .validity
            .expires_ms
            .min(owner_end)
            .min(grant.body.context.validity.expires_ms)
            .min(context.validity.expires_ms);
        let horizon = self.offer_horizon(&selection.offer, deadline)?;
        let deadline = horizon.utc;
        // Preserve the existing stricter call-local cap, never replace or
        // extend the observation's original monotonic horizon with it.
        let mono = horizon.mono.min(plus(
            mono_start,
            deadline.checked_sub(now).ok_or(Error::Stale)?,
        )?);
        let lease = LeaseId(random()?);
        let invocation = InvocationId(random()?);
        // Allocate fence once durably, without reserving capacity. Losing a
        // proposal consumes a fence, never creates permission or reuses it.
        let fence = plus(self.store.state.fence, 1)?;
        let a = Admission {
            context,
            key: task.key.clone(),
            grant: grant.body.grant,
            grant_digest: digest(&grant.body)?,
            requirement_digest: task.semantic_digest()?,
            profile: task.requirement.profile.clone(),
            operation: task.requirement.operation.clone(),
            duration: task.requirement.policy.duration.clone(),
            continuation: task.requirement.policy.continuation,
            capabilities: selection.profile.capabilities.clone(),
            placement: selection.offer.placement.clone(),
            resources: claim,
            offer_digest: digest(selected_offer)?,
            policy_digest: digest(&selection.policy)?,
            lease,
            invocation,
            fence,
            dispatch_deadline_ms: deadline,
        };
        a.bind(
            &selection.inputs(task, grant, owner_end, &self.registry)?,
            now,
        )?;
        selection
            .evidence()
            .bind(&selection.inputs(task, grant, owner_end, &self.registry)?)?;
        let mut next = self.store.state.clone();
        if next.leases.len() >= MAX_NONCES
            || next.invocations.len() >= MAX_NONCES
            || !next.leases.insert(lease)
            || !next.invocations.insert(invocation)
        {
            return Err(Error::Limit);
        }
        next.fence = fence;
        // All privileged eligibility callbacks have returned; check the
        // exact same temporal anchor before allocating the proposal.
        self.read_checkpoint()?;
        self.live_edge(deadline, mono)?;
        self.commit_live_bounded(next, deadline, mono)?;
        let current = self.live_edge(deadline, mono)?;
        let owner_end = self.registry.owner(task, grant, current)?;
        let (current_selection, current_claim) =
            self.select_offer(task, selected_offer, current)?;
        if current_claim != a.resources {
            return Err(Error::Conflict);
        }
        let current_horizon = self.offer_horizon(
            selected_offer,
            deadline.min(owner_end).min(self.registry.live(current)?),
        )?;
        if current_horizon.utc < deadline || current_horizon.mono < mono {
            return Err(Error::Stale);
        }
        let inputs = current_selection.inputs(task, grant, owner_end, &self.registry)?;
        a.bind(&inputs, current)?;
        current_selection.evidence().bind(&inputs)?;
        self.read_checkpoint()?;
        self.live_edge(deadline, mono)?;
        self.proposals.insert(
            lease,
            Pending {
                body: a.clone(),
                selection,
                monotonic_deadline: mono,
            },
        );
        Ok(a)
    }
    fn verify_selection(
        &self,
        task: &TaskRequest,
        grant: &SignedOwnerGrant,
        a: &SignedAdmission,
        p: &PlacementSelection,
        now: u64,
    ) -> Result<()> {
        let end = self.registry.pair(task, grant, a, now)?;
        let inputs = p.inputs(task, grant, end, &self.registry)?;
        a.body.bind(&inputs, now)?;
        p.evidence().bind(&inputs)?;
        self.registry.verify_control_signature(&p.challenge)?;
        self.registry.verify_control_signature(&p.report)?;
        self.registry.verify_control_signature(&p.observation)?;
        self.registry.verify_control(&p.authorization, now)?;
        if digest(self.registry.policy(&task.key.domain)?)? != a.body.policy_digest {
            return Err(Error::Stale);
        }
        Ok(())
    }
    fn insert_nonce(state: &mut State, replay: GrantReplayKey) -> Result<()> {
        if state.nonces.contains(&replay) {
            return Err(Error::Replay);
        }
        if state.nonces.len() >= MAX_NONCES {
            return Err(Error::Limit);
        }
        state.nonces.insert(replay);
        Ok(())
    }
    /// Commit Pending and exact signed role5 before any transport can see it.
    pub fn admit(
        &mut self,
        task: &TaskRequest,
        grant: &SignedOwnerGrant,
        admission: &SignedAdmission,
    ) -> Result<AdmissionOutcome> {
        let now = self.trusted_now()?;
        self.registry.pair(task, grant, admission, now)?;
        let replay = grant.body.replay_key()?;
        if self.store.state.nonces.contains(&replay) {
            return Ok(AdmissionOutcome::CredentialReplay);
        }
        if let Some(r) = self.store.state.row(&task.key) {
            let outcome = if r.entry.semantic_digest == task.semantic_digest()? {
                AdmissionOutcome::Existing
            } else {
                AdmissionOutcome::Conflict
            };
            let mut next = self.store.state.clone();
            Self::insert_nonce(&mut next, replay)?;
            self.commit_live(
                next,
                grant
                    .body
                    .context
                    .validity
                    .expires_ms
                    .min(self.registry.live(now)?),
            )?;
            return Ok(outcome);
        }
        let a = &admission.body;
        let pending = self
            .proposals
            .get(&a.lease)
            .ok_or(Error::Unauthorized)?
            .clone();
        if pending.body != *a {
            return Err(Error::Conflict);
        }
        let now = self.live_edge(a.dispatch_deadline_ms, pending.monotonic_deadline)?;
        self.verify_selection(task, grant, admission, &pending.selection, now)?;
        let eligible = |grid: &Self, now: u64| -> Result<()> {
            let (s, w) = grid.session_for_domain(a.placement.worker, &task.key.domain, now)?;
            if s.snapshot != pending.selection.snapshot
                || s.observation != pending.selection.observation
                || w.provider_policy != pending.selection.provider_policy
            {
                return Err(Error::Stale);
            }
            let horizon = grid.offer_horizon(&pending.selection.offer, a.dispatch_deadline_ms)?;
            if horizon.utc < a.dispatch_deadline_ms || horizon.mono < pending.monotonic_deadline {
                return Err(Error::Stale);
            }
            let (g, u) = grid.current_union(s, w, true)?;
            if g != pending.selection.original_g
                || !matches!(
                    can_charge(&w.inventory.topology, &s.snapshot.budget, &u, &a.resources)?,
                    ChargeDecision::Fits
                )
            {
                return Err(Error::Busy);
            }
            let x = w
                .executions
                .iter()
                .find(|x| {
                    x.authorization == pending.selection.authorization
                        && x.provision == pending.selection.provision
                        && x.claim == a.resources
                })
                .ok_or(Error::Unauthorized)?;
            let profile = grid
                .registry
                .profiles
                .get(&a.profile.identity)
                .ok_or(Error::Unauthorized)?;
            grid.registry.evidence.execution(
                profile,
                &w.inventory,
                &s.snapshot,
                &pending.selection.executor,
                x,
                &w.provider_policy,
                task,
                now,
            )?;
            Ok(())
        };
        let mut next = self.store.state.clone();
        if next.rows.len() >= MAX_ROWS {
            return Err(Error::Limit);
        }
        Self::insert_nonce(&mut next, replay)?;
        if eligible(self, now).is_err() {
            next.rows.push(Row {
                entry: JournalEntry {
                    key: task.key.clone(),
                    semantic_digest: task.semantic_digest()?,
                    state: TaskState::Failed,
                    lease: None,
                    revision: 1,
                },
                owner_session: grant.body.session,
                hold: None,
                task: None,
                admission: None,
                grant: None,
                stop_requested: false,
                original_g: None,
                confirm_request: None,
                confirm_sent: false,
                confirmation: None,
                intent: None,
                start: None,
                barrier: None,
                sent: false,
                recovery: vec![],
                receipt: None,
                proof: None,
                proof_recovery: None,
                worker_key: None,
            });
            self.read_checkpoint()?;
            self.commit_live_bounded(next, a.dispatch_deadline_ms, pending.monotonic_deadline)?;
            self.read_checkpoint()?;
            self.live_edge(a.dispatch_deadline_ms, pending.monotonic_deadline)?;
            self.proposals.remove(&a.lease);
            return Ok(AdmissionOutcome::Denied);
        }
        let secret = random::<32>()?;
        let h = Hold {
            key: a.key.clone(),
            semantic_digest: a.requirement_digest,
            grant: a.grant,
            profile: a.profile.clone(),
            lease: a.lease,
            invocation: a.invocation,
            fence: a.fence,
            admission_digest: digest(a)?,
            placement: a.placement.clone(),
            resources: a.resources.clone(),
            recovery_commitment: recovery_commitment(&secret),
        };
        h.bind(a)?;
        let request = ConfirmRequest {
            correlation: LeaseCorrelation::from_hold(&h)?,
            expected_custody_rev: a.placement.expected_custody_rev,
            deadline_ms: a.dispatch_deadline_ms,
        };
        request.bind(&h, a)?;
        let signed = self.registry.sign_control(
            a.placement.host,
            ControlBody::ConfirmRequest(request),
            Digest(random()?),
            Validity {
                issued_ms: now,
                expires_ms: a.dispatch_deadline_ms,
            },
            now,
        )?;
        // The external authority must already hold the original preimage
        // durably against these exact immutable objects before G can commit.
        // The journal and live assignment keep only the commitment.
        let mono_deadline = pending.monotonic_deadline.min(
            self.sessions
                .get(&a.placement.worker)
                .ok_or(Error::Stale)?
                .monotonic_deadline,
        );
        self.read_checkpoint()?;
        self.live_edge(a.dispatch_deadline_ms, mono_deadline)?;
        let custody = self
            .registry
            .recovery_custody
            .persist_and_verify(admission, &h, &signed, &secret);
        self.read_checkpoint()?;
        custody?;
        let checked = self.live_edge(a.dispatch_deadline_ms, mono_deadline)?;
        self.verify_selection(task, grant, admission, &pending.selection, checked)?;
        eligible(self, checked)?;
        self.registry.verify_control(&signed, checked)?;
        let owner_expires_ms = self.registry.owner(task, grant, checked)?;
        next.remember_control(&signed)?;
        let session = self.sessions.get(&a.placement.worker).ok_or(Error::Stale)?;
        next.rows.push(Row {
            entry: JournalEntry {
                key: task.key.clone(),
                semantic_digest: task.semantic_digest()?,
                state: TaskState::Pending,
                lease: Some(LeaseCorrelation::from_hold(&h)?.lease_key()),
                revision: 1,
            },
            owner_session: grant.body.session,
            hold: Some(h.clone()),
            task: Some(task.clone()),
            admission: Some(admission.clone()),
            grant: Some(grant.clone()),
            stop_requested: false,
            original_g: Some(pending.selection.original_g.clone()),
            confirm_request: Some(signed),
            confirm_sent: false,
            confirmation: None,
            intent: None,
            start: None,
            barrier: None,
            sent: false,
            recovery: vec![],
            receipt: None,
            proof: None,
            proof_recovery: None,
            worker_key: Some(session.key),
        });
        self.commit_live_bounded(next, a.dispatch_deadline_ms, mono_deadline)?;
        self.proposals.remove(&a.lease);
        self.read_checkpoint()?;
        if self.trusted_now()? >= a.dispatch_deadline_ms || self.last_mono >= mono_deadline {
            self.quarantine_key(&a.key)?;
            return Err(Error::Stale);
        }
        self.live.insert(
            h.lease,
            Live {
                task: task.clone(),
                grant: grant.clone(),
                admission: admission.clone(),
                selection: pending.selection,
                monotonic_deadline: mono_deadline,
                owner_expires_ms,
                local_start: false,
                local_delivery: None,
            },
        );
        Ok(AdmissionOutcome::Pending(h))
    }
    fn quarantine_key(&mut self, key: &IdempotencyKey) -> Result<()> {
        let mut next = self.store.state.clone();
        quarantine(next.row_mut(key).ok_or(Error::Missing)?)?;
        self.commit(next)
    }
    fn bound_hold(&self, hold: &Hold, l: &Live, now: u64) -> Result<()> {
        self.bound_hold_inner(hold, l, now, false)
    }
    fn bound_hold_inner(
        &self,
        hold: &Hold,
        l: &Live,
        now: u64,
        allow_refresh_wait: bool,
    ) -> Result<()> {
        self.registry.pair(&l.task, &l.grant, &l.admission, now)?;
        hold.bind(&l.admission.body)?;
        let row = self.store.state.row(&hold.key).ok_or(Error::Missing)?;
        if row.active() != Some(hold)
            || row.admission.as_ref() != Some(&l.admission)
            || row.owner_session != l.grant.body.session
            || matches!(
                row.entry.state,
                TaskState::Unknown | TaskState::CancelRequested
            )
            || self.last_mono >= l.monotonic_deadline
            || now >= l.admission.body.dispatch_deadline_ms
            || now >= self.registry.live(now)?
        {
            return Err(Error::Stale);
        }
        if self.registry.evidence.invocation_revocation(
            &row.invocation_records()?,
            self.registry.revision,
            self.registry.confirmed_through_ms,
            now,
        )? != InvocationRevocation::Clear
        {
            return Err(Error::Unauthorized);
        }
        if let Some(i) = &row.intent {
            i.live_start(now)?
        }
        let (s, w) = self.session_for_domain(hold.placement.worker, &hold.key.domain, now)?;
        if s.handle.connection != hold.placement.connection
            || s.handle.epoch != hold.placement.epoch
            || Some(s.key) != row.worker_key
            || digest(&w.inventory)? != hold.placement.inventory_digest
            || s.snapshot.topology_digest != hold.placement.topology_digest
            || s.snapshot.node_policy_digest != hold.placement.node_policy_digest
            || s.snapshot.node_policy_rev != hold.placement.node_policy_rev
            || w.provider_policy != l.selection.provider_policy
            || digest(self.registry.policy(&hold.key.domain)?)? != l.admission.body.policy_digest
        {
            return Err(Error::Unauthorized);
        }
        let p = self
            .registry
            .profiles
            .get(&hold.profile.identity)
            .ok_or(Error::Unauthorized)?;
        if p.profile != l.selection.profile || p.manifest != l.selection.manifest {
            return Err(Error::Unauthorized);
        }
        let x = w
            .executions
            .iter()
            .find(|x| {
                x.authorization == l.selection.authorization
                    && x.provision == l.selection.provision
                    && x.claim == hold.resources
            })
            .ok_or(Error::Unauthorized)?;
        self.registry.verify_control(&x.authorization, now)?;
        let e = w
            .executors
            .iter()
            .find(|e| *e == &l.selection.executor)
            .ok_or(Error::Unauthorized)?;
        let auth = self.registry.execution_body(x)?;
        let rule =
            w.provider_policy
                .bind(&l.admission.body, &l.task, &p.profile, &p.manifest, e, auth)?;
        e.bind_profile(&p.profile, now, l.admission.body.dispatch_deadline_ms)?;
        e.bind_guarantees(
            &effective_guarantees(&p.profile, rule, auth, &l.task.requirement.policy.duration)?,
            now,
            l.admission.body.dispatch_deadline_ms,
        )?;
        if !s.announcement.executors.0.iter().any(|r| {
            r.executor == e.executor && r.descriptor_digest == hold.placement.descriptor_digest
        }) {
            return Err(Error::Unauthorized);
        }
        self.registry.evidence.execution(
            p,
            &w.inventory,
            &s.snapshot,
            e,
            x,
            &w.provider_policy,
            &l.task,
            now,
        )?;
        let (g, u) = self.current_union(s, w, false)?;
        let own = row.charge()?;
        if !g.charges.0.contains(&own) || !u.charges.0.contains(&own) {
            return Err(Error::Corrupt);
        }
        if let Some(c) = row.positive()? {
            // A positive response is historical evidence; an older physical
            // snapshot is not a current permit. Wait for authenticated refresh.
            if s.snapshot.custody_rev < c.committed_custody_rev {
                if !allow_refresh_wait || row.intent.is_some() {
                    return Err(Error::Stale);
                }
            } else {
                if !s.snapshot.charges.charges.0.contains(&own)
                    || !s.snapshot.states.0.iter().any(|status| {
                        status.key() == own.key()
                            && match status.state {
                                // Even after persisting an unsent intent the
                                // physical charge must still be Confirmed.
                                ChargeState::Confirmed => row.barrier.as_ref().is_none_or(|b| {
                                    matches!(&b.message.body, ControlBody::ExecutionBarrier(b)
                                        if s.snapshot.custody_rev < b.barrier_custody_rev)
                                }),
                                ChargeState::Intent => {
                                    row.sent && row.intent.is_some() && row.start.is_some()
                                }
                                // A start-binding gate cannot use Running
                                // evidence to authorize another first effect.
                                _ => false,
                            }
                    })
                {
                    return Err(Error::Busy);
                }
            }
        }
        let r = remaining(&w.inventory.topology, &s.snapshot.budget, &u)?;
        for pool in &r.pools.0 {
            for axis in &pool.axes.0 {
                if matches!(axis.status, RemainingStatus::Overcommitted { .. })
                    || (hold.resources.pools.0.iter().any(|p| {
                        p.pool == pool.pool && p.axes.0.iter().any(|a| a.kind == axis.kind)
                    }) && !matches!(axis.status, RemainingStatus::Known { .. }))
                {
                    return Err(Error::Busy);
                }
            }
        }
        Ok(())
    }
    pub fn confirm_once(
        &mut self,
        task: &TaskRequest,
        grant: &SignedOwnerGrant,
        transport: &mut impl ConfirmationTransport,
    ) -> Result<ConfirmationOutcome> {
        let now = self.trusted_now()?;
        self.registry.owner(task, grant, now)?;
        let row = self
            .store
            .state
            .row(&task.key)
            .ok_or(Error::Missing)?
            .clone();
        let hold = row.active().ok_or(Error::Missing)?.clone();
        let l = self.live.get(&hold.lease).ok_or(Error::Stale)?.clone();
        if l.task != *task
            || l.grant != *grant
            || row.confirm_sent
            || row.entry.state != TaskState::Pending
        {
            return Err(Error::Conflict);
        }
        self.bound_hold(&hold, &l, now)?;
        let session = self
            .sessions
            .get(&hold.placement.worker)
            .ok_or(Error::Stale)?;
        let session_mono = session.monotonic_deadline;
        let session_end = self.start_session_end(session, &hold.key.domain)?;
        if session.snapshot != l.selection.snapshot {
            return Err(Error::Stale);
        }
        let request = row.confirm_request.as_ref().ok_or(Error::Corrupt)?;
        self.registry.verify_control(request, now)?;
        let mut next = self.store.state.clone();
        next.row_mut(&task.key).ok_or(Error::Missing)?.confirm_sent = true;
        self.commit_live_bounded(
            next,
            l.admission.body.dispatch_deadline_ms,
            l.monotonic_deadline,
        )?;
        let now = self.trusted_now()?;
        if let Err(e) = self
            .bound_hold(&hold, &l, now)
            .and_then(|_| self.registry.verify_control(request, now).map(|_| ()))
        {
            self.quarantine_key(&task.key)?;
            return Err(e);
        }
        self.read_checkpoint()?;
        if let Err(e) = self.live_edge(
            l.admission.body.dispatch_deadline_ms.min(session_end),
            l.monotonic_deadline.min(session_mono),
        ) {
            self.quarantine_key(&task.key)?;
            return Err(e);
        }
        let response = transport.confirm(ConfirmationAssignment {
            task,
            grant,
            admission: &l.admission,
            hold: &hold,
            selection: &l.selection,
            request,
        });
        match response {
            Ok(response) => match self.record_confirmation_for(&hold, &response, None) {
                Ok(outcome) => Ok(outcome),
                Err(e) => {
                    self.quarantine_key(&task.key)?;
                    Err(e)
                }
            },
            Err(_) => {
                self.quarantine_key(&task.key)?;
                Err(Error::TransportUnknown)
            }
        }
    }
    fn record_confirmation_for(
        &mut self,
        expected: &Hold,
        signed: &SignedControl,
        recovery: Option<(&SignedRecoveryBinding, &[u8; 32])>,
    ) -> Result<ConfirmationOutcome> {
        let now = self.trusted_now()?;
        let ControlBody::NodeConfirmation(c) = &signed.message.body else {
            return Err(Error::Invalid);
        };
        if c.correlation != LeaseCorrelation::from_hold(expected)? {
            return Err(Error::Conflict);
        }
        let row = self.proof_row(&c.correlation)?.clone();
        let hold = row.active().ok_or(Error::Conflict)?;
        let original = row.confirm_request.as_ref().ok_or(Error::Corrupt)?;
        let revision = match c.recovery_fence_digest {
            Some(fence) => row.recovery_for_fence(fence)?.registry_revision,
            None => hold.placement.registry_rev,
        };
        let end = if let Some((binding, secret)) = recovery {
            self.authorize_recovery(&row, binding, secret, now)?;
            // Original role6 may have expired or its key may be retired.
            // Fresh recovery authorizes reconciliation, not new acceptance.
            binding
                .body
                .context
                .validity
                .expires_ms
                .min(self.registry.live(now)?)
        } else {
            if c.recovery_fence_digest.is_some() {
                return Err(Error::Unauthorized);
            }
            self.registry.verify_control(original, now)?;
            self.registry.verify_control(signed, now)?;
            signed
                .message
                .context
                .validity
                .expires_ms
                .min(original.message.context.validity.expires_ms)
                .min(self.registry.live(now)?)
        };
        self.store
            .state
            .history
            .verify_historical(signed, revision)?;
        if signed.message.context.validity.issued_ms > now {
            return Err(Error::Stale);
        }
        let mono = self.deadline_mono(end, now)?.min(if recovery.is_none() {
            self.live
                .get(&hold.lease)
                .map_or(u64::MAX, |l| l.monotonic_deadline)
        } else {
            u64::MAX
        });
        if let Some(old) = &row.confirmation {
            return if old == signed {
                Ok(ConfirmationOutcome::Existing)
            } else {
                Err(Error::Conflict)
            };
        }
        let a = &row.admission.as_ref().ok_or(Error::Corrupt)?.body;
        let request = row.confirm_body()?;
        c.bind(request, hold, a, row.confirmation_evidence(c)?.as_ref())?;
        if c.committed_ms > now
            || c.committed_ms > signed.message.context.validity.issued_ms
            || (!row.confirm_sent && c.recovery_fence_digest.is_none())
        {
            return Err(Error::Unauthorized);
        }
        // Historical evidence must describe an event within the original
        // authority's window, not merely carry a valid historical signature.
        if let Some(fence) = c.recovery_fence_digest {
            let attempt = row.recovery_for_fence(fence)?;
            attempt
                .fence
                .as_ref()
                .ok_or(Error::Corrupt)?
                .message
                .context
                .validity
                .live(c.committed_ms, 0)?;
            attempt
                .binding
                .body
                .context
                .validity
                .live(c.committed_ms, 0)?;
        } else {
            original.message.context.validity.live(c.committed_ms, 0)?;
        }
        let mut next = self.store.state.clone();
        next.remember_control(signed)?;
        let new = next.row_mut(&hold.key).ok_or(Error::Missing)?;
        if let Some((binding, _)) = recovery {
            if !new
                .recovery
                .iter()
                .any(|attempt| attempt.binding == *binding)
            {
                if new.recovery.len() >= MAX_RECOVERY_ATTEMPTS - 1 {
                    return Err(Error::Limit);
                }
                new.recovery.push(RecoveryAttempt {
                    binding: binding.clone(),
                    registry_revision: self.registry.revision,
                    fence: None,
                });
            }
        }
        new.confirmation = Some(signed.clone());
        let live = recovery.is_none()
            && c.outcome == ConfirmationOutcomeKind::Confirmed
            && row.entry.state == TaskState::Pending
            && self
                .live
                .get(&hold.lease)
                .is_some_and(|l| self.bound_hold(hold, l, now).is_ok());
        new.entry.state = if live {
            TaskState::Confirmed
        } else {
            TaskState::Unknown
        };
        new.entry.revision = plus(new.entry.revision, 1)?;
        self.commit_live_bounded(next, end, mono)?;
        let edge = self.live_edge(end, mono);
        if live {
            let now = match edge {
                Ok(now) => now,
                Err(e) => {
                    self.quarantine_key(&hold.key)?;
                    return Err(e);
                }
            };
            if self
                .live
                .get(&hold.lease)
                .is_none_or(|l| self.bound_hold_inner(hold, l, now, true).is_err())
            {
                self.quarantine_key(&hold.key)?;
                return Err(Error::Stale);
            }
            Ok(ConfirmationOutcome::Confirmed)
        } else if c.outcome == ConfirmationOutcomeKind::NeverConfirmed {
            edge?;
            Ok(ConfirmationOutcome::NeverConfirmed)
        } else {
            edge?;
            Ok(ConfirmationOutcome::Existing)
        }
    }
    /// Original Dd and optional cap terms are persisted with role7 before
    /// sending. Fresh reports can restrict start, never change the intent.
    pub fn dispatch_once(
        &mut self,
        task: &TaskRequest,
        grant: &SignedOwnerGrant,
        transport: &mut impl Transport,
    ) -> Result<()> {
        let now = self.trusted_now()?;
        self.registry.owner(task, grant, now)?;
        let row = self
            .store
            .state
            .row(&task.key)
            .ok_or(Error::Missing)?
            .clone();
        let hold = row.active().ok_or(Error::Missing)?.clone();
        let l = self.live.get(&hold.lease).ok_or(Error::Stale)?.clone();
        if row.entry.state != TaskState::Confirmed
            || row.intent.is_some()
            || l.task != *task
            || l.grant != *grant
        {
            return Err(Error::Conflict);
        }
        self.bound_hold(&hold, &l, now)?;
        let confirmation = row.positive()?.ok_or(Error::Corrupt)?;
        let d = l.admission.body.dispatch_deadline_ms;
        let intent = DispatchIntent {
            correlation: LeaseCorrelation::from_hold(&hold)?,
            confirmation_digest: digest(confirmation)?,
            confirmed_custody_rev: confirmation.committed_custody_rev,
            dispatch_deadline_ms: l.admission.body.dispatch_deadline_ms,
            intent_ms: now,
            max_execution_ms: task.requirement.policy.duration.max_execution_ms,
        };
        intent.bind(
            &hold,
            &l.admission.body,
            task,
            row.confirm_body()?,
            confirmation,
        )?;
        let start = StartCommand {
            correlation: intent.correlation.clone(),
            confirmation_digest: intent.confirmation_digest,
            intent_digest: digest(&intent)?,
            dispatch_deadline_ms: intent.dispatch_deadline_ms,
            max_execution_ms: task.requirement.policy.duration.max_execution_ms,
        };
        start.bind(
            &hold,
            &l.admission.body,
            task,
            row.confirm_body()?,
            confirmation,
            &intent,
        )?;
        let signed = self.registry.sign_control(
            hold.placement.host,
            ControlBody::StartCommand(start),
            Digest(random()?),
            Validity {
                issued_ms: now,
                expires_ms: d,
            },
            now,
        )?;
        intent.bind_grant(&l.admission.body, grant)?;
        let mono = l.monotonic_deadline;
        let mut next = self.store.state.clone();
        next.remember_control(&signed)?;
        let r = next.row_mut(&task.key).ok_or(Error::Missing)?;
        r.intent = Some(intent.clone());
        r.start = Some(signed.clone());
        r.entry.state = TaskState::DispatchIntent;
        r.entry.revision = plus(r.entry.revision, 1)?;
        self.commit_live_bounded(next, d, mono)?;
        self.live
            .get_mut(&hold.lease)
            .ok_or(Error::Stale)?
            .monotonic_deadline = mono;
        let now = self.trusted_now()?;
        if self
            .bound_hold(&hold, self.live.get(&hold.lease).ok_or(Error::Stale)?, now)
            .is_err()
            || self.last_mono >= mono
        {
            self.quarantine_key(&task.key)?;
            return Err(Error::Stale);
        }
        self.read_checkpoint()?;
        let session = self
            .sessions
            .get(&hold.placement.worker)
            .ok_or(Error::Stale)?;
        let session_mono = session.monotonic_deadline;
        let session_end = self.start_session_end(session, &hold.key.domain)?;
        if let Err(e) = self.live_edge(d.min(session_end), mono.min(session_mono)) {
            self.quarantine_key(&task.key)?;
            return Err(e);
        }
        let result = transport.enqueue(Assignment {
            task,
            grant,
            admission: &l.admission,
            hold: &hold,
            selection: &l.selection,
            confirm_request: row.confirm_request.as_ref().ok_or(Error::Corrupt)?,
            confirmation: row.confirmation.as_ref().ok_or(Error::Corrupt)?,
            intent: &intent,
            start: &signed,
        });
        if result.is_err() {
            self.quarantine_key(&task.key)?;
            return Err(Error::TransportUnknown);
        }
        let now = self.trusted_now()?;
        let mut next = self.store.state.clone();
        let r = next.row_mut(&task.key).ok_or(Error::Missing)?;
        r.sent = true;
        r.entry.state = if now >= d || self.last_mono >= mono || r.entry.state == TaskState::Unknown
        {
            TaskState::Unknown
        } else {
            TaskState::Dispatched
        };
        r.entry.revision = plus(r.entry.revision, 1)?;
        let unknown = r.entry.state == TaskState::Unknown;
        self.commit(next)?;
        if unknown {
            Err(Error::TransportUnknown)
        } else if self.live_edge(d, mono).is_err() {
            self.quarantine_key(&task.key)?;
            Err(Error::TransportUnknown)
        } else {
            Ok(())
        }
    }
    pub fn entry(
        &mut self,
        task: &TaskRequest,
        grant: &SignedOwnerGrant,
    ) -> Result<Option<JournalEntry>> {
        let now = self.trusted_now()?;
        self.registry.owner(task, grant, now)?;
        let Some(r) = self.store.state.row(&task.key) else {
            return Ok(None);
        };
        if r.entry.semantic_digest != task.semantic_digest()?
            || r.owner_session != grant.body.session
        {
            return Err(Error::Unauthorized);
        }
        Ok(Some(r.entry.clone()))
    }
    fn cancel_body(row: &Row) -> Result<CancelCommand> {
        let hold = row.active().ok_or(Error::Conflict)?;
        let confirmation = row.positive()?;
        let body = CancelCommand {
            correlation: LeaseCorrelation::from_hold(hold)?,
            confirmation_digest: confirmation.map(digest).transpose()?,
            intent_digest: row.intent.as_ref().map(digest).transpose()?,
            request: RequestId(random()?),
        };
        body.bind(hold, confirmation, row.intent.as_ref())?;
        Ok(body)
    }
    fn signed_cancel(&self, body: CancelCommand, now: u64, end: u64) -> Result<SignedControl> {
        self.registry.sign_control(
            body.correlation.placement.host,
            ControlBody::CancelCommand(body),
            Digest(random()?),
            Validity {
                issued_ms: now,
                expires_ms: end,
            },
            now,
        )
    }
    fn commit_cancel(&mut self, signed: &SignedControl, end: u64, mono: u64) -> Result<()> {
        let ControlBody::CancelCommand(body) = &signed.message.body else {
            return Err(Error::Invalid);
        };
        let mut next = self.store.state.clone();
        next.remember_control(signed)?;
        let r = next.row_mut(&body.correlation.key).ok_or(Error::Missing)?;
        body.bind(
            r.active().ok_or(Error::Conflict)?,
            r.positive()?,
            r.intent.as_ref(),
        )?;
        r.stop_requested = true;
        r.entry.state = TaskState::CancelRequested;
        r.entry.revision = plus(r.entry.revision, 1)?;
        self.commit_live_bounded(next, end, mono)?;
        self.live_edge(end, mono)?;
        Ok(())
    }
    /// Fresh owner consent for the original invocation. The historical
    /// owner session and start TTL need not still be live.
    pub fn cancel(
        &mut self,
        task: &TaskRequest,
        grant: &SignedOwnerGrant,
    ) -> Result<SignedControl> {
        let now = self.trusted_now()?;
        let owner_end = self.registry.owner(task, grant, now)?;
        let row = self.store.state.row(&task.key).ok_or(Error::Missing)?;
        if row.entry.semantic_digest != task.semantic_digest()? {
            return Err(Error::Unauthorized);
        }
        let end = owner_end
            .min(grant.body.context.validity.expires_ms)
            .min(self.registry.live(now)?)
            .min(plus(now, 10_000)?);
        let mono = self.deadline_mono(end, now)?;
        let signed = self.signed_cancel(Self::cancel_body(row)?, now, end)?;
        self.commit_cancel(&signed, end, mono)?;
        Ok(signed)
    }
    /// Same role8, no alternate wire or caller assertion. The privileged
    /// adapter authenticates the actual provider administrator and current
    /// delegated cancellation authority over the exact historical invocation.
    /// A failed outer gate may retain a stop request, but never exposes a
    /// command or releases G. Node independently validates current authority.
    pub fn cancel_provider(
        &mut self,
        correlation: &LeaseCorrelation,
        authority: &mut impl ProviderCancelAuthority,
    ) -> Result<SignedControl> {
        let checkpoint = self.read_checkpoint()?;
        self.trusted_now()?;
        let row = self.proof_row(correlation)?.clone();
        let original = row.invocation_records()?;
        let provider = self
            .registry
            .worker_by_host(correlation.placement.host)?
            .provider_policy
            .clone();
        let command = Self::cancel_body(&row)?;
        let mut accepted = None;
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            authority.with_cancel(&original, &provider, &command, |access| {
                let floor = self.trusted_now()?;
                let mono_floor = self.last_mono;
                let first = access.revalidate(&original, &provider, &command, &checkpoint)?;
                if self.read_checkpoint()? != checkpoint {
                    return Err(Error::Corrupt);
                }
                let now = self.trusted_now()?;
                Self::check_read_time(first, floor, now)?;
                let end = first
                    .expires_ms
                    .min(self.registry.live(now)?)
                    .min(plus(now, 10_000)?);
                let mono = plus(
                    mono_floor,
                    end.checked_sub(first.observed_ms).ok_or(Error::Stale)?,
                )?;
                let signed = self.signed_cancel(command.clone(), now, end)?;
                let second_floor = self.live_edge(end, mono)?;
                let second_mono_floor = self.last_mono;
                let second = access.revalidate(&original, &provider, &command, &checkpoint)?;
                if self.read_checkpoint()? != checkpoint {
                    return Err(Error::Corrupt);
                }
                let now = self.live_edge(end, mono)?;
                Self::check_read_time(second, second_floor, now)?;
                // The already signed horizon may not exceed the fresh authority.
                if second.expires_ms < end {
                    return Err(Error::Stale);
                }
                let mono = mono.min(plus(
                    second_mono_floor,
                    end.checked_sub(second.observed_ms).ok_or(Error::Stale)?,
                )?);
                self.commit_cancel(&signed, end, mono)?;
                let committed = self.read_checkpoint()?;
                let third_floor = self.live_edge(end, mono)?;
                let third = access.revalidate(&original, &provider, &command, &committed)?;
                let now = self.live_edge(end, mono)?;
                Self::check_read_time(third, third_floor, now)?;
                if third.expires_ms < end || self.read_checkpoint()? != committed {
                    return Err(Error::Stale);
                }
                accepted = Some((signed, end, mono, committed));
                Ok(())
            })
        }));
        // Do not overwrite an externally replaced durable snapshot even if
        // the authority omitted or suppressed the callback.
        let current = self.read_checkpoint()?;
        result.map_err(|_| Error::Unauthorized)??;
        let (signed, end, mono, committed) = accepted.ok_or(Error::Unauthorized)?;
        if current != committed {
            self.store.poison();
            return Err(Error::Corrupt);
        }
        self.live_edge(end, mono)?;
        Ok(signed)
    }
    /// Watchdog only marks uncertainty. No release based on timeout, EOF,
    /// local clock, registry revocation, cancellation or missing N.
    pub fn watchdog(&mut self) -> Result<usize> {
        let now = self.now()?;
        let mut next = self.store.state.clone();
        let mut count = 0;
        for row in &mut next.rows {
            let Some(h) = row.active() else { continue };
            let old_state = row.entry.state;
            let old_stop = row.stop_requested;
            if let Some(s) = &row.barrier {
                let ControlBody::ExecutionBarrier(b) = &s.message.body else {
                    return Err(Error::Corrupt);
                };
                let revoked = if self.trust_blocked {
                    Err(Error::Stale)
                } else {
                    self.registry.evidence.invocation_revocation(
                        &row.invocation_records()?,
                        self.registry.revision,
                        self.registry.confirmed_through_ms,
                        now,
                    )
                };
                if matches!(revoked, Ok(InvocationRevocation::ExplicitlyRevoked))
                    || b.runtime_deadline_ms.is_some_and(|d| now >= d)
                {
                    row.stop_requested = true;
                    quarantine(row)?;
                } else if revoked.is_err() {
                    if row.task.as_ref().is_some_and(|t| {
                        t.requirement.policy.continuation == ContinuationMode::StopOnAuthorityLoss
                    }) {
                        row.stop_requested = true;
                    }
                    quarantine(row)?;
                }
            } else if !matches!(
                row.entry.state,
                TaskState::Unknown | TaskState::CancelRequested
            ) && (self.trust_blocked
                || self
                    .live
                    .get(&h.lease)
                    .is_none_or(|l| self.bound_hold_inner(h, l, now, true).is_err()))
            {
                quarantine(row)?;
            }
            if old_stop != row.stop_requested && old_state == row.entry.state {
                row.entry.revision = plus(row.entry.revision, 1)?;
            }
            if old_stop != row.stop_requested || old_state != row.entry.state {
                count += 1;
            }
        }
        if count > 0 {
            self.commit(next)?
        }
        Ok(count)
    }
    pub fn cancellation_requests(&self) -> Result<Vec<LeaseCorrelation>> {
        self.store.check()?;
        self.store
            .state
            .rows
            .iter()
            .filter(|r| {
                if r.stop_requested || r.entry.state == TaskState::CancelRequested {
                    return true;
                }
                if r.entry.state != TaskState::Unknown {
                    return false;
                }
                match &r.barrier {
                    None => true,
                    Some(s) => match &s.message.body {
                        ControlBody::ExecutionBarrier(b) => {
                            b.runtime_deadline_ms.is_some_and(|d| self.last_now >= d)
                                || r.task.as_ref().is_some_and(|t| {
                                    t.requirement.policy.continuation
                                        == ContinuationMode::StopOnAuthorityLoss
                                })
                        }
                        _ => false,
                    },
                }
            })
            .filter_map(Row::active)
            .map(|h| LeaseCorrelation::from_hold(h).map_err(Into::into))
            .collect()
    }
    fn authorize_recovery(
        &self,
        row: &Row,
        binding: &SignedRecoveryBinding,
        secret: &[u8; 32],
        now: u64,
    ) -> Result<()> {
        binding.validate()?;
        let h = row.active().ok_or(Error::Missing)?;
        if recovery_commitment(secret) != h.recovery_commitment {
            return Err(Error::Unauthorized);
        }
        self.registry.verify(
            &binding.body,
            &binding.body.context,
            &binding.signature,
            now,
        )?;
        binding.body.bind(
            h,
            row.positive()?,
            row.intent.as_ref(),
            row.barrier.as_ref(),
            row.start_records()?.as_ref(),
            self.registry.policy(&h.key.domain)?,
            now,
        )?;
        Ok(())
    }
    /// Post-expiry fencing is a new recovery authority, never renewed role5.
    /// Each fresh attempt is persisted before the one send; exact previous
    /// attempts remain available to correlate delayed historical evidence.
    pub fn fence_never_confirmed(
        &mut self,
        binding: &SignedRecoveryBinding,
        secret: &[u8; 32],
        transport: &mut impl RecoveryTransport,
    ) -> Result<ConfirmationOutcome> {
        let now = self.trusted_now()?;
        let row = self.proof_row(&binding.body.correlation)?.clone();
        self.authorize_recovery(&row, binding, secret, now)?;
        if row.confirmation.is_some()
            || row.intent.is_some()
            || row.barrier.is_some()
            || row.recovery.len() >= MAX_RECOVERY_ATTEMPTS - 2
        {
            return Err(Error::Conflict);
        }
        if row.recovery.iter().any(|a| a.binding == *binding) {
            return Err(Error::Replay);
        }
        let hold = row.active().ok_or(Error::Missing)?;
        let a = &row.admission.as_ref().ok_or(Error::Corrupt)?.body;
        let request = row.confirm_body()?;
        let fence = RecoveryFenceRequest {
            correlation: LeaseCorrelation::from_hold(hold)?,
            confirm_request_digest: digest(request)?,
            recovery_binding_digest: digest(binding)?,
        };
        fence.bind(
            hold,
            a,
            request,
            binding,
            self.registry.policy(&hold.key.domain)?,
            now,
        )?;
        let end = binding
            .body
            .context
            .validity
            .expires_ms
            .min(self.registry.live(now)?);
        let signed = self.registry.sign_control(
            hold.placement.host,
            ControlBody::RecoveryFenceRequest(fence),
            Digest(random()?),
            Validity {
                issued_ms: now,
                expires_ms: end,
            },
            now,
        )?;
        let mut next = self.store.state.clone();
        next.remember_control(&signed)?;
        let r = next.row_mut(&hold.key).ok_or(Error::Missing)?;
        quarantine(r)?;
        r.recovery.push(RecoveryAttempt {
            binding: binding.clone(),
            registry_revision: self.registry.revision,
            fence: Some(signed.clone()),
        });
        let mono = self.deadline_mono(end, now)?;
        self.commit_live_bounded(next, end, mono)?;
        let now = self.live_edge(end, mono)?;
        self.registry.verify_control(&signed, now)?;
        self.authorize_recovery(&row, binding, secret, now)?;
        self.live_edge(end, mono)?;
        let response = transport
            .fence_never_confirmed(RecoveryAssignment {
                hold,
                confirm_request: row.confirm_request.as_ref().ok_or(Error::Corrupt)?,
                recovery: binding,
                fence: &signed,
            })
            .map_err(|_| Error::TransportUnknown)?;
        self.record_confirmation_for(hold, &response, Some((binding, secret)))
    }
    /// Fresh authenticated confirmation received after an uncertain send.
    /// No transition to a dispatch-capable state is possible here.
    pub fn recover_confirmation(
        &mut self,
        signed: &SignedControl,
        binding: &SignedRecoveryBinding,
        secret: &[u8; 32],
    ) -> Result<ConfirmationOutcome> {
        let now = self.trusted_now()?;
        let row = self.proof_row(&binding.body.correlation)?;
        self.authorize_recovery(row, binding, secret, now)?;
        let ControlBody::NodeConfirmation(c) = &signed.message.body else {
            return Err(Error::Invalid);
        };
        if c.correlation != binding.body.correlation {
            return Err(Error::Conflict);
        }
        let hold = row.active().ok_or(Error::Missing)?.clone();
        self.record_confirmation_for(&hold, signed, Some((binding, secret)))
    }
    /// Persist the original Node role14 receipt, never a new start or a
    /// Running assertion. A delayed receipt uses fresh exact recovery authority.
    pub fn record_barrier(
        &mut self,
        signed: &SignedControl,
        recovery: Option<(&SignedRecoveryBinding, &[u8; 32])>,
    ) -> Result<()> {
        let now = self.trusted_now()?;
        let ControlBody::ExecutionBarrier(b) = &signed.message.body else {
            return Err(Error::Invalid);
        };
        let row = self.proof_row(&b.correlation)?.clone();
        let hold = row.active().ok_or(Error::Conflict)?;
        let original = row.start_records()?.ok_or(Error::Conflict)?;
        ExecutionBarrier::bind_signed(signed, &original, now)?;
        self.store
            .state
            .history
            .verify_historical(signed, hold.placement.registry_rev)?;
        let end = if let Some((binding, secret)) = recovery {
            self.authorize_recovery(&row, binding, secret, now)?;
            binding
                .body
                .context
                .validity
                .expires_ms
                .min(self.registry.live(now)?)
        } else {
            self.registry.verify_control(signed, now)?;
            signed
                .message
                .context
                .validity
                .expires_ms
                .min(self.registry.live(now)?)
        };
        if let Some(old) = &row.barrier {
            return if old == signed {
                Ok(())
            } else {
                Err(Error::Conflict)
            };
        }
        let mono = self.deadline_mono(end, now)?;
        let mut next = self.store.state.clone();
        next.remember_control(signed)?;
        let r = next.row_mut(&hold.key).ok_or(Error::Missing)?;
        if let Some((binding, _)) = recovery {
            if !r.recovery.iter().any(|a| a.binding == *binding) {
                if r.recovery.len() >= MAX_RECOVERY_ATTEMPTS - 1 {
                    return Err(Error::Limit);
                }
                r.recovery.push(RecoveryAttempt {
                    binding: binding.clone(),
                    registry_revision: self.registry.revision,
                    fence: None,
                });
            }
        }
        r.barrier = Some(signed.clone());
        r.entry.revision = plus(r.entry.revision, 1)?;
        self.commit_live_bounded(next, end, mono)?;
        self.live_edge(end, mono)?;
        Ok(())
    }
    /// Accept exact independently signed proof of physical stop/no-effect.
    /// The configured role authority must verify actual original custody and
    /// evidence before signing. A report or lost response is not a proof.
    pub fn settle(
        &mut self,
        proof: ReleaseProof,
        recovery: Option<(&SignedRecoveryBinding, &[u8; 32])>,
    ) -> Result<SignedControl> {
        let now = self.trusted_now()?;
        let row = self.proof_row(proof.correlation()?)?.clone();
        if row.receipt.is_some() {
            return Err(Error::Conflict);
        } // authenticated readback, not fresh settlement
        let hold = row.active().ok_or(Error::Missing)?.clone();
        self.registry.verify_control(proof.signed(), now)?;
        let g = self
            .store
            .state
            .ledger(hold.placement.host, hold.placement.topology_digest)?;
        if !g.charges.0.contains(&row.charge()?) {
            return Err(Error::Corrupt);
        }
        let mut next = self.store.state.clone();
        let recovery_required = matches!(proof, ReleaseProof::Recovery(_));
        let no_dispatch_recovery = matches!(proof, ReleaseProof::NeverDispatched(_))
            && row.positive()?.is_some()
            && recovery.is_some();
        if recovery_required || no_dispatch_recovery {
            let (b, secret) = recovery.ok_or(Error::Unauthorized)?;
            self.authorize_recovery(&row, b, secret, now)?;
            if !row.recovery.iter().any(|a| a.binding == *b) {
                if row.recovery.len() >= MAX_RECOVERY_ATTEMPTS {
                    return Err(Error::Limit);
                }
                next.row_mut(&hold.key)
                    .ok_or(Error::Missing)?
                    .recovery
                    .push(RecoveryAttempt {
                        binding: b.clone(),
                        registry_revision: self.registry.revision,
                        fence: None,
                    });
            }
        } else if recovery.is_some() {
            return Err(Error::Invalid);
        }
        if no_dispatch_recovery {
            next.row_mut(&hold.key)
                .ok_or(Error::Missing)?
                .proof_recovery = Some(digest(recovery.ok_or(Error::Unauthorized)?.0)?);
        }
        let rr = next.row(&hold.key).ok_or(Error::Missing)?;
        proof.matches_hold(&hold, &rr.release_records(&proof)?)?;
        // Current signature/scope was verified above. Direct proofs still
        // require the original (or role13 fence) authority. A positive
        // no-effect recovery instead binds the fresh role11 proof to its
        // exact authenticated recovery attempt; the original role6 stays
        // historical. Use the same revision selection on durable readback.
        if !recovery_required {
            next.history.verify_historical(
                proof.signed(),
                rr.direct_or_recovered_proof_revision(&proof)?,
            )?;
        }
        let (confirmation_digest, intent_digest, rev, terminal) = match &proof.signed().message.body
        {
            ControlBody::TerminalAck(a) => (
                Some(a.confirmation_digest),
                Some(a.intent_digest),
                a.stopped_custody_rev,
                match a.terminal {
                    TerminalState::Completed => TaskState::Completed,
                    TerminalState::Partial => TaskState::Partial,
                    TerminalState::Failed => TaskState::Failed,
                    TerminalState::Cancelled => TaskState::Cancelled,
                },
            ),
            ControlBody::Reconciliation(r) => (
                Some(r.confirmation_digest),
                r.intent_digest,
                r.stopped_custody_rev,
                TaskState::Unknown,
            ),
            ControlBody::NoDispatchProof(n) => (
                n.confirmation_digest,
                n.intent_digest,
                n.stopped_custody_rev,
                TaskState::Cancelled,
            ),
            _ => return Err(Error::Invalid),
        };
        let (evidence, evidence_digest) = proof.evidence()?;
        let receipt = SettlementReceipt {
            correlation: LeaseCorrelation::from_hold(&hold)?,
            confirmation_digest,
            intent_digest,
            start_evidence_digest: row.barrier.as_ref().map(digest).transpose()?,
            receipt: ReceiptId(random()?),
            proof_digest: proof.proof_digest()?,
            evidence_digest,
            evidence,
            stopped_custody_rev: rev,
            settled_ms: now,
        };
        receipt.matches_proof(&proof)?;
        let end = proof
            .signed()
            .message
            .context
            .validity
            .expires_ms
            .min(self.registry.live(now)?)
            .min(recovery.map_or(u64::MAX, |(b, _)| b.body.context.validity.expires_ms));
        let signed = self.registry.sign_control(
            hold.placement.host,
            ControlBody::SettlementReceipt(receipt),
            Digest(random()?),
            Validity {
                issued_ms: now,
                expires_ms: end,
            },
            now,
        )?;
        next.remember_control(proof.signed())?;
        next.remember_control(&signed)?;
        let r = next.row_mut(&hold.key).ok_or(Error::Missing)?;
        r.entry.state = terminal;
        r.entry.revision = plus(r.entry.revision, 1)?;
        r.proof = Some(proof);
        r.receipt = Some(signed.clone());
        let mono = self.deadline_mono(end, now)?;
        self.commit_live_bounded(next, end, mono)?;
        self.live.remove(&hold.lease);
        self.live_edge(end, mono)?;
        Ok(signed)
    }
}

#[cfg(test)]
mod offer_time_tests {
    use super::*;

    #[test]
    fn observation_anchor_arithmetic_is_checked() {
        let cap = Grid::<SystemClock>::observation_mono_cap;
        assert_eq!(cap(10_500, 500, 10_100).unwrap(), 100);
        assert_eq!(cap(10_500, 500, 10_500).unwrap(), 500);
        assert!(cap(10_500, 500, 9_999).is_err());
        assert!(cap(10_500, 500, 10_501).is_err());
        assert!(cap(10_500, 99, 10_100).is_err());
    }
}
