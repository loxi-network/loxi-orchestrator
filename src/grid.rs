use crate::{
    auth::*,
    store::{quarantine, Row, State, Store, MAX_NONCES, MAX_ROWS},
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
pub struct RegistrationChallenge {
    pub grid: ServiceId,
    pub worker: WorkerId,
    pub connection: ConnectionId,
    pub nonce: Digest,
    pub expires_ms: u64,
}
pub fn registration_message(
    c: &RegistrationChallenge,
    announcement: &WorkerAnnouncement,
) -> Result<Vec<u8>> {
    let body = encode(announcement)?;
    let mut out = b"LOXI-GRID-REGISTER\0\x01".to_vec();
    out.extend(c.grid.0);
    out.extend(c.worker.0);
    out.extend(c.connection.0);
    out.extend(c.nonce.0);
    out.extend(c.expires_ms.to_be_bytes());
    out.extend((body.len() as u32).to_be_bytes());
    out.extend(body);
    Ok(out)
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
pub fn heartbeat_message(grid: ServiceId, handle: &SessionHandle, sequence: u64) -> Vec<u8> {
    let mut out = b"LOXI-GRID-HEARTBEAT\0\x01".to_vec();
    out.extend(grid.0);
    out.extend(handle.worker.0);
    out.extend(handle.epoch.0);
    out.extend(handle.report.0);
    out.extend(handle.connection.0);
    out.extend(sequence.to_be_bytes());
    out
}
#[derive(Clone)]
struct Session {
    handle: SessionHandle,
    announcement: WorkerAnnouncement,
    original_observation: GridObservation,
    observation: GridObservation,
    key: Digest,
    sequence: u64,
}
#[derive(Clone)]
struct Candidate {
    worker: WorkerId,
    claim: ResourceClaim,
    affinity: usize,
}
#[derive(Clone)]
struct Pending {
    body: Admission,
    observation: GridObservation,
}
#[derive(Clone)]
struct Live {
    task: TaskRequest,
    grant: SignedOwnerGrant,
    admission: SignedAdmission,
    observation: GridObservation,
    monotonic_deadline: Option<u64>,
    local_start: bool,
    local_delivery: Option<live_gate::LocalDelivery>,
    // Secret only held in memory; commitment alone is persisted.
    recovery_secret: [u8; 32],
}
/// Borrowed dispatch envelope: transport must route to exactly the authenticated
/// connection and durably dedup at the worker; no retry is granted here.
pub struct Assignment<'a> {
    pub task: &'a TaskRequest,
    pub grant: &'a SignedOwnerGrant,
    pub admission: &'a SignedAdmission,
    pub hold: &'a Hold,
    pub intent: &'a DispatchIntent,
    pub recovery_secret: &'a [u8; 32],
}
pub trait Transport {
    /// Must perform at most one enqueue attempt on the exact connection.
    /// Any error or uncertain outcome is conservatively treated as unknown.
    fn enqueue(&mut self, assignment: Assignment<'_>) -> std::result::Result<(), ()>;
}
/// Privileged read authorization scope, not a credential or wire envelope.
/// The gate must authenticate the actual caller and exact session independently.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReadScope {
    WorkerIdle(SessionHandle),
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
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkerObservation {
    pub inventory: ResourceInventory,
    pub announcement: WorkerAnnouncement,
    /// Exact original registration Idle frame, not a new assertion of Idle.
    pub original: GridObservation,
    pub current: GridObservation,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeldObservation {
    pub registration: WorkerObservation,
    /// Exact original signed-admission observation; distinct from registration.
    pub original_idle: GridObservation,
    pub hold: Hold,
    pub intent: DispatchIntent,
    pub owner_session: Digest,
    pub owner_expires_ms: u64,
    pub policy: DomainPolicy,
    pub profile: ProfileIdentity,
    pub offer: Offer,
    pub runtime_deadline_ms: u64,
    pub now_ms: u64,
    pub confirmed_through_ms: u64,
    pub revocation: RevocationFreshness,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SettlementReadback {
    pub proof: ReleaseProof,
    pub receipt: SettlementReceipt,
}
/// Historical status only, never an AdmissionOutcome::Held or dispatch right.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnerReadback {
    pub entry: JournalEntry,
    pub correlation: Option<LeaseCorrelation>,
    pub settlement: Option<SettlementReadback>,
}
/// Single-writer in-process infrastructure service. Wrap in a mutex if used by
/// multiple threads; do not release the lock across dispatch or registry updates.
/// Network framing/worker adapter are separate future boundaries.
pub struct Grid<C: Clock> {
    store: Store,
    registry: Registry,
    clock: C,
    last_now: u64,
    last_mono: u64,
    trust_blocked: bool,
    sessions: BTreeMap<WorkerId, Session>,
    challenges: BTreeMap<WorkerId, RegistrationChallenge>,
    proposals: BTreeMap<LeaseId, Pending>,
    live: BTreeMap<LeaseId, Live>,
    local_tickets: BTreeMap<(AuthorityId, TicketId), live_gate::TicketRecord>,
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
    fn guarded_read<T>(
        &mut self,
        scope: &ReadScope,
        authority: &mut impl ReadAuthority,
        read: impl Fn(&Self, u64) -> Result<T>,
    ) -> Result<T> {
        let checkpoint = self.read_checkpoint()?;
        let floor = self.trusted_now()?;
        let mono_floor = self.last_mono;
        let mut captured = None;
        let gate_result = authority.with_read(scope, |access| {
            let first = access.revalidate(scope, &checkpoint)?;
            if self.read_checkpoint()? != checkpoint {
                return Err(Error::Corrupt);
            }
            let now = self.trusted_now()?;
            Self::check_read_time(first, floor, now)?;
            // Validate the exact private selection before the second gate.
            read(self, now)?;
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
            captured = Some((
                first,
                second,
                second_floor,
                second_mono_floor,
                read(self, now)?,
            ));
            Ok(())
        });
        // Authorization failure or an omitted callback cannot excuse a loss
        // of durable custody. Check before propagating any gate result or
        // sampling time (which could itself persist a trust closure).
        let after_gate = self.read_checkpoint()?;
        gate_result?;
        let (first, second, second_floor, second_mono_floor, value) =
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
        // Recheck local deadlines after the outer gate. Only return the
        // actual value materialized within the authorized callback.
        read(self, now)?;
        Ok(value)
    }
    fn observation_session(
        &self,
        handle: &SessionHandle,
        now: u64,
    ) -> Result<(&Session, &WorkerPolicy)> {
        let s = self
            .sessions
            .get(&handle.worker)
            .ok_or(Error::Unauthorized)?;
        let w = self
            .registry
            .workers
            .get(&handle.worker)
            .ok_or(Error::Unauthorized)?;
        if &s.handle != handle
            || s.key != PublicKey::Ed25519(w.worker_key).fingerprint()
            || s.observation.inventory_digest != digest(&w.inventory)?
            || s.observation.announcement_digest != digest(&s.announcement)?
            || w.domains.is_empty()
            || !s
                .announcement
                .declared_profiles
                .0
                .iter()
                .all(|p| w.profiles.contains(p))
            || !s.announcement.declared_capabilities.0.iter().all(|cap| {
                w.domains.contains(&cap.domain)
                    && self
                        .registry
                        .policies
                        .get(&cap.domain)
                        .is_some_and(|p| p.capabilities.0.contains(cap))
            })
        {
            return Err(Error::Unauthorized);
        }
        w.inventory.validity.live(now, 0)?;
        for domain in &w.domains {
            let policy = self.registry.policy(domain)?;
            s.observation.live(
                now,
                policy.freshness.report_ttl_ms,
                policy.freshness.heartbeat_ttl_ms,
            )?;
        }
        Ok((s, w))
    }
    fn worker_view(
        s: &Session,
        w: &WorkerPolicy,
        availability: Availability,
        now: u64,
    ) -> WorkerObservation {
        let mut current = s.observation.clone();
        current.availability = availability;
        current.observed_ms = now;
        WorkerObservation {
            inventory: w.inventory.clone(),
            announcement: s.announcement.clone(),
            original: s.original_observation.clone(),
            current,
        }
    }
    /// Exact original registration and current Idle observation. No reservation.
    /// Conservatively refuse Idle if any advertised claim overlaps an active hold.
    pub fn observe_idle(
        &mut self,
        handle: &SessionHandle,
        authority: &mut impl ReadAuthority,
    ) -> Result<WorkerObservation> {
        self.guarded_read(
            &ReadScope::WorkerIdle(handle.clone()),
            authority,
            |grid, now| {
                let (s, w) = grid.observation_session(handle, now)?;
                if !w.claims.iter().any(|claim| {
                    claim
                        .slices
                        .0
                        .iter()
                        .all(|slice| s.announcement.declared_resources.0.contains(slice))
                }) || w
                    .claims
                    .iter()
                    .any(|claim| grid.store.state.overlap(handle.worker, claim, None))
                {
                    return Err(Error::Busy);
                }
                Ok(Self::worker_view(s, w, Availability::Idle, now))
            },
        )
    }
    /// Current exact dispatched/intent-held evidence. No recovery-only or
    /// quarantined row may become a live observation; F2 must revalidate at
    /// the actual invocation boundary, not reuse this detached read.
    pub fn observe_held(
        &mut self,
        handle: &SessionHandle,
        expected: &LeaseCorrelation,
        authority: &mut impl ReadAuthority,
    ) -> Result<HeldObservation> {
        self.guarded_read(
            &ReadScope::WorkerHeld(expected.clone()),
            authority,
            |grid, now| {
                let (s, w) = grid.observation_session(handle, now)?;
                let row = grid.proof_row(expected)?;
                let hold = row.active().ok_or(Error::Unauthorized)?;
                if hold.worker != handle.worker
                    || hold.epoch != handle.epoch
                    || hold.report != handle.report
                    || hold.connection != handle.connection
                    || row.worker_key != Some(s.key)
                    || !matches!(
                        row.entry.state,
                        TaskState::DispatchIntent | TaskState::Dispatched
                    )
                {
                    return Err(Error::Unauthorized);
                }
                let live = grid.live.get(&hold.lease).ok_or(Error::Stale)?;
                grid.bound_hold(hold, live, now)?;
                let intent = row.intent.as_ref().ok_or(Error::Unauthorized)?;
                intent.bind(hold, &live.admission.body, now)?;
                let runtime_deadline_ms = row.runtime_deadline_ms.ok_or(Error::Corrupt)?;
                if now >= runtime_deadline_ms
                    || live.monotonic_deadline.is_none_or(|d| grid.last_mono >= d)
                    || row.owner_session != live.grant.body.session
                {
                    return Err(Error::Stale);
                }
                let profile = grid.profile(&live.task, now)?;
                let owner_expires_ms = grid.registry.owner(&live.task, &live.grant, now)?;
                Ok(HeldObservation {
                    registration: Self::worker_view(s, w, Availability::Held, now),
                    original_idle: live.observation.clone(),
                    hold: hold.clone(),
                    intent: intent.clone(),
                    owner_session: row.owner_session,
                    owner_expires_ms,
                    policy: grid.registry.policy(&hold.key.domain)?.clone(),
                    profile: profile.profile.clone(),
                    offer: profile.offer.clone(),
                    runtime_deadline_ms,
                    now_ms: now,
                    confirmed_through_ms: grid.registry.confirmed_through_ms,
                    revocation: grid.registry.revocation,
                })
            },
        )
    }
    fn original_settlement(row: &Row) -> Result<Option<SettlementReadback>> {
        match (&row.receipt, &row.proof) {
            (None, None) => Ok(None),
            (Some(receipt), Some(proof)) => {
                receipt.matches_proof(proof)?;
                proof.matches_hold(row.hold.as_ref().ok_or(Error::Corrupt)?)?;
                Ok(Some(SettlementReadback {
                    proof: proof.clone(),
                    receipt: receipt.clone(),
                }))
            }
            _ => Err(Error::Corrupt),
        }
    }
    /// Lost-admit/status lookup for the exact original authenticated owner
    /// session and semantic request. None means no observed row, never proof
    /// of no enqueue or permission to retry. No nonce or capacity is consumed.
    pub fn read_owner(
        &mut self,
        task: &TaskRequest,
        grant: &SignedOwnerGrant,
        authority: &mut impl ReadAuthority,
    ) -> Result<Option<OwnerReadback>> {
        let scope = ReadScope::Owner {
            key: task.key.clone(),
            semantic_digest: task.semantic_digest()?,
            session: grant.body.session,
        };
        self.guarded_read(&scope, authority, |grid, now| {
            grid.registry.owner(task, grant, now)?;
            let Some(row) = grid.store.state.row(&task.key) else {
                return Ok(None);
            };
            if row.owner_session != grant.body.session {
                return Err(Error::Unauthorized);
            }
            if row.entry.semantic_digest != task.semantic_digest()? {
                return Err(Error::Conflict);
            }
            Ok(Some(OwnerReadback {
                entry: row.entry.clone(),
                correlation: row
                    .hold
                    .as_ref()
                    .map(LeaseCorrelation::from_hold)
                    .transpose()?,
                settlement: Self::original_settlement(row)?,
            }))
        })
    }
    /// Historical worker-scoped readback, even after the original connection
    /// expires/reopens. Requires independently authenticated original session
    /// custody and current original worker key. Not a live registration.
    pub fn read_worker_settlement(
        &mut self,
        expected: &LeaseCorrelation,
        authority: &mut impl ReadAuthority,
    ) -> Result<Option<SettlementReadback>> {
        self.guarded_read(
            &ReadScope::WorkerSettlement(expected.clone()),
            authority,
            |grid, _| {
                let row = grid.proof_row(expected)?;
                let worker = grid
                    .registry
                    .workers
                    .get(&expected.worker)
                    .ok_or(Error::Unauthorized)?;
                if row.worker_key != Some(PublicKey::Ed25519(worker.worker_key).fingerprint()) {
                    return Err(Error::Unauthorized);
                }
                if !worker.domains.contains(&expected.key.domain) {
                    return Err(Error::Unauthorized);
                }
                grid.registry.policy(&expected.key.domain)?;
                Self::original_settlement(row)
            },
        )
    }
    pub fn create(path: &Path, registry: Registry, clock: C) -> Result<Self> {
        let now = clock.now_ms()?;
        let mono = clock.monotonic_ms()?;
        registry.validate(now)?;
        let mut store = Store::create(path)?;
        let mut state = store.state.clone();
        state.grid = Some(registry.grid);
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
            || registry.workers.values().any(|w| &w.worker_key == key)
            || registry.supervisors.values().any(|k| k == key)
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
        if store.state.grid != Some(registry.grid) {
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
        })
    }
    fn now(&mut self) -> Result<u64> {
        self.store.check()?;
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
    fn commit_live(&mut self, mut state: State, deadline: u64) -> Result<()> {
        state.last_ms = self.last_now;
        let prepared = self.store.prepare(state)?;
        if self.trusted_now()? >= deadline {
            return Err(Error::Stale);
        }
        self.store.commit_prepared(prepared)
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
        self.live.clear();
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
                if r.active().is_some() && r.entry.state != TaskState::Unknown {
                    quarantine(r)?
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
    pub fn challenge(&mut self, worker: WorkerId) -> Result<RegistrationChallenge> {
        let now = self.trusted_now()?;
        let w = self
            .registry
            .workers
            .get(&worker)
            .ok_or(Error::Unauthorized)?;
        w.inventory.validity.live(now, 0)?;
        if self
            .store
            .state
            .rows
            .iter()
            .filter_map(Row::active)
            .any(|h| h.worker == worker)
        {
            return Err(Error::Busy);
        }
        if self
            .sessions
            .get(&worker)
            .is_some_and(|s| s.observation.authenticated_until_ms > now)
        {
            return Err(Error::Busy);
        }
        self.sessions.remove(&worker);
        let c = RegistrationChallenge {
            grid: self.registry.grid,
            worker,
            connection: ConnectionId(random()?),
            nonce: Digest(random()?),
            expires_ms: plus(now, 10_000)?,
        };
        self.challenges.insert(worker, c.clone());
        Ok(c)
    }
    pub fn register(
        &mut self,
        c: &RegistrationChallenge,
        announcement: WorkerAnnouncement,
        signature: &[u8; 64],
    ) -> Result<SessionHandle> {
        let now = self.trusted_now()?;
        if self.challenges.get(&c.worker) != Some(c)
            || now >= c.expires_ms
            || c.grid != self.registry.grid
            || announcement.worker != c.worker
            || self.sessions.contains_key(&c.worker)
            || self
                .store
                .state
                .rows
                .iter()
                .filter_map(Row::active)
                .any(|h| h.worker == c.worker)
        {
            return Err(Error::Unauthorized);
        }
        let w = self
            .registry
            .workers
            .get(&c.worker)
            .ok_or(Error::Unauthorized)?;
        verify_ed(
            &w.worker_key,
            &registration_message(c, &announcement)?,
            signature,
        )?;
        w.inventory.validity.live(now, 0)?;
        if !announcement
            .declared_resources
            .0
            .iter()
            .all(|slice| w.inventory.slices.0.contains(slice))
            || !announcement
                .declared_profiles
                .0
                .iter()
                .all(|id| w.profiles.contains(id))
            || !announcement.declared_capabilities.0.iter().all(|cap| {
                w.domains.contains(&cap.domain)
                    && self
                        .registry
                        .policies
                        .get(&cap.domain)
                        .is_some_and(|p| p.capabilities.0.contains(cap))
            })
        {
            return Err(Error::Unauthorized);
        }
        let handle = SessionHandle {
            worker: c.worker,
            epoch: announcement.epoch,
            report: announcement.report,
            connection: c.connection,
        };
        let observation = GridObservation {
            worker: c.worker,
            epoch: announcement.epoch,
            report: announcement.report,
            connection: c.connection,
            grid: self.registry.grid,
            announcement_digest: digest(&announcement)?,
            inventory_digest: digest(&w.inventory)?,
            authenticated_until_ms: plus(now, MAX_HEARTBEAT_TTL_MS)?
                .min(w.inventory.validity.expires_ms),
            reported_ms: now,
            heartbeat_ms: now,
            observed_ms: now,
            availability: Availability::Idle,
        };
        observation.validate()?;
        let session = Session {
            handle: handle.clone(),
            announcement,
            original_observation: observation.clone(),
            observation,
            key: PublicKey::Ed25519(w.worker_key).fingerprint(),
            sequence: 0,
        };
        self.challenges.remove(&c.worker);
        self.sessions.insert(c.worker, session);
        Ok(handle)
    }
    pub fn heartbeat(
        &mut self,
        handle: &SessionHandle,
        sequence: u64,
        signature: &[u8; 64],
    ) -> Result<()> {
        let now = self.trusted_now()?;
        let s = self
            .sessions
            .get_mut(&handle.worker)
            .ok_or(Error::Unauthorized)?;
        let w = self
            .registry
            .workers
            .get(&handle.worker)
            .ok_or(Error::Unauthorized)?;
        if &s.handle != handle
            || sequence <= s.sequence
            || now >= s.observation.authenticated_until_ms
            || s.key != PublicKey::Ed25519(w.worker_key).fingerprint()
            || s.observation.inventory_digest != digest(&w.inventory)?
        {
            return Err(Error::Unauthorized);
        }
        verify_ed(
            &w.worker_key,
            &heartbeat_message(self.registry.grid, handle, sequence),
            signature,
        )?;
        s.sequence = sequence;
        s.observation.heartbeat_ms = now;
        s.observation.observed_ms = now;
        // Does not renew report/auth expiry. Exact admission snapshots may become stale.
        Ok(())
    }
    /// Trusted transport calls this for the exact session it owns.
    pub fn disconnect(&mut self, handle: &SessionHandle) -> Result<()> {
        self.now()?;
        if self
            .sessions
            .get(&handle.worker)
            .is_none_or(|s| &s.handle != handle)
        {
            return Err(Error::Unauthorized);
        }
        let mut next = self.store.state.clone();
        for r in &mut next.rows {
            if r.active()
                .is_some_and(|h| h.worker == handle.worker && h.connection == handle.connection)
            {
                quarantine(r)?;
            }
        }
        self.commit(next)?;
        self.sessions.remove(&handle.worker);
        self.challenges.remove(&handle.worker);
        Ok(())
    }
    fn profile(&self, task: &TaskRequest, now: u64) -> Result<&ProfileOffer> {
        let policy = self.registry.policy(&task.key.domain)?;
        let profile = self
            .registry
            .profiles
            .get(&task.requirement.profile.identity)
            .ok_or(Error::Missing)?;
        policy.permits_task(task, &profile.profile)?;
        task.requirement.window.live(now, 0)?;
        profile
            .offer
            .validity
            .live(now, policy.freshness.issuance_skew_ms)?;
        Ok(profile)
    }
    fn session_live(
        &self,
        worker: WorkerId,
        task: &TaskRequest,
        now: u64,
    ) -> Result<(&Session, &WorkerPolicy)> {
        let policy = self.registry.policy(&task.key.domain)?;
        let s = self.sessions.get(&worker).ok_or(Error::Stale)?;
        let w = self
            .registry
            .workers
            .get(&worker)
            .ok_or(Error::Unauthorized)?;
        if s.key != PublicKey::Ed25519(w.worker_key).fingerprint()
            || s.observation.inventory_digest != digest(&w.inventory)?
            || !w.domains.contains(&task.key.domain)
            || !w.profiles.contains(&task.requirement.profile.identity)
            || !s
                .announcement
                .declared_profiles
                .0
                .contains(&task.requirement.profile.identity)
        {
            return Err(Error::Unauthorized);
        }
        w.inventory.validity.live(now, 0)?;
        s.observation.live(
            now,
            policy.freshness.report_ttl_ms,
            policy.freshness.heartbeat_ttl_ms,
        )?;
        Ok((s, w))
    }
    fn candidates(&self, task: &TaskRequest, now: u64) -> Result<Vec<Candidate>> {
        let profile = self.profile(task, now)?;
        let mut candidates = vec![];
        for id in self.sessions.keys().copied() {
            let Ok((s, w)) = self.session_live(id, task, now) else {
                continue;
            };
            if !profile
                .profile
                .capabilities
                .0
                .iter()
                .all(|c| s.announcement.declared_capabilities.0.contains(c))
            {
                continue;
            }
            let affinity = task
                .requirement
                .affinities
                .0
                .iter()
                .filter(|x| s.announcement.declared_affinities.0.contains(x))
                .count();
            for claim in &w.claims {
                if self.store.state.overlap(id, claim, None)
                    || !w.inventory.permits(claim)?
                    || !claim
                        .slices
                        .0
                        .iter()
                        .all(|x| s.announcement.declared_resources.0.contains(x))
                    || !task.requirement.resources.satisfied_by(claim)?
                    || !profile.offer.resources.satisfied_by(claim)?
                {
                    continue;
                }
                candidates.push(Candidate {
                    worker: id,
                    claim: claim.clone(),
                    affinity,
                });
            }
        }
        // No semantic score: hard filters first, affinity count, stable worker ID,
        // then canonical claim bytes. Claims bounded by operator config.
        let mut keyed = Vec::with_capacity(candidates.len());
        for c in candidates {
            keyed.push((
                std::cmp::Reverse(c.affinity),
                c.worker,
                encode(&c.claim)?,
                c,
            ));
        }
        keyed.sort_by(|a, b| (&a.0, &a.1, &a.2).cmp(&(&b.0, &b.1, &b.2)));
        Ok(keyed.into_iter().map(|x| x.3).collect())
    }
    /// Read-only exact profile catalogue. AND of task/policy/profile/capability/
    /// resource/freshness and availability constraints; no reservation or nonce consume.
    pub fn catalogue(
        &mut self,
        task: &TaskRequest,
        grant: &SignedOwnerGrant,
    ) -> Result<Vec<Offer>> {
        let now = self.trusted_now()?;
        self.registry.owner(task, grant, now)?;
        let candidates = self.candidates(task, now)?;
        if candidates.is_empty() {
            Ok(vec![])
        } else {
            Ok(vec![self.profile(task, now)?.offer.clone()])
        }
    }
    /// Produce exact body for domain authority to sign. No physical reservation.
    pub fn propose(
        &mut self,
        task: &TaskRequest,
        grant: &SignedOwnerGrant,
        context: CredentialContext,
    ) -> Result<Admission> {
        let now = self.trusted_now()?;
        let session_end = self.registry.owner(task, grant, now)?;
        let revocation_end = self.registry.live(now)?;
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
        if self.store.state.nonces.contains(&grant.body.replay_key()?) {
            return Err(Error::Replay);
        }
        if self.store.state.row(&task.key).is_some() {
            return Err(Error::Conflict);
        }
        self.proposals
            .retain(|_, p| p.body.dispatch_deadline_ms > now);
        if self.proposals.len() >= MAX_REGISTRY_ITEMS {
            return Err(Error::Limit);
        }
        let c = self
            .candidates(task, now)?
            .into_iter()
            .next()
            .ok_or(Error::Busy)?;
        let (s, w) = self.session_live(c.worker, task, now)?;
        let offer = &self.profile(task, now)?.offer;
        let deadline = [
            revocation_end,
            session_end,
            context.validity.expires_ms,
            grant.body.context.validity.expires_ms,
            offer.validity.expires_ms,
            task.requirement.window.expires_ms,
            s.observation.authenticated_until_ms,
            w.inventory.validity.expires_ms,
            plus(s.observation.reported_ms, policy.freshness.report_ttl_ms)?,
            plus(
                s.observation.heartbeat_ms,
                policy.freshness.heartbeat_ttl_ms,
            )?,
        ]
        .into_iter()
        .min()
        .ok_or(Error::Invalid)?;
        let lease = LeaseId(random()?);
        if self.store.state.leases.contains(&lease) || self.proposals.contains_key(&lease) {
            return Err(Error::Conflict);
        }
        let body = Admission {
            context,
            key: task.key.clone(),
            grant: grant.body.grant,
            grant_digest: digest(&grant.body)?,
            requirement_digest: task.semantic_digest()?,
            profile: task.requirement.profile.clone(),
            capabilities: offer.capabilities.clone(),
            worker: c.worker,
            epoch: s.handle.epoch,
            report: s.handle.report,
            connection: s.handle.connection,
            observation_digest: digest(&s.observation)?,
            resources: c.claim,
            offer_digest: digest(offer)?,
            policy_digest: digest(policy)?,
            lease,
            dispatch_deadline_ms: deadline,
        };
        body.bind(
            task,
            &grant.body,
            &self.profile(task, now)?.profile,
            &s.announcement,
            &s.observation,
            &w.inventory,
            offer,
            policy,
            now,
        )?;
        let observation = s.observation.clone();
        self.proposals.insert(
            lease,
            Pending {
                body: body.clone(),
                observation,
            },
        );
        Ok(body)
    }
    fn full_binding(
        &self,
        task: &TaskRequest,
        grant: &SignedOwnerGrant,
        admission: &SignedAdmission,
        observation: &GridObservation,
        now: u64,
    ) -> Result<()> {
        let session_end = self.registry.pair(task, grant, admission, now)?;
        let revocation_end = self.registry.live(now)?;
        let a = &admission.body;
        if a.dispatch_deadline_ms > session_end || a.dispatch_deadline_ms > revocation_end {
            return Err(Error::Stale);
        }
        let policy = self.registry.policy(&task.key.domain)?;
        let p = self.profile(task, now)?;
        let (s, w) = self.session_live(a.worker, task, now)?;
        if self.trust_blocked
            || !w.claims.contains(&a.resources)
            || observation.worker != s.observation.worker
            || observation.epoch != s.observation.epoch
            || observation.report != s.observation.report
            || observation.connection != s.observation.connection
            || observation.announcement_digest != s.observation.announcement_digest
            || observation.inventory_digest != s.observation.inventory_digest
            || observation.reported_ms != s.observation.reported_ms
            || observation.authenticated_until_ms != s.observation.authenticated_until_ms
            || observation.heartbeat_ms > s.observation.heartbeat_ms
            || observation.observed_ms > s.observation.observed_ms
        {
            return Err(Error::Unauthorized);
        }
        // Observation is immutable report snapshot; dynamic slot state is separately
        // enforced under the same service lock. Never accept a worker-supplied Idle.
        a.bind(
            task,
            &grant.body,
            &p.profile,
            &s.announcement,
            observation,
            &w.inventory,
            &p.offer,
            policy,
            now,
        )?;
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
    /// Renewal of a previously consumed semantic key; no admission or hold created.
    pub fn consume_existing(
        &mut self,
        task: &TaskRequest,
        grant: &SignedOwnerGrant,
    ) -> Result<AdmissionOutcome> {
        let now = self.trusted_now()?;
        let session_end = self.registry.owner(task, grant, now)?;
        let row = self.store.state.row(&task.key).ok_or(Error::Missing)?;
        let decision = row.entry.compare(task)?;
        let mut next = self.store.state.clone();
        if next.nonces.contains(&grant.body.replay_key()?) {
            return Ok(AdmissionOutcome::CredentialReplay);
        }
        Self::insert_nonce(&mut next, grant.body.replay_key()?)?;
        let now = self.trusted_now()?;
        self.registry.owner(task, grant, now)?;
        self.commit_live(
            next,
            session_end.min(grant.body.context.validity.expires_ms),
        )?;
        Ok(if decision == IdempotencyDecision::Existing {
            AdmissionOutcome::Existing
        } else {
            AdmissionOutcome::Conflict
        })
    }
    pub fn admit(
        &mut self,
        task: &TaskRequest,
        grant: &SignedOwnerGrant,
        admission: &SignedAdmission,
    ) -> Result<AdmissionOutcome> {
        let now = self.trusted_now()?;
        self.registry.pair(task, grant, admission, now)?;
        let nonce = grant.body.replay_key()?;
        if self.store.state.nonces.contains(&nonce) {
            return Ok(AdmissionOutcome::CredentialReplay);
        }
        if self.store.state.row(&task.key).is_some() {
            return self.consume_existing(task, grant);
        }
        let a = &admission.body;
        let pending = self
            .proposals
            .get(&a.lease)
            .filter(|p| p.body == *a)
            .ok_or(Error::Unauthorized)?
            .clone();
        self.full_binding(task, grant, admission, &pending.observation, now)?;
        let mut state = self.store.state.clone();
        if state.rows.len() >= MAX_ROWS || state.leases.len() >= MAX_NONCES {
            return Err(Error::Limit);
        }
        if state.leases.contains(&a.lease) {
            return Err(Error::Replay);
        }
        Self::insert_nonce(&mut state, nonce)?;
        state.leases.insert(a.lease);
        let semantic_digest = task.semantic_digest()?;
        if state.overlap(a.worker, &a.resources, None) {
            // Fully authenticated fresh admission lost competition; consume tombstone atomically.
            state.rows.push(Row {
                entry: JournalEntry {
                    key: task.key.clone(),
                    semantic_digest,
                    state: TaskState::Failed,
                    lease: None,
                    revision: 1,
                },
                owner_session: grant.body.session,
                hold: None,
                intent: None,
                receipt: None,
                proof: None,
                worker_key: None,
                runtime_deadline_ms: None,
                enqueued: false,
            });
            let now = self.trusted_now()?;
            self.full_binding(task, grant, admission, &pending.observation, now)?;
            self.commit_live(state, a.dispatch_deadline_ms)?;
            self.proposals.remove(&a.lease);
            return Ok(AdmissionOutcome::Denied);
        }
        state.fence = state.fence.checked_add(1).ok_or(Error::Limit)?;
        let secret = random::<32>()?;
        let hold = Hold {
            key: task.key.clone(),
            semantic_digest,
            lease: a.lease,
            admission_digest: digest(a)?,
            worker: a.worker,
            epoch: a.epoch,
            report: a.report,
            connection: a.connection,
            grid: self.registry.grid,
            resources: a.resources.clone(),
            recovery_commitment: recovery_commitment(&secret),
            fence: state.fence,
            slot_state: SlotState::Held,
        };
        hold.bind(a)?;
        let worker_key = self.sessions.get(&a.worker).ok_or(Error::Stale)?.key;
        state.rows.push(Row {
            entry: JournalEntry {
                key: task.key.clone(),
                semantic_digest,
                state: TaskState::Held,
                lease: Some(a.lease),
                revision: 1,
            },
            owner_session: grant.body.session,
            hold: Some(hold.clone()),
            intent: None,
            receipt: None,
            proof: None,
            worker_key: Some(worker_key),
            runtime_deadline_ms: Some(a.dispatch_deadline_ms),
            enqueued: false,
        });
        let now = self.trusted_now()?;
        self.full_binding(task, grant, admission, &pending.observation, now)?;
        self.commit_live(state, a.dispatch_deadline_ms)?;
        self.proposals.remove(&a.lease);
        // No new authority escapes if the durable commit crossed a deadline.
        let post = self
            .trusted_now()
            .and_then(|now| self.full_binding(task, grant, admission, &pending.observation, now));
        if let Err(e) = post {
            self.quarantine_key(&task.key)?;
            return Err(e);
        }
        self.live.insert(
            a.lease,
            Live {
                task: task.clone(),
                grant: grant.clone(),
                admission: admission.clone(),
                observation: pending.observation,
                monotonic_deadline: None,
                local_start: false,
                local_delivery: None,
                recovery_secret: secret,
            },
        );
        Ok(AdmissionOutcome::Held(hold))
    }
    /// Strict Core V1 binary ingress for a future transport. No permissive
    /// JSON/legacy fallback or allocation from attacker-declared lengths.
    pub fn admit_frames(
        &mut self,
        task: &[u8],
        grant: &[u8],
        admission: &[u8],
    ) -> Result<AdmissionOutcome> {
        self.admit(
            &decode::<TaskRequest>(task)?,
            &decode::<SignedOwnerGrant>(grant)?,
            &decode::<SignedAdmission>(admission)?,
        )
    }
    fn bound_hold(&self, hold: &Hold, live: &Live, now: u64) -> Result<()> {
        self.full_binding(
            &live.task,
            &live.grant,
            &live.admission,
            &live.observation,
            now,
        )?;
        hold.bind(&live.admission.body)?;
        if self.store.state.row(&hold.key).and_then(Row::active) != Some(hold)
            || hold.slot_state != SlotState::Held
            || self
                .store
                .state
                .overlap(hold.worker, &hold.resources, Some(hold.lease))
        {
            return Err(Error::Busy);
        }
        Ok(())
    }
    fn quarantine_key(&mut self, key: &IdempotencyKey) -> Result<()> {
        let mut state = self.store.state.clone();
        let row = state.row_mut(key).ok_or(Error::Missing)?;
        quarantine(row)?;
        self.commit(state)
    }
    /// Serialized single use dispatch: persist intent, reverify full live binding,
    /// enqueue once under the same exclusive Grid borrow. No reusable permit escapes.
    pub fn dispatch_once(
        &mut self,
        task: &TaskRequest,
        grant: &SignedOwnerGrant,
        transport: &mut impl Transport,
    ) -> Result<()> {
        let now = self.trusted_now()?;
        self.registry.owner(task, grant, now)?;
        let row = self.store.state.row(&task.key).ok_or(Error::Missing)?;
        if row.entry.semantic_digest != task.semantic_digest()?
            || row.entry.state != TaskState::Held
            || row.intent.is_some()
        {
            return Err(Error::Conflict);
        }
        let hold = row.active().ok_or(Error::Missing)?.clone();
        let live = self.live.get(&hold.lease).ok_or(Error::Stale)?.clone();
        if live.grant != *grant {
            return Err(Error::Unauthorized);
        }
        if let Err(e) = self.bound_hold(&hold, &live, now) {
            self.quarantine_key(&task.key)?;
            return Err(e);
        }
        let intent = DispatchIntent {
            key: hold.key.clone(),
            lease: hold.lease,
            hold_digest: digest(&hold)?,
            fence: hold.fence,
            admission_digest: hold.admission_digest,
            dispatch_deadline_ms: live.admission.body.dispatch_deadline_ms,
        };
        intent.bind(&hold, &live.admission.body, now)?;
        let mut next = self.store.state.clone();
        let r = next.row_mut(&task.key).ok_or(Error::Missing)?;
        r.intent = Some(intent.clone());
        r.entry.state = TaskState::DispatchIntent;
        r.entry.revision = plus(r.entry.revision, 1)?;
        r.runtime_deadline_ms = Some(
            plus(now, task.requirement.policy.max_runtime_ms)?
                .min(task.requirement.window.expires_ms)
                .min(intent.dispatch_deadline_ms),
        );
        let mono_deadline = plus(self.last_mono, task.requirement.policy.max_runtime_ms)?;
        self.live
            .get_mut(&hold.lease)
            .ok_or(Error::Stale)?
            .monotonic_deadline = Some(mono_deadline);
        let now = self.trusted_now()?;
        if let Err(e) = self.bound_hold(&hold, &live, now) {
            self.quarantine_key(&task.key)?;
            return Err(e);
        }
        if let Err(e) = self.commit_live(next, intent.dispatch_deadline_ms) {
            // If the intent failed to commit, do not permit retry on an
            // ambiguous store error. Quarantine when the store remains usable.
            if self.store.check().is_ok() {
                self.quarantine_key(&task.key)?;
            }
            return Err(e);
        }
        // No I/O occurred before durable commit; re-read time after fsync.
        let now = match self.trusted_now() {
            Ok(v) => v,
            Err(e) => {
                self.quarantine_key(&task.key)?;
                return Err(e);
            }
        };
        if let Err(e) = self.bound_hold(&hold, &live, now).and_then(|_| {
            intent
                .bind(&hold, &live.admission.body, now)
                .map_err(Into::into)
        }) {
            self.quarantine_key(&task.key)?;
            return Err(e);
        }
        // Final time check immediately at the serialized transport boundary.
        // Every preceding credential/report/offer/revocation expiry is bounded
        // by this signed deadline; no cached permit is usable later.
        let edge = self.trusted_now();
        if edge.is_err()
            || edge.is_ok_and(|t| t >= intent.dispatch_deadline_ms)
            || self.last_mono >= mono_deadline
        {
            self.quarantine_key(&task.key)?;
            return Err(Error::Stale);
        }
        let result = transport.enqueue(Assignment {
            task: &live.task,
            grant: &live.grant,
            admission: &live.admission,
            hold: &hold,
            intent: &intent,
            recovery_secret: &live.recovery_secret,
        });
        if result.is_err() {
            self.quarantine_key(&task.key)?;
            return Err(Error::TransportUnknown);
        }
        let after = self.trusted_now();
        let expired = after.is_err()
            || after.is_ok_and(|t| t >= intent.dispatch_deadline_ms)
            || self.last_mono >= mono_deadline;
        let mut next = self.store.state.clone();
        let r = next.row_mut(&task.key).ok_or(Error::Missing)?;
        r.entry.state = TaskState::Dispatched;
        r.enqueued = true;
        r.entry.revision = plus(r.entry.revision, 1)?;
        if expired {
            quarantine(r)?;
        }
        // On persistence failure store poisons; reopened intent stays unknown, never replay.
        self.commit(next)?;
        if expired {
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
        if r.entry.semantic_digest != task.semantic_digest()? {
            return Err(Error::Conflict);
        }
        Ok(Some(r.entry.clone()))
    }
    pub fn cancel(&mut self, task: &TaskRequest, grant: &SignedOwnerGrant) -> Result<()> {
        let now = self.trusted_now()?;
        self.registry.owner(task, grant, now)?;
        let mut next = self.store.state.clone();
        let r = next.row_mut(&task.key).ok_or(Error::Missing)?;
        if r.entry.semantic_digest != task.semantic_digest()? {
            return Err(Error::Conflict);
        }
        if r.active().is_some()
            && !matches!(
                r.entry.state,
                TaskState::Unknown | TaskState::CancelRequested
            )
        {
            r.entry.state = TaskState::CancelRequested;
            r.entry.revision = plus(r.entry.revision, 1)?;
            if let Some(h) = &mut r.hold {
                h.slot_state = SlotState::Quarantined;
            }
            self.commit(next)?;
        }
        Ok(())
    }
    /// Caller runs periodically. Returns number of newly quarantined holds.
    /// It never releases capacity or replays. Caller must signal cancellation
    /// cooperatively via its transport; there is no adapter in this crate.
    pub fn watchdog(&mut self) -> Result<usize> {
        let now = match self.now() {
            Ok(t) => t,
            Err(e) => {
                self.invalidate_registry()?;
                return Err(e);
            }
        };
        let mut next = self.store.state.clone();
        let mut count = 0;
        for row in &mut next.rows {
            if let Some(h) = row.active().cloned() {
                if h.slot_state == SlotState::Quarantined {
                    continue;
                }
                if self.trust_blocked
                    || row.entry.state == TaskState::DispatchIntent
                    || row.runtime_deadline_ms.is_none_or(|v| now >= v)
                    || self.live.get(&h.lease).is_none_or(|l| {
                        self.bound_hold(&h, l, now).is_err()
                            || l.monotonic_deadline
                                .is_some_and(|deadline| self.last_mono >= deadline)
                    })
                {
                    quarantine(row)?;
                    count += 1;
                }
            }
        }
        if count > 0 {
            self.commit(next)?
        }
        Ok(count)
    }
    /// Trusted transport polls these cooperative cancellation requests. A
    /// successful cancellation signal is not an ACK and cannot free resources.
    pub fn cancellation_requests(&self) -> Result<Vec<LeaseCorrelation>> {
        self.store.check()?;
        self.store
            .state
            .rows
            .iter()
            .filter(|r| {
                matches!(
                    r.entry.state,
                    TaskState::Unknown | TaskState::CancelRequested
                )
            })
            .filter_map(Row::active)
            .map(|h| LeaseCorrelation::from_hold(h).map_err(Into::into))
            .collect()
    }
    fn proof_row(&self, correlation: &LeaseCorrelation) -> Result<&Row> {
        let row = self
            .store
            .state
            .row(&correlation.key)
            .ok_or(Error::Missing)?;
        let hold = row.hold.as_ref().ok_or(Error::Missing)?;
        if LeaseCorrelation::from_hold(hold)? != *correlation {
            return Err(Error::Unauthorized);
        }
        Ok(row)
    }
    fn supervisor<T: Canonical>(
        &self,
        worker: WorkerId,
        role: ControlRole,
        proof: &T,
        signature: &[u8; 64],
    ) -> Result<()> {
        let key = self
            .registry
            .supervisors
            .get(&worker)
            .ok_or(Error::Unauthorized)?;
        verify_ed(
            key,
            &control_message(role, self.registry.grid, proof)?,
            signature,
        )
    }
    /// Exact authenticated original process ACK plus independent lifecycle evidence.
    /// The supervisor is trusted to validate actual stop evidence externally.
    pub fn ack(
        &mut self,
        handle: &SessionHandle,
        ack: &TerminalAck,
        worker_signature: &[u8; 64],
        supervisor_signature: &[u8; 64],
    ) -> Result<SettlementReceipt> {
        let now = self.trusted_now()?;
        let row = self.proof_row(&ack.correlation)?;
        let w = self
            .registry
            .workers
            .get(&ack.correlation.worker)
            .ok_or(Error::Unauthorized)?;
        let expected = SessionHandle {
            worker: ack.correlation.worker,
            epoch: ack.correlation.epoch,
            report: ack.correlation.report,
            connection: ack.correlation.connection,
        };
        if *handle != expected
            || row.worker_key != Some(PublicKey::Ed25519(w.worker_key).fingerprint())
            || row.intent.is_none()
        {
            return Err(Error::Unauthorized);
        }
        if row.receipt.is_none()
            && self
                .sessions
                .get(&handle.worker)
                .is_none_or(|s| s.handle != *handle)
        {
            return Err(Error::Unauthorized);
        }
        verify_ed(
            &w.worker_key,
            &control_message(ControlRole::WorkerAck, self.registry.grid, ack)?,
            worker_signature,
        )?;
        self.supervisor(
            handle.worker,
            ControlRole::SupervisorAck,
            ack,
            supervisor_signature,
        )?;
        self.settle(
            ReleaseProof::Ack(ack.clone()),
            now,
            self.registry.live(now)?,
        )
    }
    /// Recovery is authorized independently of expired original grant/lease.
    /// Requires exact Core recovery binding, possession of the secret and
    /// independent supervisor evidence, not a newly announced epoch.
    pub fn reconcile(
        &mut self,
        binding: &SignedRecoveryBinding,
        proof: &Reconciliation,
        secret: &[u8; 32],
        supervisor_signature: &[u8; 64],
    ) -> Result<SettlementReceipt> {
        let now = self.trusted_now()?;
        binding.validate()?;
        self.registry.verify(
            &binding.body,
            &binding.body.context,
            &binding.signature,
            now,
        )?;
        let row = self.proof_row(&proof.correlation)?;
        let hold = row.hold.as_ref().ok_or(Error::Missing)?;
        if recovery_commitment(secret) != hold.recovery_commitment {
            return Err(Error::Unauthorized);
        }
        let policy = self.registry.policy(&hold.key.domain)?;
        proof.bind(&binding.body, hold, policy, now)?;
        self.supervisor(
            hold.worker,
            ControlRole::SupervisorRecovery,
            proof,
            supervisor_signature,
        )?;
        self.settle(
            ReleaseProof::Recovery(proof.clone()),
            now,
            self.registry
                .live(now)?
                .min(binding.body.context.validity.expires_ms),
        )
    }
    /// Positive no-enqueue evidence is provided by trusted transport supervisor.
    /// Absence of intent or a timeout alone is never a proof.
    pub fn never_enqueued(
        &mut self,
        proof: &NoDispatchProof,
        supervisor_signature: &[u8; 64],
    ) -> Result<SettlementReceipt> {
        let now = self.trusted_now()?;
        let row = self.proof_row(&proof.correlation)?;
        let hold = row.hold.as_ref().ok_or(Error::Missing)?;
        if row.enqueued {
            return Err(Error::Conflict);
        }
        proof.bind(hold, row.intent.as_ref())?;
        self.supervisor(
            hold.worker,
            ControlRole::SupervisorNeverEnqueued,
            proof,
            supervisor_signature,
        )?;
        self.settle(
            ReleaseProof::NeverDispatched(proof.clone()),
            now,
            self.registry.live(now)?,
        )
    }
    fn settle(
        &mut self,
        proof: ReleaseProof,
        now: u64,
        deadline: u64,
    ) -> Result<SettlementReceipt> {
        let row = self.proof_row(proof.correlation())?;
        let hold = row.hold.as_ref().ok_or(Error::Missing)?;
        proof.matches_hold(hold)?;
        if let Some(receipt) = &row.receipt {
            receipt.matches_proof(&proof)?;
            if row.proof.as_ref() != Some(&proof) {
                return Err(Error::Conflict);
            }
            let receipt = receipt.clone();
            if self.trusted_now()? >= deadline {
                return Err(Error::Stale);
            }
            return Ok(receipt);
        }
        let (evidence, evidence_digest) = proof.evidence();
        let receipt = SettlementReceipt {
            correlation: proof.correlation().clone(),
            receipt: ReceiptId(random()?),
            proof_digest: proof.proof_digest()?,
            evidence_digest,
            evidence,
            settled_ms: now,
        };
        if self
            .store
            .state
            .rows
            .iter()
            .filter_map(|r| r.receipt.as_ref())
            .any(|r| r.receipt == receipt.receipt)
        {
            return Err(Error::Conflict);
        }
        let mut next = self.store.state.clone();
        let r = next.row_mut(&hold.key).ok_or(Error::Missing)?;
        r.entry.state = match &proof {
            ReleaseProof::Ack(a) => match a.terminal {
                TerminalState::Completed => TaskState::Completed,
                TerminalState::Partial => TaskState::Partial,
                TerminalState::Failed => TaskState::Failed,
                TerminalState::Cancelled => TaskState::Cancelled,
            },
            ReleaseProof::Recovery(_) => TaskState::Unknown,
            ReleaseProof::NeverDispatched(_) => TaskState::Cancelled,
        };
        r.entry.revision = plus(r.entry.revision, 1)?;
        r.receipt = Some(receipt.clone());
        r.proof = Some(proof);
        // Atomic receipt plus release (receipt presence removes the hold from active set).
        let lease = hold.lease;
        self.commit_live(next, deadline)?;
        self.live.remove(&lease);
        Ok(receipt)
    }
}
