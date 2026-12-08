//! F2 privileged, local-only effect boundary. No remote or blocking adapter.
use super::*;

pub const MAX_LOCAL_EFFECT_BYTES: usize = 16 * 1024 * 1024;

/// Untrusted exact original assignment fields, without the recovery secret.
/// The peer must be authenticated independently of this handle.
pub struct LiveEffectRequest<'a> {
    pub handle: &'a SessionHandle,
    pub task: &'a TaskRequest,
    pub grant: &'a SignedOwnerGrant,
    pub admission: &'a SignedAdmission,
    pub hold: &'a Hold,
    pub intent: &'a DispatchIntent,
}

/// Exact operation scope for the trusted local authority. Not a wire type,
/// signed credential, or reusable permit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EffectAction {
    Issue(DataTicket, Digest),
    Read(DataTicket, Digest),
    Stage(DataTicket, Digest),
    Start(Vec<Digest>),
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EffectScope {
    pub correlation: LeaseCorrelation,
    pub owner_session: Digest,
    pub semantic_digest: Digest,
    pub intent_digest: Digest,
    pub action: EffectAction,
}

/// Privileged independent local authority. Must authenticate the actual peer,
/// owner/session, exact scope, current registry, independent durable custody
/// and fresh UTC. Issue and use of Read require exact owned input rights;
/// Issue and use of StageWrite require typed private output authorization
/// and cumulative quota; Start requires
/// actual input policy and physical custody. No network, waiting, reentrant
/// Grid access, or blocking callback is supported within this boundary.
pub trait EffectAccess {
    fn revalidate(&mut self, scope: &EffectScope, checkpoint: &ReadCheckpoint) -> Result<ReadTime>;
}
pub trait EffectAuthority {
    /// Hold the local authority serialization boundary throughout operation.
    /// Must propagate errors and never call an effect outside the callback.
    /// No default implementation; unavailable external sources mean deny.
    fn with_effect(
        &mut self,
        scope: &EffectScope,
        operation: impl FnOnce(&mut dyn EffectAccess) -> Result<()>,
    ) -> Result<()>;
}

/// Borrowed local effect context, not an authorization token. Deadlines
/// use the Grid's local UTC and monotonic clock basis.
pub struct LocalDataEffect<'a> {
    pub correlation: &'a LeaseCorrelation,
    pub ticket: TicketId,
    pub payload: &'a PayloadRef,
    pub deadline_ms: u64,
    pub monotonic_deadline_ms: u64,
}
/// Trusted local bounded effect-entry adapter, not a remote provider. A
/// deployment MUST guarantee nonblocking entry, exact owned ref/correlation,
/// bounds, deadline and private stage idempotency. No publication or ACK.
/// Grid cannot make arbitrary implementation code nonblocking.
pub trait LocalDataProvider {
    fn read(&mut self, effect: LocalDataEffect<'_>, max_bytes: usize) -> Result<Vec<u8>>;
    fn stage(&mut self, effect: LocalDataEffect<'_>, bytes: &[u8]) -> Result<()>;
}

/// Exact data previously disclosed under a consumed ticket. No input may
/// be substituted by the caller before the start gate.
pub struct LocalInput<'a> {
    pub ticket: &'a SignedDataTicket,
    pub bytes: &'a [u8],
}
pub struct LocalStartEffect<'a> {
    pub task: &'a TaskRequest,
    pub correlation: &'a LeaseCorrelation,
    pub profile: &'a ProfileRef,
    pub resources: &'a ResourceClaim,
    pub inputs: &'a [&'a [u8]],
    pub deadline_ms: u64,
    pub monotonic_deadline_ms: u64,
    /// Actual Grid runtime bound, distinct from the shorter effect-entry
    /// authorization horizon. Not a promise of continued authorization.
    pub runtime_deadline_ms: u64,
    pub runtime_monotonic_deadline_ms: u64,
}
/// Trusted bounded nonblocking local start entry only. It must enforce
/// actual artifact/tokenizer, resource/process custody, dedup and stop
/// policy independently. Not Transport::enqueue; no remote I/O.
pub trait LocalStarter {
    fn start(&mut self, effect: LocalStartEffect<'_>) -> Result<()>;
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TicketState {
    Issued,
    Attempted,
    ReadComplete,
}
pub(super) struct TicketRecord {
    digest: Digest,
    state: TicketState,
}
#[derive(Clone)]
pub(super) struct LocalDelivery {
    hold: Hold,
    intent: DispatchIntent,
}
// Concrete bounded, private, in-process delivery. No caller-supplied
// transport callback or executor runs in the dispatch transaction.
#[derive(Default)]
struct LocalQueue(Option<LocalDelivery>);
impl Transport for LocalQueue {
    fn enqueue(&mut self, assignment: Assignment<'_>) -> std::result::Result<(), ()> {
        if self.0.is_some() {
            return Err(());
        }
        self.0 = Some(LocalDelivery {
            hold: assignment.hold.clone(),
            intent: assignment.intent.clone(),
        });
        Ok(())
    }
}
#[derive(Clone, Copy)]
struct Window {
    utc: u64,
    mono: u64,
}
#[derive(Clone, Copy)]
struct Sample {
    time: ReadTime,
    floor: u64,
    mono: u64,
}

impl<C: Clock> Grid<C> {
    /// The F2-supported local handoff. Dispatch persists the original intent
    /// and records a real local queue entry, with no external callback.
    /// The live assignment remains private to Grid; no start permit escapes.
    /// Reopen is recovery-only and never reconstructs this delivery.
    pub fn dispatch_local_once(
        &mut self,
        task: &TaskRequest,
        grant: &SignedOwnerGrant,
    ) -> Result<()> {
        self.read_checkpoint()?;
        let mut queue = LocalQueue::default();
        self.dispatch_once(task, grant, &mut queue)?;
        self.read_checkpoint()?;
        let Some(delivery) = queue.0 else {
            self.store.poison();
            return Err(Error::TransportUnknown);
        };
        let Some(live) = self.live.get_mut(&delivery.hold.lease) else {
            self.store.poison();
            return Err(Error::TransportUnknown);
        };
        live.local_delivery = Some(delivery);
        Ok(())
    }

    fn effect_scope(r: &LiveEffectRequest<'_>, action: EffectAction) -> Result<EffectScope> {
        Ok(EffectScope {
            correlation: LeaseCorrelation::from_hold(r.hold)?,
            owner_session: r.grant.body.session,
            semantic_digest: r.task.semantic_digest()?,
            intent_digest: digest(r.intent)?,
            action,
        })
    }

    fn effect_binding(&self, r: &LiveEffectRequest<'_>, now: u64) -> Result<Window> {
        let corr = LeaseCorrelation::from_hold(r.hold)?;
        let row = self.proof_row(&corr)?;
        let hold = row.active().ok_or(Error::Unauthorized)?;
        let live = self.live.get(&hold.lease).ok_or(Error::Stale)?;
        let (s, _) = self.session_live(hold.worker, r.task, now)?;
        // F2 only after the enqueue transaction is complete. Never enter
        // from Transport::enqueue or treat its envelope as permission.
        if row.entry.state != TaskState::Dispatched
            || !row.enqueued
            || live
                .local_delivery
                .as_ref()
                .is_none_or(|delivery| &delivery.hold != r.hold || &delivery.intent != r.intent)
            || hold != r.hold
            || row.intent.as_ref() != Some(r.intent)
            || &live.task != r.task
            || &live.grant != r.grant
            || &live.admission != r.admission
            || row.owner_session != r.grant.body.session
            || &s.handle != r.handle
            || row.worker_key != Some(s.key)
        {
            return Err(Error::Unauthorized);
        }
        self.bound_hold(hold, live, now)?;
        r.intent.bind(hold, &live.admission.body, now)?;
        let window = Window {
            utc: row.runtime_deadline_ms.ok_or(Error::Corrupt)?,
            mono: live.monotonic_deadline.ok_or(Error::Stale)?,
        };
        if now >= window.utc || self.last_mono >= window.mono {
            return Err(Error::Stale);
        }
        Ok(window)
    }

    fn effect_checkpoint(&mut self, checkpoint: &ReadCheckpoint) -> Result<()> {
        if &self.read_checkpoint()? != checkpoint {
            self.store.poison();
            return Err(Error::Corrupt);
        }
        Ok(())
    }

    fn effect_sample(
        &mut self,
        access: &mut dyn EffectAccess,
        scope: &EffectScope,
        checkpoint: &ReadCheckpoint,
    ) -> Result<Sample> {
        self.effect_checkpoint(checkpoint)?;
        let floor = self.trusted_now()?;
        let mono = self.last_mono;
        let result = access.revalidate(scope, checkpoint);
        self.effect_checkpoint(checkpoint)?;
        let time = result?;
        let now = self.trusted_now()?;
        Self::check_read_time(time, floor, now)?;
        if self.last_mono - mono >= time.expires_ms - time.observed_ms {
            return Err(Error::Stale);
        }
        Ok(Sample { time, floor, mono })
    }

    fn edge_window(&mut self, window: Window, samples: &[Sample]) -> Result<Window> {
        let now = self.trusted_now()?;
        let mut edge = window;
        for sample in samples {
            Self::check_read_time(sample.time, sample.floor, now)?;
            edge.utc = edge.utc.min(sample.time.expires_ms);
            edge.mono = edge.mono.min(
                sample
                    .mono
                    .checked_add(sample.time.expires_ms - sample.time.observed_ms)
                    .ok_or(Error::Limit)?,
            );
        }
        if now >= edge.utc || self.last_mono >= edge.mono {
            return Err(Error::Stale);
        }
        Ok(edge)
    }

    // No public callback carrying a live permit. Only the three explicit
    // local operations and ticket acceptance can invoke this implementation.
    fn effect_gate<T>(
        &mut self,
        request: &LiveEffectRequest<'_>,
        scope: &EffectScope,
        authority: &mut impl EffectAuthority,
        validate: impl Fn(&Self, u64) -> Result<u64>,
        effect: impl FnOnce(&mut Self, Window, &mut bool) -> Result<T>,
    ) -> Result<T> {
        let checkpoint = self.read_checkpoint()?;
        self.trusted_now()?;
        let mut attempted = false;
        let mut captured = None;
        let gate_result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            authority.with_effect(scope, |access| {
                let first = self.effect_sample(access, scope, &checkpoint)?;
                let now = self.trusted_now()?;
                self.effect_binding(request, now)?;
                validate(self, now)?;
                let second = self.effect_sample(access, scope, &checkpoint)?;
                let now = self.trusted_now()?;
                let mut window = self.effect_binding(request, now)?;
                window.utc = window.utc.min(validate(self, now)?);
                self.effect_checkpoint(&checkpoint)?;
                let edge = self.edge_window(window, &[first, second])?;
                let value = effect(self, edge, &mut attempted)?;
                // No disclosure or successful stage/start return on lost
                // authority, expiry, ambiguity or a suppressed callback error.
                let third = self.effect_sample(access, scope, &checkpoint)?;
                let now = self.trusted_now()?;
                self.effect_binding(request, now)?;
                validate(self, now)?;
                self.edge_window(window, &[first, second, third])?;
                captured = Some((value, window, [first, second, third]));
                Ok(())
            })
        }));
        // Same unconditional custody check as F1, including outer errors.
        let result = (|| {
            self.effect_checkpoint(&checkpoint)?;
            gate_result.map_err(|_| Error::Unauthorized)??;
            let (value, window, samples) = captured.ok_or(Error::Unauthorized)?;
            let now = self.trusted_now()?;
            self.effect_binding(request, now)?;
            validate(self, now)?;
            self.effect_checkpoint(&checkpoint)?;
            self.edge_window(window, &samples)?;
            Ok(value)
        })();
        if result.is_err() && attempted {
            // An attempted effect may have escaped. Never retry, synthesize
            // a proof, or release. If continuity is lost, do not overwrite.
            if self.store.check().is_ok() && self.quarantine_key(&request.hold.key).is_err() {
                self.store.poison();
            }
            return Err(Error::TransportUnknown);
        }
        result
    }

    fn ticket_key(ticket: &SignedDataTicket) -> (AuthorityId, TicketId) {
        (ticket.body.context.issuer, ticket.body.ticket)
    }

    fn verify_ticket(
        &self,
        r: &LiveEffectRequest<'_>,
        ticket: &SignedDataTicket,
        audience: ServiceId,
        direction: DataAccess,
        payload: &PayloadRef,
        now: u64,
    ) -> Result<u64> {
        ticket.validate()?;
        let t = &ticket.body;
        let c = &t.context;
        let policy = self.registry.policy(&r.task.key.domain)?;
        if audience.0 == [0; 16]
            || c.audience != Audience::DataPlane
            || c.audience_id != audience
            || c.purpose != Purpose::DataAccess
            || t.access != direction
            || &t.payload != payload
            || t.ticket.0 == [0; 16]
            || t.payload.bytes > MAX_LOCAL_EFFECT_BYTES as u64
        {
            return Err(Error::Unauthorized);
        }
        t.bind(
            &r.admission.body,
            r.task,
            &r.grant.body,
            r.hold,
            policy,
            now,
        )?;
        let revocation = self.registry.live(now)?;
        let deadline = self
            .effect_binding(r, now)?
            .utc
            .min(r.intent.dispatch_deadline_ms)
            .min(revocation);
        if c.validity.expires_ms > deadline {
            return Err(Error::Stale);
        }
        self.registry
            .keys
            .get(&(c.issuer, c.key))
            .ok_or(Error::Unauthorized)?
            .verify(c.algorithm, &encode(t)?, &ticket.signature.0 .0)?;
        Ok(c.validity.expires_ms)
    }

    /// Accept a canonical ticket signed by the independent configured issuer
    /// outside the Grid lock. Signing is not done by Grid; the signed
    /// candidate is not usable by this flow until the exact issuance gate
    /// succeeds. No embedded signer or permissive DataPlane key fallback.
    pub fn issue_local_ticket(
        &mut self,
        r: &LiveEffectRequest<'_>,
        candidate: &SignedDataTicket,
        audience: ServiceId,
        direction: DataAccess,
        payload: &PayloadRef,
        authority: &mut impl EffectAuthority,
    ) -> Result<SignedDataTicket> {
        let hash = digest(candidate)?;
        let key = Self::ticket_key(candidate);
        let scope = Self::effect_scope(r, EffectAction::Issue(candidate.body.clone(), hash))?;
        let accepted = self.effect_gate(
            r,
            &scope,
            authority,
            |g, now| g.verify_ticket(r, candidate, audience, direction, payload, now),
            |g, _, _| {
                if g.local_tickets.contains_key(&key) {
                    return Err(Error::Replay);
                }
                if g.local_tickets.len() >= MAX_NONCES {
                    return Err(Error::Limit);
                }
                Ok(candidate.clone())
            },
        )?;
        self.local_tickets.insert(
            key,
            TicketRecord {
                digest: hash,
                state: TicketState::Issued,
            },
        );
        Ok(accepted)
    }

    fn claim_ticket(&mut self, ticket: &SignedDataTicket) -> Result<()> {
        let record = self
            .local_tickets
            .get_mut(&Self::ticket_key(ticket))
            .ok_or(Error::Unauthorized)?;
        if record.digest != digest(ticket)? || record.state != TicketState::Issued {
            return Err(Error::Replay);
        }
        record.state = TicketState::Attempted;
        Ok(())
    }

    fn content(payload: &PayloadRef, bytes: &[u8]) -> Result<()> {
        if bytes.len() > MAX_LOCAL_EFFECT_BYTES || bytes.len() as u64 != payload.bytes {
            return Err(Error::Limit);
        }
        if Digest(Sha256::digest(bytes).into()) != payload.content {
            return Err(Error::Conflict);
        }
        Ok(())
    }

    /// One bounded read effect; verified bytes are disclosed only after the
    /// outer gate has completed successfully. Errors after entry retain hold.
    pub fn read_local(
        &mut self,
        r: &LiveEffectRequest<'_>,
        ticket: &SignedDataTicket,
        audience: ServiceId,
        payload: &PayloadRef,
        authority: &mut impl EffectAuthority,
        provider: &mut impl LocalDataProvider,
    ) -> Result<Vec<u8>> {
        let scope =
            Self::effect_scope(r, EffectAction::Read(ticket.body.clone(), digest(ticket)?))?;
        let bytes = self.effect_gate(
            r,
            &scope,
            authority,
            |g, now| g.verify_ticket(r, ticket, audience, DataAccess::Read, payload, now),
            |g, edge, attempted| {
                g.claim_ticket(ticket)?;
                // Claim is in-memory before effect; after restart no original
                // lease has a live session. Reopen cannot replay this claim.
                let edge = g.edge_window(edge, &[])?;
                *attempted = true;
                let bytes = provider.read(
                    LocalDataEffect {
                        correlation: &scope.correlation,
                        ticket: ticket.body.ticket,
                        payload,
                        deadline_ms: edge.utc,
                        monotonic_deadline_ms: edge.mono,
                    },
                    payload.bytes as usize,
                )?;
                Self::content(payload, &bytes)?;
                Ok(bytes)
            },
        )?;
        self.local_tickets
            .get_mut(&Self::ticket_key(ticket))
            .ok_or(Error::Corrupt)?
            .state = TicketState::ReadComplete;
        Ok(bytes)
    }

    /// Private stage only. Domain descriptor/actual content/quota authority
    /// must be checked by the gate, and provider must enforce durable private
    /// idempotency. No publication or settlement can be inferred from Ok.
    pub fn stage_local(
        &mut self,
        r: &LiveEffectRequest<'_>,
        ticket: &SignedDataTicket,
        audience: ServiceId,
        payload: &PayloadRef,
        bytes: &[u8],
        authority: &mut impl EffectAuthority,
        provider: &mut impl LocalDataProvider,
    ) -> Result<()> {
        Self::content(payload, bytes)?;
        let scope =
            Self::effect_scope(r, EffectAction::Stage(ticket.body.clone(), digest(ticket)?))?;
        self.effect_gate(
            r,
            &scope,
            authority,
            |g, now| g.verify_ticket(r, ticket, audience, DataAccess::StageWrite, payload, now),
            |g, edge, attempted| {
                if !g.live.get(&r.hold.lease).is_some_and(|l| l.local_start) {
                    return Err(Error::Unauthorized);
                }
                g.claim_ticket(ticket)?;
                let edge = g.edge_window(edge, &[])?;
                *attempted = true;
                provider.stage(
                    LocalDataEffect {
                        correlation: &scope.correlation,
                        ticket: ticket.body.ticket,
                        payload,
                        deadline_ms: edge.utc,
                        monotonic_deadline_ms: edge.mono,
                    },
                    bytes,
                )
            },
        )
    }

    /// At most one local physical start attempt, distinct from enqueue and
    /// from ticket issuance/read. Inputs must exactly match completed reads
    /// for this original assignment, in parameters-then-inputs order.
    pub fn start_local_once(
        &mut self,
        r: &LiveEffectRequest<'_>,
        audience: ServiceId,
        inputs: &[LocalInput<'_>],
        authority: &mut impl EffectAuthority,
        starter: &mut impl LocalStarter,
    ) -> Result<()> {
        let refs = r
            .task
            .requirement
            .parameters
            .iter()
            .chain(&r.task.requirement.inputs.0);
        if inputs.len() != refs.clone().count() || inputs.len() > 33 {
            return Err(Error::Invalid);
        }
        let mut total = 0usize;
        let mut ids = std::collections::BTreeSet::new();
        let mut hashes = Vec::with_capacity(inputs.len());
        for (input, payload) in inputs.iter().zip(refs.clone()) {
            total = total.checked_add(input.bytes.len()).ok_or(Error::Limit)?;
            if total > MAX_LOCAL_EFFECT_BYTES || !ids.insert(Self::ticket_key(input.ticket)) {
                return Err(Error::Limit);
            }
            Self::content(payload, input.bytes)?;
            hashes.push(digest(input.ticket)?);
        }
        let scope = Self::effect_scope(r, EffectAction::Start(hashes))?;
        let buffers: Vec<&[u8]> = inputs.iter().map(|input| input.bytes).collect();
        self.effect_gate(
            r,
            &scope,
            authority,
            |g, now| {
                let mut deadline = r.intent.dispatch_deadline_ms;
                for (input, payload) in inputs.iter().zip(refs.clone()) {
                    deadline = deadline.min(g.verify_ticket(
                        r,
                        input.ticket,
                        audience,
                        DataAccess::Read,
                        payload,
                        now,
                    )?);
                    let record = g
                        .local_tickets
                        .get(&Self::ticket_key(input.ticket))
                        .ok_or(Error::Unauthorized)?;
                    if record.digest != digest(input.ticket)?
                        || record.state != TicketState::ReadComplete
                    {
                        return Err(Error::Unauthorized);
                    }
                }
                Ok(deadline)
            },
            |g, edge, attempted| {
                if g.live.get(&r.hold.lease).ok_or(Error::Stale)?.local_start {
                    return Err(Error::Replay);
                }
                let runtime_deadline_ms = g
                    .store
                    .state
                    .row(&r.hold.key)
                    .and_then(|row| row.runtime_deadline_ms)
                    .ok_or(Error::Corrupt)?;
                let runtime_monotonic_deadline_ms = g
                    .live
                    .get(&r.hold.lease)
                    .and_then(|live| live.monotonic_deadline)
                    .ok_or(Error::Stale)?;
                let edge = g.edge_window(edge, &[])?;
                g.live
                    .get_mut(&r.hold.lease)
                    .ok_or(Error::Stale)?
                    .local_start = true;
                *attempted = true;
                starter.start(LocalStartEffect {
                    task: r.task,
                    correlation: &scope.correlation,
                    profile: &r.admission.body.profile,
                    resources: &r.hold.resources,
                    inputs: &buffers,
                    deadline_ms: edge.utc,
                    monotonic_deadline_ms: edge.mono,
                    runtime_deadline_ms,
                    runtime_monotonic_deadline_ms,
                })
            },
        )
    }
}
