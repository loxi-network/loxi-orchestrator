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
    Publish(ResultCommit, Digest),
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EffectScope {
    pub correlation: LeaseCorrelation,
    pub owner_session: Digest,
    pub semantic_digest: Digest,
    pub intent_digest: Digest,
    pub start_evidence_digest: Option<Digest>,
    pub action: EffectAction,
}

/// Privileged independent local authority. Must authenticate the actual peer,
/// owner/session, exact scope, current registry, independent durable custody
/// and fresh UTC. Issue and use of Read require exact owned input rights;
/// Issue and use of StageWrite require typed private output authorization
/// and cumulative quota; Start requires
/// actual input policy and physical custody. No network, waiting, reentrant
/// Grid access, or blocking callback is supported within this boundary.
/// Returned only by the privileged authority after authenticating current
/// exact consent, revocation, Node custody, continuity and original signed
/// records. Not a wire input or an assertion from the module.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EffectObservation {
    pub time: ReadTime,
    pub phase: DataPhase,
    pub first_effect_accepted_ms: Option<u64>,
    pub current_scope_horizon_ms: u64,
}
/// Exact original and current preimages for the privileged verifier. The
/// effect credential is a signed wrapper, never a bare phase assertion.
pub enum EffectCredential<'a> {
    Data(&'a SignedDataTicket, &'a DataTarget),
    Result(&'a SignedResultCommit, &'a DataTarget),
    Start {
        inputs: &'a [LocalInput<'a>],
        audience: ServiceId,
    },
}
pub struct EffectRecords<'a> {
    pub original: InvocationRecords<'a>,
    pub selection: &'a PlacementSelection,
    pub current_policy: &'a DomainPolicy,
    pub credential: EffectCredential<'a>,
    pub registry_revision: u64,
    pub confirmed_through_ms: u64,
    pub revocation: RevocationFreshness,
}
pub trait EffectAccess {
    fn revalidate(
        &mut self,
        scope: &EffectScope,
        records: &EffectRecords<'_>,
        checkpoint: &ReadCheckpoint,
    ) -> Result<EffectObservation>;
    /// The unique Node/data authority mediates the exact physical effect.
    /// For a first effect it must hold and consume the opaque Node permit,
    /// persist consumption before entry and revalidate both clocks, current
    /// scope and custody after its own flush/callbacks. Acceptance is
    /// linearized with actual mediation, not a Grid flag. For other effects
    /// enforce durable quota/replay and the original invocation's continuity.
    /// No implementation/default here. Invoke operation once or deny;
    /// uncertainty must not allow replay. Grid's closure is not a permit.
    fn mediate(
        &mut self,
        scope: &EffectScope,
        records: &EffectRecords<'_>,
        operation: &mut dyn FnMut() -> Result<()>,
    ) -> Result<()>;
}
pub trait EffectAuthority {
    /// Hold the local authority serialization boundary throughout operation.
    /// Must propagate errors and never call an effect outside the callback.
    /// No default implementation; unavailable external sources mean deny.
    fn with_effect(
        &mut self,
        scope: &EffectScope,
        records: &EffectRecords<'_>,
        operation: impl FnOnce(&mut dyn EffectAccess) -> Result<()>,
    ) -> Result<()>;
}

/// Borrowed local effect context, not an authorization token. Deadlines
/// use the Grid's local UTC and monotonic clock basis.
pub struct LocalDataEffect<'a> {
    pub correlation: &'a LeaseCorrelation,
    pub ticket: TicketId,
    pub payload: &'a PayloadRef,
    pub target: &'a DataTarget,
    pub limit_bytes: u64,
    pub runtime_deadline_ms: Option<u64>,
    pub deadline_ms: u64,
    pub monotonic_deadline_ms: u64,
    pub phase: DataPhase,
    pub barrier: Option<&'a SignedControl>,
}
/// Trusted local bounded effect-entry adapter, not a remote provider. A
/// deployment MUST guarantee nonblocking entry, exact owned ref/correlation,
/// bounds, deadline and private stage idempotency. No publication or ACK.
/// Grid cannot make arbitrary implementation code nonblocking.
pub trait LocalDataProvider {
    fn read(&mut self, effect: LocalDataEffect<'_>, max_bytes: usize) -> Result<Vec<u8>>;
    fn stage(&mut self, effect: LocalDataEffect<'_>, bytes: &[u8]) -> Result<()>;
    /// Exact staged object and durable idempotent publication under the
    /// separately authenticated ResultCommit; no service is provided here.
    fn publish(
        &mut self,
        commit: &SignedResultCommit,
        target: &DataTarget,
        deadline_ms: u64,
        monotonic_deadline_ms: u64,
    ) -> Result<()>;
}

/// Exact data previously disclosed under a consumed ticket. No input may
/// be substituted by the caller before the start gate.
pub struct LocalInput<'a> {
    pub ticket: &'a SignedDataTicket,
    pub target: &'a DataTarget,
    pub bytes: &'a [u8],
}
pub struct LocalStartEffect<'a> {
    pub task: &'a TaskRequest,
    pub correlation: &'a LeaseCorrelation,
    pub profile: &'a ProfileRef,
    pub resources: &'a ResourceClaim,
    pub confirm_request: &'a SignedControl,
    pub confirmation: &'a SignedControl,
    pub start: &'a SignedControl,
    pub inputs: &'a [&'a [u8]],
    pub deadline_ms: u64,
    pub monotonic_deadline_ms: u64,
    /// Actual Grid runtime bound, distinct from the shorter effect-entry
    /// authorization horizon. Not a promise of continued authorization.
    pub runtime_deadline_ms: Option<u64>,
    pub barrier: &'a SignedControl,
    pub max_execution_ms: Option<u64>,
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
    start: SignedControl,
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
            start: assignment.start.clone(),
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
    observation: EffectObservation,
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

    fn effect_scope(&self, r: &LiveEffectRequest<'_>, action: EffectAction) -> Result<EffectScope> {
        let correlation = LeaseCorrelation::from_hold(r.hold)?;
        let row = self.proof_row(&correlation)?;
        Ok(EffectScope {
            correlation,
            owner_session: r.grant.body.session,
            semantic_digest: r.task.semantic_digest()?,
            intent_digest: digest(r.intent)?,
            start_evidence_digest: row.barrier.as_ref().map(digest).transpose()?,
            action,
        })
    }
    fn effect_binding(
        &self,
        r: &LiveEffectRequest<'_>,
        now: u64,
        observation: EffectObservation,
    ) -> Result<Window> {
        let corr = LeaseCorrelation::from_hold(r.hold)?;
        let row = self.proof_row(&corr)?;
        let hold = row.active().ok_or(Error::Unauthorized)?;
        let live = self.live.get(&hold.lease).ok_or(Error::Stale)?;
        // A local delivery is an original transport record, never a permit.
        let active_recovery = row.entry.state == TaskState::Unknown
            && observation.phase == DataPhase::Active
            && row.barrier.is_some()
            && r.task.requirement.policy.continuation == ContinuationMode::OriginalProcessOnly;
        if (row.entry.state != TaskState::Dispatched && !active_recovery)
            || row.stop_requested
            || !row.sent
            || live.local_delivery.as_ref().is_none_or(|delivery| {
                &delivery.hold != r.hold
                    || &delivery.intent != r.intent
                    || row.start.as_ref() != Some(&delivery.start)
            })
            || hold != r.hold
            || row.intent.as_ref() != Some(r.intent)
            || &live.task != r.task
            || &live.grant != r.grant
            || &live.admission != r.admission
            || row.owner_session != r.grant.body.session
            || r.handle.worker != hold.placement.worker
        {
            return Err(Error::Unauthorized);
        }
        let logical = self
            .store
            .state
            .ledger(hold.placement.host, hold.placement.topology_digest)?;
        if !logical.charges.0.contains(&row.charge()?) {
            return Err(Error::Corrupt);
        }
        let original = row.start_records()?.ok_or(Error::Corrupt)?;
        original.bind()?;
        r.intent.bind_grant(&r.admission.body, r.grant)?;
        let barrier = row
            .barrier
            .as_ref()
            .map(|b| ExecutionBarrier::bind_signed(b, &original, now))
            .transpose()?;
        let mut utc = observation
            .time
            .expires_ms
            .min(observation.current_scope_horizon_ms)
            .min(self.registry.live(now)?);
        let mut mono = u64::MAX;
        match (
            observation.phase,
            barrier,
            observation.first_effect_accepted_ms,
        ) {
            (DataPhase::PreBarrierRead, None, None)
            | (DataPhase::FirstEffectRead, Some(_), None) => {
                self.bound_hold(hold, live, now)?;
                let (session, _) =
                    self.session_for_domain(hold.placement.worker, &hold.key.domain, now)?;
                if session.handle.connection != r.handle.connection
                    || session.handle.epoch != r.handle.epoch
                    || session.handle.worker != r.handle.worker
                    || row.worker_key != Some(session.key)
                {
                    return Err(Error::Unauthorized);
                }
                r.intent.live_start(now)?;
                let start = row.start.as_ref().ok_or(Error::Corrupt)?;
                start.message.context.validity.live(now, 0)?;
                utc = utc.min(self.start_session_end(session, &hold.key.domain)?);
                utc = utc
                    .min(r.intent.dispatch_deadline_ms)
                    .min(start.message.context.validity.expires_ms);
                mono = live.monotonic_deadline.min(session.monotonic_deadline);
            }
            (DataPhase::Active, Some(b), Some(accepted)) => {
                if accepted < b.barrier_ms
                    || accepted
                        < row
                            .barrier
                            .as_ref()
                            .ok_or(Error::Corrupt)?
                            .message
                            .context
                            .validity
                            .issued_ms
                    || accepted >= r.intent.dispatch_deadline_ms
                    || accepted
                        >= row
                            .start
                            .as_ref()
                            .ok_or(Error::Corrupt)?
                            .message
                            .context
                            .validity
                            .expires_ms
                    || accepted > now
                    || b.runtime_deadline_ms.is_some_and(|d| accepted >= d)
                {
                    return Err(Error::Unauthorized);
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
                // Old owner/offer/session/start TTL does not govern a new
                // effect on an already accepted invocation. Current physical
                // custody and delegated scope must be authenticated by the
                // independent EffectAccess, including Node-local mono cap.
                // Never reconstitute a local delivery after restart.
            }
            _ => return Err(Error::Unauthorized),
        }
        if let Some(d) = barrier.and_then(|b| b.runtime_deadline_ms) {
            utc = utc.min(d);
        }
        if now >= utc || self.last_mono >= mono {
            return Err(Error::Stale);
        }
        Ok(Window { utc, mono })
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
        records: &EffectRecords<'_>,
        checkpoint: &ReadCheckpoint,
    ) -> Result<Sample> {
        self.effect_checkpoint(checkpoint)?;
        let floor = self.trusted_now()?;
        let mono = self.last_mono;
        let result = access.revalidate(scope, records, checkpoint);
        self.effect_checkpoint(checkpoint)?;
        let time = result?;
        let now = self.trusted_now()?;
        Self::check_read_time(time.time, floor, now)?;
        if self.last_mono - mono >= time.time.expires_ms - time.time.observed_ms {
            return Err(Error::Stale);
        }
        Ok(Sample {
            observation: time,
            floor,
            mono,
        })
    }

    fn edge_window(&mut self, window: Window, samples: &[Sample]) -> Result<Window> {
        let now = self.trusted_now()?;
        let mut edge = window;
        for sample in samples {
            Self::check_read_time(sample.observation.time, sample.floor, now)?;
            edge.utc = edge
                .utc
                .min(sample.observation.time.expires_ms)
                .min(sample.observation.current_scope_horizon_ms);
            edge.mono = edge.mono.min(
                sample
                    .mono
                    .checked_add(
                        edge.utc
                            .checked_sub(sample.observation.time.observed_ms)
                            .ok_or(Error::Stale)?,
                    )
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
        credential: EffectCredential<'_>,
        authority: &mut impl EffectAuthority,
        validate: impl Fn(&Self, u64, EffectObservation) -> Result<u64>,
        effect: impl FnOnce(&mut Self, Window, EffectObservation, &mut bool) -> Result<T>,
    ) -> Result<T> {
        let checkpoint = self.read_checkpoint()?;
        self.trusted_now()?;
        // Clone the bounded exact records once, so the authority can hold its
        // independent lock while Grid validates and enters a mutable effect.
        let row = self.proof_row(&scope.correlation)?.clone();
        let selection = self
            .live
            .get(&request.hold.lease)
            .ok_or(Error::Stale)?
            .selection
            .clone();
        let current_policy = self.registry.policy(&request.task.key.domain)?.clone();
        let records = EffectRecords {
            original: row.invocation_records()?,
            selection: &selection,
            current_policy: &current_policy,
            credential,
            registry_revision: self.registry.revision,
            confirmed_through_ms: self.registry.confirmed_through_ms,
            revocation: self.registry.revocation,
        };
        let mut attempted = false;
        let mut captured = None;
        let mut effect = Some(effect);
        let gate_result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            authority.with_effect(scope, &records, |access| {
                let first = self.effect_sample(access, scope, &records, &checkpoint)?;
                let now = self.trusted_now()?;
                let mut first_window = self.effect_binding(request, now, first.observation)?;
                first_window.utc = first_window
                    .utc
                    .min(validate(self, now, first.observation)?);
                let first_window = self.edge_window(first_window, &[first])?;
                let second = self.effect_sample(access, scope, &records, &checkpoint)?;
                let now = self.trusted_now()?;
                if first.observation.phase != second.observation.phase
                    || first.observation.first_effect_accepted_ms
                        != second.observation.first_effect_accepted_ms
                {
                    return Err(Error::Unauthorized);
                }
                let mut window = self.effect_binding(request, now, second.observation)?;
                window.utc = window
                    .utc
                    .min(validate(self, now, second.observation)?)
                    .min(first_window.utc);
                window.mono = window.mono.min(first_window.mono);
                self.effect_checkpoint(&checkpoint)?;
                let edge = self.edge_window(window, &[first, second])?;
                let issue = matches!(scope.action, EffectAction::Issue(..));
                let mut value = None;
                let mut duplicate = false;
                let mut invoke = || {
                    if effect.is_none() {
                        duplicate = true;
                        return Err(Error::Replay);
                    }
                    self.effect_checkpoint(&checkpoint)?;
                    let edge = self.edge_window(edge, &[])?;
                    let operation = effect.take().ok_or(Error::Replay)?;
                    value = Some(operation(self, edge, second.observation, &mut attempted)?);
                    Ok(())
                };
                if issue {
                    invoke()?;
                } else {
                    access.mediate(scope, &records, &mut invoke)?;
                }
                if duplicate {
                    return Err(Error::Replay);
                }
                let value = value.ok_or(Error::Unauthorized)?;
                let third = self.effect_sample(access, scope, &records, &checkpoint)?;
                let now = self.trusted_now()?;
                let first_effect = !issue && second.observation.phase == DataPhase::FirstEffectRead;
                if first_effect {
                    if third.observation.phase != DataPhase::Active
                        || third.observation.first_effect_accepted_ms.is_none()
                    {
                        return Err(Error::Unauthorized);
                    }
                } else if third.observation.phase != second.observation.phase
                    || third.observation.first_effect_accepted_ms
                        != second.observation.first_effect_accepted_ms
                {
                    return Err(Error::Unauthorized);
                }
                self.effect_binding(request, now, third.observation)?;
                // The original ticket is never changed into an Active ticket.
                // For first-effect mediation, check the same pre-effect shape and
                // expiry at the return edge, and independent accepted evidence.
                validate(self, now, second.observation)?;
                self.edge_window(window, &[first, second, third])?;
                captured = Some((value, window, [first, second, third]));
                Ok(())
            })
        }));
        let result = (|| {
            self.effect_checkpoint(&checkpoint)?;
            gate_result.map_err(|_| Error::Unauthorized)??;
            let (value, window, samples) = captured.ok_or(Error::Unauthorized)?;
            let now = self.trusted_now()?;
            self.effect_binding(request, now, samples[2].observation)?;
            validate(self, now, samples[1].observation)?;
            self.effect_checkpoint(&checkpoint)?;
            self.edge_window(window, &samples)?;
            Ok(value)
        })();
        if result.is_err() && attempted {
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

    fn data_inputs<'a>(
        &'a self,
        r: &'a LiveEffectRequest<'a>,
        audience: ServiceId,
        target: &'a DataTarget,
        observation: EffectObservation,
    ) -> Result<DataTicketInputs<'a>> {
        let row = self.proof_row(&LeaseCorrelation::from_hold(r.hold)?)?;
        let l = self.live.get(&r.hold.lease).ok_or(Error::Stale)?;
        let s = &l.selection;
        let ControlBody::ExecutionAuthorization(authorization) = &s.authorization.message.body
        else {
            return Err(Error::Corrupt);
        };
        Ok(DataTicketInputs {
            admission: r.admission,
            request: r.task,
            grant: r.grant,
            profile: &s.profile,
            manifest: &s.manifest,
            hold: r.hold,
            confirm_request: row.confirm_request.as_ref().ok_or(Error::Corrupt)?,
            confirmation: row.confirmation.as_ref().ok_or(Error::Corrupt)?,
            intent: r.intent,
            start_command: row.start.as_ref().ok_or(Error::Corrupt)?,
            barrier: row.barrier.as_ref(),
            phase: observation.phase,
            first_effect_accepted_ms: observation.first_effect_accepted_ms,
            policy: &s.policy,
            provider_policy: &s.provider_policy,
            current_policy: self.registry.policy(&r.task.key.domain)?,
            current_scope_horizon_ms: observation.current_scope_horizon_ms,
            expected_data_service: audience,
            target_descriptor: target,
            executor: &s.executor,
            authorization,
            provision: &s.provision,
            offer: &s.offer,
            owner_session: row.owner_session,
            owner_expires_ms: l.owner_expires_ms,
            revocation_freshness: self.registry.revocation,
            confirmed_through_ms: Some(self.registry.confirmed_through_ms),
        })
    }
    fn verify_ticket(
        &self,
        r: &LiveEffectRequest<'_>,
        ticket: &SignedDataTicket,
        audience: ServiceId,
        direction: DataAccess,
        target: &DataTarget,
        payload: &PayloadRef,
        now: u64,
        observation: EffectObservation,
    ) -> Result<u64> {
        ticket.validate()?;
        let t = &ticket.body;
        let c = &t.context;
        if audience.0 == [0; 16]
            || c.audience != Audience::DataPlane
            || c.audience_id != audience
            || c.purpose
                != match direction {
                    DataAccess::Read => Purpose::DataAccess,
                    DataAccess::StageWrite => Purpose::StageWrite,
                    DataAccess::PublishResult => return Err(Error::Unauthorized),
                }
            || t.phase != observation.phase
            || t.access != direction
            || &t.payload != payload
            || t.ticket.0 == [0; 16]
            || t.payload.bytes > MAX_LOCAL_EFFECT_BYTES as u64
        {
            return Err(Error::Unauthorized);
        }
        t.bind(&self.data_inputs(r, audience, target, observation)?, now)?;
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
        target: &DataTarget,
        payload: &PayloadRef,
        authority: &mut impl EffectAuthority,
    ) -> Result<SignedDataTicket> {
        let hash = digest(candidate)?;
        let key = Self::ticket_key(candidate);
        let scope = self.effect_scope(r, EffectAction::Issue(candidate.body.clone(), hash))?;
        let accepted = self.effect_gate(
            r,
            &scope,
            EffectCredential::Data(candidate, target),
            authority,
            |g, now, observation| {
                g.verify_ticket(
                    r,
                    candidate,
                    audience,
                    direction,
                    target,
                    payload,
                    now,
                    observation,
                )
            },
            |g, _, _, _| {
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
        let body = &ticket.body;
        let key = (body.correlation.invocation, body.access, body.target);
        let used = self.local_usage.get(&key).copied().unwrap_or(0);
        let next = used.checked_add(body.payload.bytes).ok_or(Error::Limit)?;
        if next > body.limit_bytes {
            return Err(Error::Limit);
        }
        record.state = TicketState::Attempted;
        self.local_usage.insert(key, next);
        Ok(())
    }

    fn barrier_deadline(&self, r: &LiveEffectRequest<'_>) -> Result<Option<u64>> {
        let row = self.store.state.row(&r.hold.key).ok_or(Error::Corrupt)?;
        match row.barrier.as_ref().map(|s| &s.message.body) {
            Some(ControlBody::ExecutionBarrier(b)) => Ok(b.runtime_deadline_ms),
            None => Ok(None),
            _ => Err(Error::Corrupt),
        }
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
        target: &DataTarget,
        payload: &PayloadRef,
        authority: &mut impl EffectAuthority,
        provider: &mut impl LocalDataProvider,
    ) -> Result<Vec<u8>> {
        let scope =
            self.effect_scope(r, EffectAction::Read(ticket.body.clone(), digest(ticket)?))?;
        let bytes = self.effect_gate(
            r,
            &scope,
            EffectCredential::Data(ticket, target),
            authority,
            |g, now, observation| {
                g.verify_ticket(
                    r,
                    ticket,
                    audience,
                    DataAccess::Read,
                    target,
                    payload,
                    now,
                    observation,
                )
            },
            |g, edge, observation, attempted| {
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
                        target,
                        limit_bytes: ticket.body.limit_bytes,
                        runtime_deadline_ms: g.barrier_deadline(r)?,
                        phase: observation.phase,
                        barrier: g
                            .store
                            .state
                            .row(&r.hold.key)
                            .ok_or(Error::Corrupt)?
                            .barrier
                            .as_ref(),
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
        target: &DataTarget,
        payload: &PayloadRef,
        bytes: &[u8],
        authority: &mut impl EffectAuthority,
        provider: &mut impl LocalDataProvider,
    ) -> Result<()> {
        Self::content(payload, bytes)?;
        let scope =
            self.effect_scope(r, EffectAction::Stage(ticket.body.clone(), digest(ticket)?))?;
        self.effect_gate(
            r,
            &scope,
            EffectCredential::Data(ticket, target),
            authority,
            |g, now, observation| {
                g.verify_ticket(
                    r,
                    ticket,
                    audience,
                    DataAccess::StageWrite,
                    target,
                    payload,
                    now,
                    observation,
                )
            },
            |g, edge, observation, attempted| {
                if observation.phase != DataPhase::Active {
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
                        target,
                        limit_bytes: ticket.body.limit_bytes,
                        runtime_deadline_ms: g.barrier_deadline(r)?,
                        phase: observation.phase,
                        barrier: g
                            .store
                            .state
                            .row(&r.hold.key)
                            .ok_or(Error::Corrupt)?
                            .barrier
                            .as_ref(),
                        deadline_ms: edge.utc,
                        monotonic_deadline_ms: edge.mono,
                    },
                    bytes,
                )
            },
        )
    }

    /// Accept a separately signed publication commit only under an Active
    /// invocation. The privileged adapter must prove exact staged custody
    /// and durable commit replay semantics; a successful stage isn't a grant.
    pub fn publish_local(
        &mut self,
        r: &LiveEffectRequest<'_>,
        commit: &SignedResultCommit,
        audience: ServiceId,
        target: &DataTarget,
        authority: &mut impl EffectAuthority,
        provider: &mut impl LocalDataProvider,
    ) -> Result<()> {
        commit.validate()?;
        let hash = digest(commit)?;
        let scope = self.effect_scope(r, EffectAction::Publish(commit.body.clone(), hash))?;
        let key = (commit.body.context.issuer, commit.body.commit);
        self.effect_gate(
            r,
            &scope,
            EffectCredential::Result(commit, target),
            authority,
            |g, now, observation| {
                commit
                    .body
                    .bind(&g.data_inputs(r, audience, target, observation)?, now)?;
                let c = &commit.body.context;
                g.registry
                    .keys
                    .get(&(c.issuer, c.key))
                    .ok_or(Error::Unauthorized)?
                    .verify(c.algorithm, &encode(&commit.body)?, &commit.signature.0 .0)?;
                Ok(c.validity.expires_ms)
            },
            |g, edge, _, attempted| {
                if g.local_tickets.contains_key(&key) {
                    return Err(Error::Replay);
                }
                if g.local_tickets.len() >= MAX_NONCES {
                    return Err(Error::Limit);
                }
                g.local_tickets.insert(
                    key,
                    TicketRecord {
                        digest: hash,
                        state: TicketState::Attempted,
                    },
                );
                let edge = g.edge_window(edge, &[])?;
                *attempted = true;
                provider.publish(commit, target, edge.utc, edge.mono)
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
        let scope = self.effect_scope(r, EffectAction::Start(hashes))?;
        let buffers: Vec<&[u8]> = inputs.iter().map(|input| input.bytes).collect();
        self.effect_gate(
            r,
            &scope,
            EffectCredential::Start { inputs, audience },
            authority,
            |g, now, observation| {
                if observation.phase == DataPhase::PreBarrierRead {
                    return Err(Error::Unauthorized);
                }
                let deadline = g.effect_binding(r, now, observation)?.utc;
                for (input, payload) in inputs.iter().zip(refs.clone()) {
                    // The exact pre-read was already verified and consumed.
                    // A completed historical read never authorizes another
                    // transfer; the current start/continuation gate checks
                    // the original input consent and Node custody.
                    if input.ticket.body.correlation != scope.correlation
                        || input.ticket.body.access != DataAccess::Read
                        || &input.ticket.body.payload != payload
                        || input.ticket.body.target != digest(input.target)?
                        || input.target.service != audience
                    {
                        return Err(Error::Unauthorized);
                    }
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
            |g, edge, _observation, attempted| {
                if g.live.get(&r.hold.lease).ok_or(Error::Stale)?.local_start {
                    return Err(Error::Replay);
                }
                let runtime_deadline_ms = g.barrier_deadline(r)?;
                let edge = g.edge_window(edge, &[])?;
                g.live
                    .get_mut(&r.hold.lease)
                    .ok_or(Error::Stale)?
                    .local_start = true;
                *attempted = true;
                let row = g.store.state.row(&r.hold.key).ok_or(Error::Corrupt)?;
                starter.start(LocalStartEffect {
                    task: r.task,
                    correlation: &scope.correlation,
                    profile: &r.admission.body.profile,
                    resources: &r.hold.resources,
                    confirm_request: row.confirm_request.as_ref().ok_or(Error::Corrupt)?,
                    confirmation: row.confirmation.as_ref().ok_or(Error::Corrupt)?,
                    start: row.start.as_ref().ok_or(Error::Corrupt)?,
                    inputs: &buffers,
                    deadline_ms: edge.utc,
                    monotonic_deadline_ms: edge.mono,
                    runtime_deadline_ms,
                    barrier: row.barrier.as_ref().ok_or(Error::Unauthorized)?,
                    max_execution_ms: r.intent.max_execution_ms,
                })
            },
        )
    }
}
