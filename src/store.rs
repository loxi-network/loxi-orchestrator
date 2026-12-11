use crate::{history::History, Error, Result};
use fs2::FileExt;
use loxi_core::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
};

const MAX_STORE_BYTES: usize = 32 * 1024 * 1024;
pub(crate) const MAX_ROWS: usize = 4096;
pub(crate) const MAX_NONCES: usize = 16384;
// A recovery attempt is never overwritten by a later attempt; the original
// response can arrive after expiry. Bounded history fails closed at capacity.
pub(crate) const MAX_RECOVERY_ATTEMPTS: usize = 16;
#[derive(Clone)]
pub(crate) struct RecoveryAttempt {
    pub binding: SignedRecoveryBinding,
    pub registry_revision: u64,
    pub fence: Option<SignedControl>,
}
#[derive(Clone)]
pub(crate) struct Row {
    pub entry: JournalEntry,
    pub owner_session: Digest,
    pub hold: Option<Hold>,
    pub task: Option<TaskRequest>,
    pub admission: Option<SignedAdmission>,
    pub grant: Option<SignedOwnerGrant>,
    pub stop_requested: bool,
    pub original_g: Option<ResourceLedgerView>,
    pub confirm_request: Option<SignedControl>,
    pub confirm_sent: bool,
    pub confirmation: Option<SignedControl>,
    pub intent: Option<DispatchIntent>,
    pub start: Option<SignedControl>,
    pub barrier: Option<SignedControl>,
    pub sent: bool,
    pub recovery: Vec<RecoveryAttempt>,
    pub receipt: Option<SignedControl>,
    pub proof: Option<ReleaseProof>,
    pub proof_recovery: Option<Digest>,
    pub worker_key: Option<Digest>,
}
#[derive(Clone, Default)]
pub(crate) struct State {
    pub revision: u64,
    pub watermark: u64,
    pub grid: Option<ServiceId>,
    pub authority_epoch: u64,
    pub last_ms: u64,
    pub restart_floor_ms: u64,
    pub blocked_watermark_ms: Option<u64>,
    pub fence: u64,
    pub rows: Vec<Row>,
    pub nonces: BTreeSet<GrantReplayKey>,
    pub leases: BTreeSet<LeaseId>,
    pub invocations: BTreeSet<InvocationId>,
    pub controls: BTreeMap<ControlReplayKey, Digest>,
    pub history: History,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DiskRecovery {
    binding: Vec<u8>,
    registry_revision: u64,
    fence: Option<Vec<u8>>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DiskRow {
    entry: Vec<u8>,
    owner_session: [u8; 32],
    hold: Option<Vec<u8>>,
    task: Option<Vec<u8>>,
    admission: Option<Vec<u8>>,
    grant: Option<Vec<u8>>,
    stop_requested: bool,
    original_g: Option<Vec<u8>>,
    confirm_request: Option<Vec<u8>>,
    confirm_sent: bool,
    confirmation: Option<Vec<u8>>,
    intent: Option<Vec<u8>>,
    start: Option<Vec<u8>>,
    barrier: Option<Vec<u8>>,
    sent: bool,
    recovery: Vec<DiskRecovery>,
    receipt: Option<Vec<u8>>,
    proof: Option<Vec<u8>>,
    proof_recovery: Option<[u8; 32]>,
    worker_key: Option<[u8; 32]>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Disk {
    version: u8,
    revision: u64,
    watermark: u64,
    grid: Option<[u8; 16]>,
    authority_epoch: u64,
    last_ms: u64,
    restart_floor_ms: u64,
    blocked_watermark_ms: Option<u64>,
    fence: u64,
    rows: Vec<DiskRow>,
    nonces: Vec<([u8; 16], [u8; 16])>,
    leases: Vec<[u8; 16]>,
    invocations: Vec<[u8; 16]>,
    controls: Vec<([u8; 16], [u8; 32], [u8; 32])>,
    history: History,
}
impl Row {
    pub fn active(&self) -> Option<&Hold> {
        if self.receipt.is_none() {
            self.hold.as_ref()
        } else {
            None
        }
    }
    pub fn confirm_body(&self) -> Result<&ConfirmRequest> {
        match self.confirm_request.as_ref().map(|s| &s.message.body) {
            Some(ControlBody::ConfirmRequest(x)) => Ok(x),
            _ => Err(Error::Corrupt),
        }
    }
    pub fn confirmation_body(&self) -> Result<Option<&NodeConfirmation>> {
        match self.confirmation.as_ref().map(|s| &s.message.body) {
            Some(ControlBody::NodeConfirmation(x)) => Ok(Some(x)),
            None => Ok(None),
            _ => Err(Error::Corrupt),
        }
    }
    pub fn positive(&self) -> Result<Option<&NodeConfirmation>> {
        Ok(self
            .confirmation_body()?
            .filter(|c| c.outcome == ConfirmationOutcomeKind::Confirmed))
    }
    pub fn receipt_body(&self) -> Result<Option<&SettlementReceipt>> {
        match self.receipt.as_ref().map(|s| &s.message.body) {
            Some(ControlBody::SettlementReceipt(x)) => Ok(Some(x)),
            None => Ok(None),
            _ => Err(Error::Corrupt),
        }
    }
    pub(crate) fn recovery_for_fence(&self, d: Digest) -> Result<&RecoveryAttempt> {
        for a in &self.recovery {
            if let Some(s) = &a.fence {
                if let ControlBody::RecoveryFenceRequest(f) = &s.message.body {
                    if digest(f)? == d {
                        return Ok(a);
                    }
                }
            }
        }
        Err(Error::Corrupt)
    }
    pub fn confirmation_evidence(
        &self,
        c: &NodeConfirmation,
    ) -> Result<Option<RecoveryFenceEvidence<'_>>> {
        if let Some(d) = c.recovery_fence_digest {
            let a = self.recovery_for_fence(d)?;
            Ok(Some(RecoveryFenceEvidence {
                fence: a.fence.as_ref().ok_or(Error::Corrupt)?,
                recovery: &a.binding,
            }))
        } else {
            Ok(None)
        }
    }
    // Role6 and direct role9/11 proofs remain bound to the original
    // authority (or the exact historical role13 fencing attempt).
    pub(crate) fn confirmation_authority_revision(&self) -> Result<u64> {
        match self
            .confirmation_body()?
            .and_then(|c| c.recovery_fence_digest)
        {
            Some(fence) => Ok(self.recovery_for_fence(fence)?.registry_revision),
            None => Ok(self
                .hold
                .as_ref()
                .ok_or(Error::Corrupt)?
                .placement
                .registry_rev),
        }
    }
    fn positive_proof_recovery(&self) -> Result<Option<&RecoveryAttempt>> {
        let Some(hash) = self.proof_recovery else {
            return Ok(None);
        };
        if self.positive()?.is_none() {
            return Err(Error::Corrupt);
        }
        for a in &self.recovery {
            if digest(&a.binding)? == hash && a.fence.is_none() {
                return Ok(Some(a));
            }
        }
        Err(Error::Corrupt)
    }
    pub(crate) fn direct_or_recovered_proof_revision(&self, proof: &ReleaseProof) -> Result<u64> {
        if matches!(proof, ReleaseProof::NeverDispatched(_)) {
            if let Some(attempt) = self.positive_proof_recovery()? {
                return Ok(attempt.registry_revision);
            }
        }
        self.confirmation_authority_revision()
    }
    pub(crate) fn invocation_records(&self) -> Result<crate::InvocationRecords<'_>> {
        Ok(crate::InvocationRecords {
            task: self.task.as_ref().ok_or(Error::Corrupt)?,
            grant: self.grant.as_ref().ok_or(Error::Corrupt)?,
            admission: self.admission.as_ref().ok_or(Error::Corrupt)?,
            hold: self.hold.as_ref().ok_or(Error::Corrupt)?,
            confirm_request: self.confirm_request.as_ref().ok_or(Error::Corrupt)?,
            confirmation: self.confirmation.as_ref(),
            intent: self.intent.as_ref(),
            start: self.start.as_ref(),
            barrier: self.barrier.as_ref(),
        })
    }
    pub fn start_records(&self) -> Result<Option<StartRecords<'_>>> {
        let Some(intent) = &self.intent else {
            return Ok(None);
        };
        Ok(Some(StartRecords {
            hold: self.hold.as_ref().ok_or(Error::Corrupt)?,
            admission: &self.admission.as_ref().ok_or(Error::Corrupt)?.body,
            task: self.task.as_ref().ok_or(Error::Corrupt)?,
            confirm_request: self.confirm_request.as_ref().ok_or(Error::Corrupt)?,
            confirmation: self.confirmation.as_ref().ok_or(Error::Corrupt)?,
            intent,
            start_command: self.start.as_ref().ok_or(Error::Corrupt)?,
        }))
    }
    pub fn release_records(&self, proof: &ReleaseProof) -> Result<ReleaseRecords<'_>> {
        let selected = match proof {
            ReleaseProof::Recovery(s) => {
                let ControlBody::Reconciliation(r) = &s.message.body else {
                    return Err(Error::Corrupt);
                };
                let mut found = None;
                for a in &self.recovery {
                    if digest(&a.binding)? == r.recovery_binding_digest {
                        found = Some(a);
                        break;
                    }
                }
                Some(found.ok_or(Error::Corrupt)?)
            }
            ReleaseProof::NeverDispatched(_) if self.proof_recovery.is_some() => {
                self.positive_proof_recovery()?
            }
            _ => match self
                .confirmation_body()?
                .and_then(|c| c.recovery_fence_digest)
            {
                Some(d) => Some(self.recovery_for_fence(d)?),
                None => None,
            },
        };
        Ok(ReleaseRecords {
            task: self.task.as_ref().ok_or(Error::Corrupt)?,
            admission: &self.admission.as_ref().ok_or(Error::Corrupt)?.body,
            confirm_request: self.confirm_request.as_ref().ok_or(Error::Corrupt)?,
            confirmation: self.confirmation.as_ref(),
            intent: self.intent.as_ref(),
            start_command: self.start.as_ref(),
            start_evidence: self.barrier.as_ref(),
            recovery: selected.map(|a| &a.binding),
            recovery_fence: selected.and_then(|a| a.fence.as_ref()),
        })
    }
    pub fn charge(&self) -> Result<ChargeRow> {
        let h = self.hold.as_ref().ok_or(Error::Corrupt)?;
        Ok(ChargeRow {
            grid: h.placement.grid,
            authority_epoch: h.placement.authority_epoch,
            lease: h.lease,
            invocation: h.invocation,
            fence: h.fence,
            claim: h.resources.clone(),
        })
    }
}
impl State {
    pub fn held_hosts(&self) -> BTreeSet<HostId> {
        self.rows
            .iter()
            .filter_map(Row::active)
            .map(|h| h.placement.host)
            .collect()
    }
    pub fn row(&self, key: &IdempotencyKey) -> Option<&Row> {
        self.rows.iter().find(|r| &r.entry.key == key)
    }
    pub fn row_mut(&mut self, key: &IdempotencyKey) -> Option<&mut Row> {
        self.rows.iter_mut().find(|r| &r.entry.key == key)
    }
    pub fn ledger(&self, host: HostId, topology_digest: Digest) -> Result<ResourceLedgerView> {
        let mut charges = Vec::new();
        for r in self
            .rows
            .iter()
            .filter(|r| r.active().is_some_and(|h| h.placement.host == host))
        {
            charges.push(r.charge()?);
        }
        charges.sort_by_key(|c| c.key());
        let g = ResourceLedgerView {
            host,
            topology_digest,
            charges: List(charges),
        };
        g.validate()?;
        Ok(g)
    }
    pub fn pending_lane(&self, host: HostId) -> bool {
        self.rows.iter().any(|r| {
            r.active().is_some_and(|h| h.placement.host == host)
                && !matches!(r.positive(), Ok(Some(_)))
        })
    }
    pub fn remember_control(&mut self, s: &SignedControl) -> Result<()> {
        s.validate()?;
        let k = s.message.replay_key()?;
        if self.controls.contains_key(&k) {
            return Err(Error::Replay);
        }
        if self.controls.len() >= MAX_NONCES {
            return Err(Error::Limit);
        }
        self.controls.insert(k, digest(s)?);
        Ok(())
    }
    fn check_control(&self, s: &SignedControl) -> Result<()> {
        s.validate()?;
        if self.controls.get(&s.message.replay_key()?) != Some(&digest(s)?)
            || s.message.context.validity.issued_ms > self.last_ms
            || Some(s.message.context.grid) != self.grid
            || s.message.context.authority_epoch != self.authority_epoch
        {
            return Err(Error::Corrupt);
        }
        Ok(())
    }
    fn validate(&self) -> Result<()> {
        self.history.validate()?;
        if self.rows.len() > MAX_ROWS
            || self.nonces.len() > MAX_NONCES
            || self.leases.len() > MAX_NONCES
            || self.invocations.len() > MAX_NONCES
            || self.controls.len() > MAX_NONCES
        {
            return Err(Error::Limit);
        }
        if self.grid.is_none()
            && (self.revision != 0
                || self.authority_epoch != 0
                || !self.rows.is_empty()
                || !self.nonces.is_empty()
                || !self.leases.is_empty()
                || !self.invocations.is_empty()
                || !self.controls.is_empty()
                || self.restart_floor_ms != 0
                || self.blocked_watermark_ms.is_some())
        {
            return Err(Error::Corrupt);
        }
        if self
            .grid
            .is_some_and(|g| g.0 == [0; 16] || self.authority_epoch == 0 || self.revision == 0)
            || self.watermark > self.last_ms
        {
            return Err(Error::Corrupt);
        }
        if self.grid.is_some()
            && (self.restart_floor_ms <= self.watermark
                || self
                    .blocked_watermark_ms
                    .is_some_and(|f| f <= self.watermark || f < self.last_ms))
        {
            return Err(Error::Corrupt);
        }
        if self
            .nonces
            .iter()
            .any(|k| k.issuer.0 == [0; 16] || k.jti.0 == [0; 16])
            || self.leases.iter().any(|l| l.0 == [0; 16])
            || self.invocations.iter().any(|i| i.0 == [0; 16])
            || self
                .controls
                .keys()
                .any(|k| k.issuer.0 == [0; 16] || k.nonce.0 == [0; 32])
        {
            return Err(Error::Corrupt);
        }
        let mut keys = BTreeSet::new();
        let mut fences = BTreeSet::new();
        let mut leases = BTreeSet::new();
        let mut invocations = BTreeSet::new();
        let mut receipts = BTreeSet::new();
        let mut active_hosts = BTreeMap::new();
        let mut lanes = BTreeSet::new();
        for r in &self.rows {
            r.entry.validate()?;
            if !keys.insert(encode(&r.entry.key)?)
                || r.owner_session.0 == [0; 32]
                || r.receipt.is_some() != r.proof.is_some()
                || r.proof_recovery.is_some()
                    && !matches!(r.proof, Some(ReleaseProof::NeverDispatched(_)))
                || r.recovery.len() > MAX_RECOVERY_ATTEMPTS
            {
                return Err(Error::Corrupt);
            }
            let Some(h) = &r.hold else {
                if r.entry.state != TaskState::Failed
                    || r.entry.lease.is_some()
                    || r.task.is_some()
                    || r.admission.is_some()
                    || r.grant.is_some()
                    || r.stop_requested
                    || r.original_g.is_some()
                    || r.confirm_request.is_some()
                    || r.confirm_sent
                    || r.confirmation.is_some()
                    || r.intent.is_some()
                    || r.start.is_some()
                    || r.barrier.is_some()
                    || r.sent
                    || !r.recovery.is_empty()
                    || r.receipt.is_some()
                    || r.worker_key.is_some()
                {
                    return Err(Error::Corrupt);
                }
                continue;
            };
            let task = r.task.as_ref().ok_or(Error::Corrupt)?;
            let a = r.admission.as_ref().ok_or(Error::Corrupt)?;
            let g = r.original_g.as_ref().ok_or(Error::Corrupt)?;
            a.validate()?;
            let grant = r.grant.as_ref().ok_or(Error::Corrupt)?;
            grant.validate()?;
            if grant.body.key != h.key
                || grant.body.grant != h.grant
                || grant.body.requirement_digest != h.semantic_digest
                || digest(&grant.body)? != a.body.grant_digest
                || grant.body.session != r.owner_session
                || !self.nonces.contains(&grant.body.replay_key()?)
            {
                return Err(Error::Corrupt);
            }
            h.bind(&a.body)?;
            if task.key != h.key
                || task.semantic_digest()? != h.semantic_digest
                || h.key != r.entry.key
                || h.semantic_digest != r.entry.semantic_digest
                || r.entry.lease != Some(LeaseCorrelation::from_hold(h)?.lease_key())
                || h.fence > self.fence
                || !fences.insert(h.fence)
                || !leases.insert(h.lease)
                || !self.leases.contains(&h.lease)
                || !invocations.insert(h.invocation)
                || !self.invocations.contains(&h.invocation)
                || Some(h.placement.grid) != self.grid
                || h.placement.authority_epoch != self.authority_epoch
                || r.worker_key.is_none()
                || digest(g)? != h.placement.grid_ledger_digest
                || g.host != h.placement.host
                || g.topology_digest != h.placement.topology_digest
                || g.charges.0.iter().any(|c| {
                    c.lease == h.lease || c.invocation == h.invocation || c.fence == h.fence
                })
            {
                return Err(Error::Corrupt);
            }
            let request = r.confirm_body()?;
            self.check_control(r.confirm_request.as_ref().ok_or(Error::Corrupt)?)?;
            request.bind(h, &a.body)?;
            let c = r.confirmation_body()?;
            if let Some(c) = c {
                let signed = r.confirmation.as_ref().ok_or(Error::Corrupt)?;
                self.check_control(signed)?;
                c.bind(request, h, &a.body, r.confirmation_evidence(c)?.as_ref())?;
                self.history
                    .verify_historical(signed, r.confirmation_authority_revision()?)?;
                if c.committed_ms > self.last_ms
                    || (!r.confirm_sent && c.recovery_fence_digest.is_none())
                {
                    return Err(Error::Corrupt);
                }
            }
            let mut recovery_hashes = BTreeSet::new();
            for attempt in &r.recovery {
                attempt.binding.validate()?;
                if attempt.registry_revision == 0
                    || attempt.registry_revision > self.revision
                    || attempt.binding.body.correlation != LeaseCorrelation::from_hold(h)?
                    || attempt.binding.body.proof_digest != h.recovery_commitment
                    || !recovery_hashes.insert(digest(&attempt.binding)?)
                {
                    return Err(Error::Corrupt);
                }
                if let Some(d) = attempt.binding.body.start_evidence_digest {
                    if r.barrier.as_ref().map(digest).transpose()? != Some(d) {
                        return Err(Error::Corrupt);
                    }
                }
                if let Some(s) = &attempt.fence {
                    self.check_control(s)?;
                    let ControlBody::RecoveryFenceRequest(f) = &s.message.body else {
                        return Err(Error::Corrupt);
                    };
                    if f.correlation != attempt.binding.body.correlation
                        || f.confirm_request_digest != digest(request)?
                        || f.recovery_binding_digest != digest(&attempt.binding)?
                        || attempt.binding.body.confirmation_digest.is_some()
                        || attempt.binding.body.intent_digest.is_some()
                        || attempt.binding.body.start_evidence_digest.is_some()
                    {
                        return Err(Error::Corrupt);
                    }
                }
            }
            if let Some(i) = &r.intent {
                let c = r.positive()?.ok_or(Error::Corrupt)?;
                i.bind(h, &a.body, task, request, c)?;
                i.bind_grant(&a.body, grant)?;
                if i.intent_ms > self.last_ms {
                    return Err(Error::Corrupt);
                }
                let s = r.start.as_ref().ok_or(Error::Corrupt)?;
                self.check_control(s)?;
                let ControlBody::StartCommand(start) = &s.message.body else {
                    return Err(Error::Corrupt);
                };
                start.bind(h, &a.body, task, request, c, i)?;
                if let Some(b) = &r.barrier {
                    self.check_control(b)?;
                    ExecutionBarrier::bind_signed(
                        b,
                        &r.start_records()?.ok_or(Error::Corrupt)?,
                        self.last_ms,
                    )?;
                    self.history
                        .verify_historical(b, h.placement.registry_rev)?;
                }
            } else if r.start.is_some() || r.barrier.is_some() || r.sent {
                return Err(Error::Corrupt);
            }
            if let Some(s) = &r.receipt {
                self.check_control(s)?;
                let receipt = r.receipt_body()?.ok_or(Error::Corrupt)?;
                let proof = r.proof.as_ref().ok_or(Error::Corrupt)?;
                self.check_control(proof.signed())?;
                proof.matches_hold(h, &r.release_records(proof)?)?;
                if !matches!(proof, ReleaseProof::Recovery(_)) {
                    self.history.verify_historical(
                        proof.signed(),
                        r.direct_or_recovered_proof_revision(proof)?,
                    )?;
                }
                receipt.matches_proof(proof)?;
                let state = match &proof.signed().message.body {
                    ControlBody::TerminalAck(a) => match a.terminal {
                        TerminalState::Completed => TaskState::Completed,
                        TerminalState::Partial => TaskState::Partial,
                        TerminalState::Failed => TaskState::Failed,
                        TerminalState::Cancelled => TaskState::Cancelled,
                    },
                    ControlBody::Reconciliation(_) => TaskState::Unknown,
                    ControlBody::NoDispatchProof(_) => TaskState::Cancelled,
                    _ => return Err(Error::Corrupt),
                };
                if receipt.settled_ms > self.last_ms
                    || !receipts.insert(receipt.receipt)
                    || r.entry.state != state
                {
                    return Err(Error::Corrupt);
                }
            } else {
                if active_hosts
                    .insert(h.placement.host, h.placement.topology_digest)
                    .is_some_and(|x| x != h.placement.topology_digest)
                {
                    return Err(Error::Corrupt);
                }
                if r.positive()?.is_none() && !lanes.insert(h.placement.host) {
                    return Err(Error::Corrupt);
                }
                let valid = match r.entry.state {
                    TaskState::Pending => c.is_none() && r.intent.is_none(),
                    TaskState::Confirmed => r.positive()?.is_some() && r.intent.is_none(),
                    TaskState::DispatchIntent => r.intent.is_some() && !r.sent,
                    TaskState::Dispatched => r.intent.is_some() && r.sent,
                    TaskState::Unknown | TaskState::CancelRequested => true,
                    _ => false,
                };
                if !valid
                    || (r.stop_requested
                        && !matches!(
                            r.entry.state,
                            TaskState::Unknown | TaskState::CancelRequested
                        ))
                    || (r.entry.state == TaskState::CancelRequested && !r.stop_requested)
                {
                    return Err(Error::Corrupt);
                }
            }
        }
        for (host, td) in active_hosts {
            self.ledger(host, td)?;
        }
        Ok(())
    }
    fn to_bytes(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let mut rows = Vec::with_capacity(self.rows.len());
        for r in &self.rows {
            rows.push(DiskRow {
                entry: encode(&r.entry)?,
                owner_session: r.owner_session.0,
                hold: r.hold.as_ref().map(encode).transpose()?,
                task: r.task.as_ref().map(encode).transpose()?,
                admission: r.admission.as_ref().map(encode).transpose()?,
                grant: r.grant.as_ref().map(encode).transpose()?,
                stop_requested: r.stop_requested,
                original_g: r.original_g.as_ref().map(encode).transpose()?,
                confirm_request: r.confirm_request.as_ref().map(encode).transpose()?,
                confirm_sent: r.confirm_sent,
                confirmation: r.confirmation.as_ref().map(encode).transpose()?,
                intent: r.intent.as_ref().map(encode).transpose()?,
                start: r.start.as_ref().map(encode).transpose()?,
                barrier: r.barrier.as_ref().map(encode).transpose()?,
                sent: r.sent,
                recovery: r
                    .recovery
                    .iter()
                    .map(|a| {
                        Ok(DiskRecovery {
                            binding: encode(&a.binding)?,
                            registry_revision: a.registry_revision,
                            fence: a.fence.as_ref().map(encode).transpose()?,
                        })
                    })
                    .collect::<Result<_>>()?,
                receipt: r.receipt.as_ref().map(encode).transpose()?,
                proof: r.proof.as_ref().map(|p| encode(p.signed())).transpose()?,
                proof_recovery: r.proof_recovery.map(|d| d.0),
                worker_key: r.worker_key.map(|x| x.0),
            })
        }
        let disk = Disk {
            version: 3,
            revision: self.revision,
            watermark: self.watermark,
            grid: self.grid.map(|x| x.0),
            authority_epoch: self.authority_epoch,
            last_ms: self.last_ms,
            restart_floor_ms: self.restart_floor_ms,
            blocked_watermark_ms: self.blocked_watermark_ms,
            fence: self.fence,
            rows,
            nonces: self.nonces.iter().map(|x| (x.issuer.0, x.jti.0)).collect(),
            leases: self.leases.iter().map(|x| x.0).collect(),
            invocations: self.invocations.iter().map(|x| x.0).collect(),
            controls: self
                .controls
                .iter()
                .map(|(k, v)| (k.issuer.0, k.nonce.0, v.0))
                .collect(),
            history: self.history.clone(),
        };
        let body = serde_json::to_vec(&disk).map_err(|_| Error::Corrupt)?;
        // Reserve the complete remaining bounded recovery path before any
        // new admission/control can consume capacity. No eviction of evidence.
        // Every future frame is bounded by the canonical maximum; each
        // serialized byte occupies at most four JSON bytes.
        let (reserve, slots) = self.rows.iter().filter(|r| r.active().is_some()).try_fold(
            (0usize, 0usize),
            |(bytes, slots), r| {
                let remaining = MAX_RECOVERY_ATTEMPTS.saturating_sub(r.recovery.len());
                let future_fences = (MAX_RECOVERY_ATTEMPTS - 2).saturating_sub(r.recovery.len());
                let missing_confirmation = usize::from(r.confirmation.is_none());
                let missing_intent = usize::from(r.intent.is_none());
                let controls = 2
                    + missing_confirmation
                    + missing_intent
                    + usize::from(r.barrier.is_none())
                    + future_fences;
                let frames = controls + missing_intent + remaining;
                let correlation = LeaseCorrelation::from_hold(r.active().ok_or(Error::Corrupt)?)?;
                // The recovery/start/confirmation/settlement schemas contain
                // one exact correlation, bounded scalar fields, and at most
                // one signature (RSA <= 1024 bytes). 4096 bytes of additional
                // wire space conservatively cover all those fields.
                let frame_bound = encode(&correlation)?
                    .len()
                    .checked_add(4096)
                    .ok_or(Error::Limit)?
                    .min(MAX_FRAME_BYTES);
                let bytes = bytes
                    .checked_add(4 * frame_bound * frames + 1024 * (controls + remaining + 2))
                    .ok_or(Error::Limit)?;
                Ok::<_, Error>((bytes, slots.checked_add(controls).ok_or(Error::Limit)?))
            },
        )?;
        if self.controls.len().checked_add(slots).ok_or(Error::Limit)? > MAX_NONCES {
            return Err(Error::Limit);
        }
        if body.len().checked_add(reserve).ok_or(Error::Limit)? > MAX_STORE_BYTES - 32 {
            return Err(Error::Limit);
        }
        let mut bytes = Sha256::digest(&body).to_vec();
        bytes.extend(body);
        Ok(bytes)
    }
    fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 32 || bytes.len() > MAX_STORE_BYTES {
            return Err(Error::Corrupt);
        }
        let (hash, body) = bytes.split_at(32);
        if &Sha256::digest(body)[..] != hash {
            return Err(Error::Corrupt);
        }
        let d: Disk = serde_json::from_slice(body).map_err(|_| Error::Corrupt)?;
        if d.version != 3
            || d.rows.len() > MAX_ROWS
            || d.nonces.len() > MAX_NONCES
            || d.leases.len() > MAX_NONCES
            || d.invocations.len() > MAX_NONCES
            || d.controls.len() > MAX_NONCES
        {
            return Err(Error::Corrupt);
        }
        let nonces: BTreeSet<_> = d
            .nonces
            .iter()
            .map(|v| GrantReplayKey {
                issuer: AuthorityId(v.0),
                jti: GrantId(v.1),
            })
            .collect();
        let leases: BTreeSet<_> = d.leases.iter().copied().map(LeaseId).collect();
        let invocations: BTreeSet<_> = d.invocations.iter().copied().map(InvocationId).collect();
        let controls: BTreeMap<_, _> = d
            .controls
            .iter()
            .map(|v| {
                (
                    ControlReplayKey {
                        issuer: AuthorityId(v.0),
                        nonce: Digest(v.1),
                    },
                    Digest(v.2),
                )
            })
            .collect();
        if nonces.len() != d.nonces.len()
            || leases.len() != d.leases.len()
            || invocations.len() != d.invocations.len()
            || controls.len() != d.controls.len()
        {
            return Err(Error::Corrupt);
        }
        let mut rows = Vec::new();
        for r in d.rows {
            let proof = match r.proof.as_deref() {
                Some(bytes) => {
                    let s: SignedControl = decode(bytes)?;
                    Some(match &s.message.body {
                        ControlBody::TerminalAck(_) => ReleaseProof::Ack(s),
                        ControlBody::Reconciliation(_) => ReleaseProof::Recovery(s),
                        ControlBody::NoDispatchProof(_) => ReleaseProof::NeverDispatched(s),
                        _ => return Err(Error::Corrupt),
                    })
                }
                None => None,
            };
            rows.push(Row {
                entry: decode(&r.entry)?,
                owner_session: Digest(r.owner_session),
                hold: r.hold.as_deref().map(decode).transpose()?,
                task: r.task.as_deref().map(decode).transpose()?,
                admission: r.admission.as_deref().map(decode).transpose()?,
                grant: r.grant.as_deref().map(decode).transpose()?,
                stop_requested: r.stop_requested,
                original_g: r.original_g.as_deref().map(decode).transpose()?,
                confirm_request: r.confirm_request.as_deref().map(decode).transpose()?,
                confirm_sent: r.confirm_sent,
                confirmation: r.confirmation.as_deref().map(decode).transpose()?,
                intent: r.intent.as_deref().map(decode).transpose()?,
                start: r.start.as_deref().map(decode).transpose()?,
                barrier: r.barrier.as_deref().map(decode).transpose()?,
                sent: r.sent,
                recovery: r
                    .recovery
                    .iter()
                    .map(|a| {
                        Ok(RecoveryAttempt {
                            binding: decode(&a.binding)?,
                            registry_revision: a.registry_revision,
                            fence: a.fence.as_deref().map(decode).transpose()?,
                        })
                    })
                    .collect::<Result<_>>()?,
                receipt: r.receipt.as_deref().map(decode).transpose()?,
                proof,
                proof_recovery: r.proof_recovery.map(Digest),
                worker_key: r.worker_key.map(Digest),
            })
        }
        let s = Self {
            revision: d.revision,
            watermark: d.watermark,
            grid: d.grid.map(ServiceId),
            authority_epoch: d.authority_epoch,
            last_ms: d.last_ms,
            restart_floor_ms: d.restart_floor_ms,
            blocked_watermark_ms: d.blocked_watermark_ms,
            fence: d.fence,
            rows,
            nonces,
            leases,
            invocations,
            controls,
            history: d.history,
        };
        s.validate()?;
        Ok(s)
    }
}
/// Single writer, no reset/open-or-create/GC. Trusted private local filesystem only.
pub(crate) struct Store {
    dir: PathBuf,
    _lock: File,
    pub state: State,
    poisoned: bool,
    initialized: bool,
}
pub(crate) struct Prepared {
    next: State,
    bytes: Vec<u8>,
}
impl Store {
    fn read_bytes(&self) -> Result<Vec<u8>> {
        match std::fs::symlink_metadata(self.dir.join("pending.v1")) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
            Ok(_) => return Err(Error::Corrupt),
        }
        let path = self.dir.join("state.v1");
        if !std::fs::symlink_metadata(&path)?.file_type().is_file() {
            return Err(Error::Corrupt);
        }
        let mut bytes = Vec::new();
        File::open(path)?
            .take((MAX_STORE_BYTES + 1) as u64)
            .read_to_end(&mut bytes)?;
        if bytes.len() > MAX_STORE_BYTES {
            return Err(Error::Corrupt);
        }
        Ok(bytes)
    }
    /// Compare the current exact disk bytes to in-memory durable state.
    /// The external read authority must independently verify continuity;
    /// this commitment alone cannot detect a rollback across restart.
    pub fn current_commitment(&self) -> Result<Digest> {
        self.check()?;
        let expected = self.state.to_bytes()?;
        let actual = self.read_bytes()?;
        if actual != expected {
            return Err(Error::Corrupt);
        }
        Ok(Digest(Sha256::digest(&actual).into()))
    }
    fn lock(dir: &Path, create: bool) -> Result<File> {
        if !dir.is_dir() || std::fs::symlink_metadata(dir)?.file_type().is_symlink() {
            return Err(Error::Invalid);
        }
        let f = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(create)
            .mode(0o600)
            .open(dir.join("lock"))?;
        FileExt::try_lock_exclusive(&f).map_err(|_| Error::Busy)?;
        Ok(f)
    }
    pub fn create(dir: &Path) -> Result<Self> {
        std::fs::DirBuilder::new().mode(0o700).create(dir)?;
        let lock = Self::lock(dir, true)?;
        let mut store = Self {
            dir: dir.into(),
            _lock: lock,
            state: State::default(),
            poisoned: false,
            initialized: false,
        };
        store.commit(State::default())?;
        // Persist directory entry itself.
        File::open(
            dir.parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new(".")),
        )?
        .sync_all()?;
        Ok(store)
    }
    pub fn open(dir: &Path) -> Result<Self> {
        let lock = Self::lock(dir, false)?;
        let mut bytes = Vec::new();
        File::open(dir.join("state.v1"))?
            .take((MAX_STORE_BYTES + 1) as u64)
            .read_to_end(&mut bytes)?;
        let state = State::from_bytes(&bytes)?;
        let mut store = Self {
            dir: dir.into(),
            _lock: lock,
            state,
            poisoned: false,
            initialized: true,
        };
        // A surviving temp file is not an authority to roll forward or free anything.
        // Refuse to open if an interrupted commit left a pending snapshot.
        if dir.join("pending.v1").exists() {
            return Err(Error::Corrupt);
        }
        let mut next = store.state.clone();
        for row in &mut next.rows {
            if row.active().is_some() {
                quarantine(row)?;
            }
        }
        store.commit(next)?;
        Ok(store)
    }
    pub fn check(&self) -> Result<()> {
        if self.poisoned {
            Err(Error::Poisoned)
        } else {
            Ok(())
        }
    }
    pub fn poison(&mut self) {
        self.poisoned = true;
    }
    pub fn commit(&mut self, next: State) -> Result<()> {
        let prepared = self.prepare(next)?;
        self.commit_prepared(prepared)
    }
    pub fn prepare(&self, next: State) -> Result<Prepared> {
        self.check()?;
        let bytes = next.to_bytes()?;
        Ok(Prepared { next, bytes })
    }
    pub fn commit_prepared(&mut self, prepared: Prepared) -> Result<()> {
        self.check()?;
        let Prepared { next, bytes } = prepared;
        let result = (|| -> Result<()> {
            // Never overwrite an unexpected, missing, rolled-back or
            // incomplete snapshot, including after a privileged callback.
            if self.initialized {
                self.current_commitment()?;
            } else if std::fs::symlink_metadata(self.dir.join("state.v1")).is_ok() {
                return Err(Error::Corrupt);
            }
            let tmp = self.dir.join("pending.v1");
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            std::fs::rename(tmp, self.dir.join("state.v1"))?;
            File::open(&self.dir)?.sync_all()?;
            if self.read_bytes()? != bytes {
                return Err(Error::Corrupt);
            }
            Ok(())
        })();
        if result.is_err() {
            self.poisoned = true;
            return result;
        }
        self.state = next;
        self.initialized = true;
        Ok(())
    }
}
pub(crate) fn quarantine(row: &mut Row) -> Result<()> {
    if row.active().is_some() && row.entry.state != TaskState::Unknown {
        row.entry.state = TaskState::Unknown;
        row.entry.revision = row.entry.revision.checked_add(1).ok_or(Error::Limit)?;
    }
    Ok(())
}
