use crate::{history::History, Error, Result};
use fs2::FileExt;
use loxi_core::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::{
    collections::BTreeSet,
    fs::{File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
};

const MAX_STORE_BYTES: usize = 32 * 1024 * 1024;
pub(crate) const MAX_ROWS: usize = 4096;
pub(crate) const MAX_NONCES: usize = 16384;
#[derive(Clone)]
pub(crate) struct Row {
    pub entry: JournalEntry,
    pub owner_session: Digest,
    pub hold: Option<Hold>,
    pub intent: Option<DispatchIntent>,
    pub receipt: Option<SettlementReceipt>,
    pub proof: Option<ReleaseProof>,
    pub worker_key: Option<Digest>,
    pub runtime_deadline_ms: Option<u64>,
    pub enqueued: bool,
}
#[derive(Clone, Default)]
pub(crate) struct State {
    pub revision: u64,
    pub watermark: u64,
    pub grid: Option<ServiceId>,
    pub last_ms: u64,
    /// Pre-armed exclusive temporal horizon of every installed registry.
    /// A restart needs independent evidence at or beyond this horizon even
    /// if writing the eventual closure failed before creating a pending file.
    pub restart_floor_ms: u64,
    pub blocked_watermark_ms: Option<u64>,
    pub fence: u64,
    pub rows: Vec<Row>,
    pub nonces: BTreeSet<GrantReplayKey>,
    pub leases: BTreeSet<LeaseId>,
    pub history: History,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DiskRow {
    entry: Vec<u8>,
    owner_session: [u8; 32],
    hold: Option<Vec<u8>>,
    intent: Option<Vec<u8>>,
    receipt: Option<Vec<u8>>,
    proof: Option<DiskProof>,
    worker_key: Option<[u8; 32]>,
    runtime_deadline_ms: Option<u64>,
    enqueued: bool,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
enum DiskProof {
    Ack(Vec<u8>),
    Recovery(Vec<u8>),
    NeverDispatched(Vec<u8>),
}
impl DiskProof {
    fn from_proof(p: &ReleaseProof) -> Result<Self> {
        Ok(match p {
            ReleaseProof::Ack(a) => Self::Ack(encode(a)?),
            ReleaseProof::Recovery(r) => Self::Recovery(encode(r)?),
            ReleaseProof::NeverDispatched(n) => Self::NeverDispatched(encode(n)?),
        })
    }
    fn decode(&self) -> Result<ReleaseProof> {
        Ok(match self {
            Self::Ack(b) => ReleaseProof::Ack(decode(b)?),
            Self::Recovery(b) => ReleaseProof::Recovery(decode(b)?),
            Self::NeverDispatched(b) => ReleaseProof::NeverDispatched(decode(b)?),
        })
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Disk {
    version: u8,
    revision: u64,
    watermark: u64,
    grid: Option<[u8; 16]>,
    last_ms: u64,
    restart_floor_ms: u64,
    blocked_watermark_ms: Option<u64>,
    fence: u64,
    rows: Vec<DiskRow>,
    nonces: Vec<([u8; 16], [u8; 16])>,
    leases: Vec<[u8; 16]>,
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
}
impl State {
    pub fn held_hosts(&self) -> BTreeSet<HostId> {
        self.rows
            .iter()
            .filter_map(Row::active)
            .flat_map(|h| h.resources.slices.0.iter().map(|s| s.host))
            .collect()
    }
    pub fn row(&self, key: &IdempotencyKey) -> Option<&Row> {
        self.rows.iter().find(|r| &r.entry.key == key)
    }
    pub fn row_mut(&mut self, key: &IdempotencyKey) -> Option<&mut Row> {
        self.rows.iter_mut().find(|r| &r.entry.key == key)
    }
    pub fn overlap(
        &self,
        worker: WorkerId,
        claim: &ResourceClaim,
        except: Option<LeaseId>,
    ) -> bool {
        self.rows
            .iter()
            .filter_map(Row::active)
            .any(|h| Some(h.lease) != except && (h.worker == worker || h.resources.overlaps(claim)))
    }
    fn validate(&self) -> Result<()> {
        self.history.validate()?;
        if self.rows.len() > MAX_ROWS
            || self.nonces.len() > MAX_NONCES
            || self.leases.len() > MAX_NONCES
        {
            return Err(Error::Limit);
        }
        if self.grid.is_none()
            && (self.revision != 0
                || !self.rows.is_empty()
                || !self.nonces.is_empty()
                || !self.leases.is_empty()
                || self.restart_floor_ms != 0
                || self.blocked_watermark_ms.is_some())
        {
            return Err(Error::Corrupt);
        }
        if self.grid.is_some_and(|g| g.0 == [0; 16]) || self.watermark > self.last_ms {
            return Err(Error::Corrupt);
        }
        if self.grid.is_some()
            && (self.restart_floor_ms <= self.watermark
                || self
                    .blocked_watermark_ms
                    .is_some_and(|floor| floor <= self.watermark || floor < self.last_ms))
        {
            return Err(Error::Corrupt);
        }
        if self
            .nonces
            .iter()
            .any(|k| k.issuer.0 == [0; 16] || k.jti.0 == [0; 16])
            || self.leases.iter().any(|l| l.0 == [0; 16])
        {
            return Err(Error::Corrupt);
        }
        let mut keys = BTreeSet::new();
        let mut fences = BTreeSet::new();
        let mut leases = BTreeSet::new();
        let mut receipts = BTreeSet::new();
        let mut active: Vec<&Hold> = vec![];
        for r in &self.rows {
            r.entry.validate()?;
            if !keys.insert(encode(&r.entry.key)?)
                || r.owner_session.0 == [0; 32]
                || r.receipt.is_some() != r.proof.is_some()
            {
                return Err(Error::Corrupt);
            }
            match &r.hold {
                Some(h) => {
                    h.validate()?;
                    if h.key != r.entry.key
                        || h.semantic_digest != r.entry.semantic_digest
                        || Some(h.lease) != r.entry.lease
                        || h.fence > self.fence
                        || !fences.insert(h.fence)
                        || !leases.insert(h.lease)
                        || !self.leases.contains(&h.lease)
                        || Some(h.grid) != self.grid
                        || r.worker_key.is_none()
                        || r.runtime_deadline_ms.is_none_or(|deadline| deadline == 0)
                    {
                        return Err(Error::Corrupt);
                    }
                    if let Some(i) = &r.intent {
                        i.validate()?;
                        let mut original = h.clone();
                        original.slot_state = SlotState::Held;
                        if i.key != h.key
                            || i.lease != h.lease
                            || i.fence != h.fence
                            || i.admission_digest != h.admission_digest
                            || i.hold_digest != digest(&original)?
                            || r.runtime_deadline_ms
                                .is_some_and(|deadline| deadline > i.dispatch_deadline_ms)
                        {
                            return Err(Error::Corrupt);
                        }
                    }
                    if r.enqueued && r.intent.is_none() {
                        return Err(Error::Corrupt);
                    }
                    if matches!(r.entry.state, TaskState::Dispatched) && !r.enqueued {
                        return Err(Error::Corrupt);
                    }
                    if r.entry.state == TaskState::DispatchIntent
                        && (r.intent.is_none() || r.enqueued)
                    {
                        return Err(Error::Corrupt);
                    }
                    if let Some(receipt) = &r.receipt {
                        receipt.validate()?;
                        let proof = r.proof.as_ref().ok_or(Error::Corrupt)?;
                        proof.matches_hold(h)?;
                        receipt.matches_proof(proof)?;
                        let state = match proof {
                            ReleaseProof::Ack(a) => {
                                if r.intent.is_none() {
                                    return Err(Error::Corrupt);
                                }
                                match a.terminal {
                                    TerminalState::Completed => TaskState::Completed,
                                    TerminalState::Partial => TaskState::Partial,
                                    TerminalState::Failed => TaskState::Failed,
                                    TerminalState::Cancelled => TaskState::Cancelled,
                                }
                            }
                            ReleaseProof::Recovery(_) => TaskState::Unknown,
                            ReleaseProof::NeverDispatched(n) => {
                                n.bind(h, r.intent.as_ref())?;
                                TaskState::Cancelled
                            }
                        };
                        if receipt.correlation != LeaseCorrelation::from_hold(h)?
                            || receipt.settled_ms > self.last_ms
                            || !receipts.insert(receipt.receipt)
                            || r.entry.state != state
                            || !matches!(
                                r.entry.state,
                                TaskState::Completed
                                    | TaskState::Partial
                                    | TaskState::Failed
                                    | TaskState::Cancelled
                                    | TaskState::Unknown
                            )
                            || (receipt.evidence == EvidenceKind::NeverEnqueued && r.enqueued)
                        {
                            return Err(Error::Corrupt);
                        }
                    } else {
                        if matches!(
                            r.entry.state,
                            TaskState::Unknown | TaskState::CancelRequested
                        ) && h.slot_state != SlotState::Quarantined
                        {
                            return Err(Error::Corrupt);
                        }
                        if active
                            .iter()
                            .any(|o| o.worker == h.worker || o.resources.overlaps(&h.resources))
                        {
                            return Err(Error::Corrupt);
                        }
                        active.push(h);
                        if matches!(
                            r.entry.state,
                            TaskState::Completed
                                | TaskState::Partial
                                | TaskState::Failed
                                | TaskState::Cancelled
                                | TaskState::Accepted
                        ) {
                            return Err(Error::Corrupt);
                        }
                    }
                }
                None => {
                    if r.entry.lease.is_some()
                        || r.intent.is_some()
                        || r.receipt.is_some()
                        || r.worker_key.is_some()
                        || r.runtime_deadline_ms.is_some()
                        || r.enqueued
                        || r.entry.state != TaskState::Failed
                    {
                        return Err(Error::Corrupt);
                    }
                }
            }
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
                intent: r.intent.as_ref().map(encode).transpose()?,
                receipt: r.receipt.as_ref().map(encode).transpose()?,
                proof: r.proof.as_ref().map(DiskProof::from_proof).transpose()?,
                worker_key: r.worker_key.map(|x| x.0),
                runtime_deadline_ms: r.runtime_deadline_ms,
                enqueued: r.enqueued,
            });
        }
        let disk = Disk {
            version: 2,
            revision: self.revision,
            watermark: self.watermark,
            grid: self.grid.map(|v| v.0),
            last_ms: self.last_ms,
            restart_floor_ms: self.restart_floor_ms,
            blocked_watermark_ms: self.blocked_watermark_ms,
            fence: self.fence,
            rows,
            nonces: self.nonces.iter().map(|v| (v.issuer.0, v.jti.0)).collect(),
            leases: self.leases.iter().map(|v| v.0).collect(),
            history: self.history.clone(),
        };
        let body = serde_json::to_vec(&disk).map_err(|_| Error::Corrupt)?;
        // Reserve enough room for the future intent and receipt of every
        // active hold, including JSON expansion of any bounded Core frame.
        let reserve =
            self.rows
                .iter()
                .filter(|r| r.active().is_some())
                .try_fold(0usize, |n, r| {
                    n.checked_add(
                        4 * MAX_FRAME_BYTES * (2 + usize::from(r.intent.is_none())) + 1024,
                    )
                    .ok_or(Error::Limit)
                })?;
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
        if d.version != 2
            || d.rows.len() > MAX_ROWS
            || d.nonces.len() > MAX_NONCES
            || d.leases.len() > MAX_NONCES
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
        let leases: BTreeSet<_> = d.leases.iter().map(|v| LeaseId(*v)).collect();
        if nonces.len() != d.nonces.len() || leases.len() != d.leases.len() {
            return Err(Error::Corrupt);
        }
        let mut rows = Vec::new();
        for r in d.rows {
            rows.push(Row {
                entry: decode(&r.entry)?,
                owner_session: Digest(r.owner_session),
                hold: r.hold.as_deref().map(decode).transpose()?,
                intent: r.intent.as_deref().map(decode).transpose()?,
                receipt: r.receipt.as_deref().map(decode).transpose()?,
                proof: r.proof.as_ref().map(DiskProof::decode).transpose()?,
                worker_key: r.worker_key.map(Digest),
                runtime_deadline_ms: r.runtime_deadline_ms,
                enqueued: r.enqueued,
            });
        }
        let s = Self {
            revision: d.revision,
            watermark: d.watermark,
            grid: d.grid.map(ServiceId),
            last_ms: d.last_ms,
            restart_floor_ms: d.restart_floor_ms,
            blocked_watermark_ms: d.blocked_watermark_ms,
            fence: d.fence,
            rows,
            nonces,
            leases,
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
        Ok(())
    }
}
pub(crate) fn quarantine(row: &mut Row) -> Result<()> {
    if row.receipt.is_none() {
        if let Some(h) = &mut row.hold {
            h.slot_state = SlotState::Quarantined;
            row.entry.state = TaskState::Unknown;
            row.entry.revision = row.entry.revision.checked_add(1).ok_or(Error::Limit)?;
        }
    }
    Ok(())
}
