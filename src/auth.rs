use crate::{Error, Result};
use ed25519_dalek::{Signature as EdSignature, VerifyingKey as EdKey};
use loxi_core::*;
use rsa::{
    pkcs1v15::{Signature as RsaSignature, VerifyingKey as RsaKey},
    signature::Verifier,
    traits::PublicKeyParts,
    RsaPublicKey,
};
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone)]
pub enum PublicKey {
    Ed25519(EdKey),
    Rs256(RsaPublicKey),
}
impl PublicKey {
    /// PublicKey accepts upstream values, including new_unchecked. Never
    /// trust construction history: apply the safe mathematical checks here.
    fn validated_rsa(key: &RsaPublicKey) -> Result<RsaPublicKey> {
        if !(2048..=8192).contains(&key.n().bits()) {
            return Err(Error::Invalid);
        }
        RsaPublicKey::new_with_max_size(key.n().clone(), key.e().clone(), 8192)
            .map_err(|_| Error::Invalid)
    }
    fn algorithm(&self) -> SignatureAlgorithm {
        match self {
            Self::Ed25519(_) => SignatureAlgorithm::Ed25519,
            Self::Rs256(_) => SignatureAlgorithm::Rs256,
        }
    }
    pub fn verify(
        &self,
        algorithm: SignatureAlgorithm,
        message: &[u8],
        signature: &[u8],
    ) -> Result<()> {
        match (self, algorithm) {
            (Self::Ed25519(key), SignatureAlgorithm::Ed25519) => {
                if key.is_weak() {
                    return Err(Error::Unauthorized);
                }
                let sig = EdSignature::from_slice(signature).map_err(|_| Error::Unauthorized)?;
                key.verify_strict(message, &sig)
                    .map_err(|_| Error::Unauthorized)
            }
            (Self::Rs256(key), SignatureAlgorithm::Rs256) => {
                let key = Self::validated_rsa(key).map_err(|_| Error::Unauthorized)?;
                if signature.len() != key.size() {
                    return Err(Error::Unauthorized);
                }
                let sig = RsaSignature::try_from(signature).map_err(|_| Error::Unauthorized)?;
                RsaKey::<Sha256>::new(key)
                    .verify(message, &sig)
                    .map_err(|_| Error::Unauthorized)
            }
            _ => Err(Error::Unauthorized),
        }
    }
    pub fn fingerprint(&self) -> Digest {
        let mut h = Sha256::new();
        match self {
            Self::Ed25519(k) => {
                h.update(b"LOXI-GRID-KEY-V1\0ED25519");
                h.update(k.as_bytes());
            }
            Self::Rs256(k) => {
                h.update(b"LOXI-GRID-KEY-V1\0RS256");
                let n = k.n().to_bytes_be();
                let e = k.e().to_bytes_be();
                h.update((n.len() as u64).to_be_bytes());
                h.update(n);
                h.update((e.len() as u64).to_be_bytes());
                h.update(e);
            }
        }
        Digest(h.finalize().into())
    }
}
#[derive(Clone)]
pub struct OwnerSession {
    pub owner: Owner,
    pub session: Digest,
    pub expires_ms: u64,
}
#[derive(Clone)]
pub struct ProfileOffer {
    pub profile: ProfileIdentity,
    pub offer: Offer,
}
#[derive(Clone)]
pub struct WorkerPolicy {
    pub inventory: ResourceInventory,
    /// Finite, operator-approved exact alternatives. Never worker-supplied.
    pub claims: Vec<ResourceClaim>,
    pub domains: BTreeSet<Name>,
    pub profiles: BTreeSet<Digest>,
    pub worker_key: EdKey,
}
#[derive(Clone)]
pub struct Registry {
    pub grid: ServiceId,
    pub revision: u64,
    /// Minimum authenticated completeness watermark over all authority/membership sources.
    /// This in-process input is a trusted operator boundary, not a network DTO.
    pub confirmed_through_ms: u64,
    pub revocation: RevocationFreshness,
    pub policies: BTreeMap<Name, DomainPolicy>,
    pub keys: BTreeMap<(AuthorityId, KeyId), PublicKey>,
    pub owners: Vec<OwnerSession>,
    pub profiles: BTreeMap<Digest, ProfileOffer>,
    pub workers: BTreeMap<WorkerId, WorkerPolicy>,
    /// Separate trusted lifecycle supervisors. May retain authority for
    /// cleanup of a revoked/offline worker; not execution membership.
    pub supervisors: BTreeMap<WorkerId, EdKey>,
}
pub const MAX_REGISTRY_ITEMS: usize = 1024;
impl Registry {
    pub fn validate(&self, now: u64) -> Result<()> {
        self.revocation.deadline(self.confirmed_through_ms, now)?;
        if self.revision == 0
            || self.grid.0 == [0; 16]
            || [
                self.policies.len(),
                self.keys.len(),
                self.owners.len(),
                self.profiles.len(),
                self.workers.len(),
                self.supervisors.len(),
            ]
            .iter()
            .any(|v| *v > MAX_REGISTRY_ITEMS)
        {
            return Err(Error::Limit);
        }
        for (name, p) in &self.policies {
            p.validate()?;
            if name != &p.domain
                || p.keys.0.iter().any(|k| {
                    self.keys
                        .get(&(k.issuer, k.key))
                        .is_none_or(|key| key.algorithm() != k.algorithm)
                })
            {
                return Err(Error::Invalid);
            }
        }
        for (id, p) in &self.profiles {
            let policy = self
                .policies
                .get(&p.profile.schema.domain)
                .ok_or(Error::Invalid)?;
            if *id != p.profile.reference()?.identity
                || p.offer.profile != p.profile.reference()?
                || p.offer.capabilities != p.profile.capabilities
                || p.offer.policy_generation != policy.generation
                || !policy.profile_schemas.0.contains(&p.profile.schema)
                || !p
                    .profile
                    .capabilities
                    .0
                    .iter()
                    .all(|c| policy.capabilities.0.contains(c))
            {
                return Err(Error::Invalid);
            }
            p.offer.validate()?;
        }
        // Reject ambiguous role separation (including cross-worker supervisor/worker key reuse).
        let mut worker_keys = BTreeSet::new();
        let supervisor_keys: BTreeSet<_> =
            self.supervisors.values().map(|k| *k.as_bytes()).collect();
        if self
            .supervisors
            .iter()
            .any(|(id, k)| id.0 == [0; 16] || k.is_weak())
        {
            return Err(Error::Invalid);
        }
        let mut physical = BTreeMap::new();
        let mut authority_keys = BTreeMap::new();
        for ((issuer, key_id), key) in &self.keys {
            match key {
                PublicKey::Ed25519(k) if k.is_weak() => return Err(Error::Invalid),
                PublicKey::Rs256(k) => {
                    PublicKey::validated_rsa(k)?;
                }
                _ => {}
            }
            if issuer.0 == [0; 16]
                || key_id.0 == [0; 16]
                || authority_keys
                    .insert(key.fingerprint(), *issuer)
                    .is_some_and(|old| old != *issuer)
            {
                return Err(Error::Invalid);
            }
        }
        for (id, w) in &self.workers {
            w.inventory.validate()?;
            if w.inventory.worker != *id
                || w.claims.is_empty()
                || w.claims.len() > 32
                || w.worker_key.is_weak()
                || !self.supervisors.contains_key(id)
                || !worker_keys.insert(*w.worker_key.as_bytes())
                || w.domains.is_empty()
                || w.profiles.is_empty()
                || !w.domains.iter().all(|d| self.policies.contains_key(d))
                || !w.profiles.iter().all(|p| {
                    self.profiles
                        .get(p)
                        .is_some_and(|v| w.domains.contains(&v.profile.schema.domain))
                })
            {
                return Err(Error::Invalid);
            }
            for slice in &w.inventory.slices.0 {
                if physical
                    .insert((slice.host, slice.resource), slice)
                    .is_some_and(|old| old != slice)
                {
                    return Err(Error::Invalid);
                }
            }
            for c in &w.claims {
                if !w.inventory.permits(c)? {
                    return Err(Error::Invalid);
                }
            }
        }
        if !worker_keys.is_disjoint(&supervisor_keys)
            || self.keys.values().any(|k| match k {
                PublicKey::Ed25519(k) => {
                    worker_keys.contains(k.as_bytes()) || supervisor_keys.contains(k.as_bytes())
                }
                _ => false,
            })
        {
            return Err(Error::Invalid);
        }
        // Require exact membership and unique active session mapping.
        for (i, o) in self.owners.iter().enumerate() {
            o.owner.validate()?;
            if o.expires_ms == 0
                || self.owners[..i]
                    .iter()
                    .any(|x| x.owner == o.owner && x.session == o.session)
            {
                return Err(Error::Invalid);
            }
        }
        Ok(())
    }
    pub fn live(&self, now: u64) -> Result<u64> {
        self.revocation
            .deadline(self.confirmed_through_ms, now)
            .map_err(|_| Error::Stale)
    }
    pub fn policy(&self, domain: &Name) -> Result<&DomainPolicy> {
        self.policies.get(domain).ok_or(Error::Unauthorized)
    }
    pub(crate) fn verify<T: Canonical>(
        &self,
        body: &T,
        c: &CredentialContext,
        sig: &loxi_core::Signature,
        now: u64,
    ) -> Result<()> {
        self.live(now)?;
        let policy = self.policy(&c.domain)?;
        policy.permits_credential(c)?;
        c.validity.live(now, policy.freshness.issuance_skew_ms)?;
        if c.audience_id != self.grid || c.audience != Audience::Grid {
            return Err(Error::Unauthorized);
        }
        self.keys
            .get(&(c.issuer, c.key))
            .ok_or(Error::Unauthorized)?
            .verify(c.algorithm, &encode(body)?, &sig.0 .0)
    }
    pub fn owner(&self, task: &TaskRequest, grant: &SignedOwnerGrant, now: u64) -> Result<u64> {
        grant.validate()?;
        self.verify(&grant.body, &grant.body.context, &grant.signature, now)?;
        if grant.body.key != task.key
            || grant.body.requirement_digest != task.semantic_digest()?
            || task.requirement.policy.payment != PaymentPolicy::FreeOnly
        {
            return Err(Error::Unauthorized);
        }
        let session = self
            .owners
            .iter()
            .find(|o| {
                o.owner == grant.body.key.owner
                    && o.session == grant.body.session
                    && now < o.expires_ms
            })
            .ok_or(Error::Unauthorized)?;
        Ok(session.expires_ms)
    }
    pub fn pair(
        &self,
        task: &TaskRequest,
        grant: &SignedOwnerGrant,
        admission: &SignedAdmission,
        now: u64,
    ) -> Result<u64> {
        let session_end = self.owner(task, grant, now)?;
        admission.validate()?;
        self.verify(
            &admission.body,
            &admission.body.context,
            &admission.signature,
            now,
        )?;
        let a = &admission.body;
        let g = &grant.body;
        if a.key != task.key
            || a.grant != g.grant
            || a.grant_digest != digest(g)?
            || a.requirement_digest != g.requirement_digest
            || a.profile != task.requirement.profile
            || a.context.audience_id != g.context.audience_id
            || a.dispatch_deadline_ms > session_end
        {
            return Err(Error::Unauthorized);
        }
        Ok(session_end)
    }
}
pub(crate) fn verify_ed(key: &EdKey, message: &[u8], signature: &[u8; 64]) -> Result<()> {
    PublicKey::Ed25519(*key).verify(SignatureAlgorithm::Ed25519, message, signature)
}
/// Domain-separated infrastructure envelope over existing Core bytes, not a new Core codec.
pub fn control_message<T: Canonical>(
    role: ControlRole,
    grid: ServiceId,
    body: &T,
) -> Result<Vec<u8>> {
    let bytes = encode(body)?;
    let mut m = b"LOXI-GRID-CONTROL\0\x01".to_vec();
    m.push(role as u8);
    m.extend_from_slice(&grid.0);
    m.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    m.extend_from_slice(&bytes);
    Ok(m)
}
#[repr(u8)]
#[derive(Clone, Copy)]
pub enum ControlRole {
    WorkerAck = 1,
    SupervisorAck = 2,
    SupervisorRecovery = 3,
    SupervisorNeverEnqueued = 4,
}
