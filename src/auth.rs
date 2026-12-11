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
    // Public verification material only, retained for historical evidence.
    pub(crate) fn history_material(&self) -> (u8, Vec<u8>, Vec<u8>) {
        match self {
            Self::Ed25519(k) => (1, k.as_bytes().to_vec(), vec![]),
            Self::Rs256(k) => (2, k.n().to_bytes_be(), k.e().to_bytes_be()),
        }
    }
    pub(crate) fn from_history_material(m: &(u8, Vec<u8>, Vec<u8>)) -> Result<Self> {
        match m {
            (1, bytes, empty) if bytes.len() == 32 && empty.is_empty() => {
                let bytes: [u8; 32] = bytes.as_slice().try_into().map_err(|_| Error::Corrupt)?;
                let key = EdKey::from_bytes(&bytes).map_err(|_| Error::Corrupt)?;
                if key.is_weak() {
                    return Err(Error::Corrupt);
                }
                Ok(Self::Ed25519(key))
            }
            (2, n, e)
                if (256..=1024).contains(&n.len())
                    && !e.is_empty()
                    && e.len() <= 8
                    && n[0] != 0
                    && e[0] != 0 =>
            {
                let key = RsaPublicKey::new_with_max_size(
                    rsa::BigUint::from_bytes_be(n),
                    rsa::BigUint::from_bytes_be(e),
                    8192,
                )
                .map_err(|_| Error::Corrupt)?;
                Ok(Self::Rs256(Self::validated_rsa(&key)?))
            }
            _ => Err(Error::Corrupt),
        }
    }
}
#[derive(Clone)]
pub struct OwnerSession {
    pub owner: Owner,
    pub session: Digest,
    pub expires_ms: u64,
}

#[derive(Clone)]
pub struct RegisteredProfile {
    pub profile: ProfileIdentity,
    pub manifest: Manifest,
}
/// An exact Registry-authorized candidate, not a preinstalled profile or a
/// reservation. The operator/registry verifies provenance, consent and real
/// mandatory resource mapping, including any shared guard, before enrollment.
#[derive(Clone)]
pub struct AuthorizedExecution {
    pub authorization: SignedControl,
    pub provision: ProvisionPlan,
    pub claim: ResourceClaim,
}
#[derive(Clone)]
pub struct WorkerPolicy {
    pub provider_policy: ProviderPolicy,
    pub inventory: ResourceInventory,
    pub node_service: ServiceId,
    pub domains: BTreeSet<Name>,
    pub executors: Vec<ExecutorDescriptor>,
    pub executions: Vec<AuthorizedExecution>,
    pub scopes: List<ControlScope, 64>,
}
/// Exact historical consent and invocation records; borrowed, not a new wire
/// credential. Missing originals cannot be reconstructed as a permit.
pub struct InvocationRecords<'a> {
    pub task: &'a TaskRequest,
    pub grant: &'a SignedOwnerGrant,
    pub admission: &'a SignedAdmission,
    pub hold: &'a Hold,
    pub confirm_request: &'a SignedControl,
    pub confirmation: Option<&'a SignedControl>,
    pub intent: Option<&'a DispatchIntent>,
    pub start: Option<&'a SignedControl>,
    pub barrier: Option<&'a SignedControl>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InvocationRevocation {
    Clear,
    ExplicitlyRevoked,
}
/// Trusted registry integration, not a wire DTO or boolean from a worker.
/// Verify actual source/provenance, owner-approved topology and safe B,
/// independent guard/guarantee/consent/source evidence, and current authority.
/// Called for exact objects under the serialized Grid gate. No default
/// implementation; missing physical evidence must deny. No remote I/O or
/// reentrant Grid access in these callbacks.
pub trait RegistryEvidence: Send + Sync {
    /// Authenticate all exact relevant revocation subjects and the current
    /// authoritative watermark. Expiry/rotation/future-only policy changes
    /// are not positive invocation revocation. Err means unknown, never clear.
    fn invocation_revocation(
        &self,
        original: &InvocationRecords<'_>,
        registry_revision: u64,
        confirmed_through_ms: u64,
        now_ms: u64,
    ) -> Result<InvocationRevocation>;
    fn snapshot(
        &self,
        inventory: &ResourceInventory,
        report: &SignedControl,
        snapshot: &NodeSnapshot,
        now_ms: u64,
    ) -> Result<()>;
    fn execution(
        &self,
        profile: &RegisteredProfile,
        inventory: &ResourceInventory,
        snapshot: &NodeSnapshot,
        executor: &ExecutorDescriptor,
        execution: &AuthorizedExecution,
        provider: &ProviderPolicy,
        task: &TaskRequest,
        now_ms: u64,
    ) -> Result<()>;
}
/// Actual configured Grid control signer. Only signs the exact role/context/body
/// constructed by Grid; its returned signature is verified against the
/// current scoped public key before durable recording. No data/owner signing.
pub trait GridControlSigner: Send + Sync {
    fn sign(&self, message: &ControlMessage) -> Result<loxi_core::Signature>;
}
/// Configured, privileged external recovery authority. The preimage is
/// transferred only to this authority, never to Node transport or a module.
/// Success requires durable storage and independent readback of the exact
/// admission, hold, signed role5 and preimage; no permissive default.
/// An orphaned record after an interrupted admission is not a reservation.
pub trait RecoveryCustody: Send + Sync {
    fn persist_and_verify(
        &self,
        admission: &SignedAdmission,
        hold: &Hold,
        request: &SignedControl,
        preimage: &[u8; 32],
    ) -> Result<()>;
}
#[derive(Clone)]
pub struct Registry {
    pub grid: ServiceId,
    pub authority_epoch: u64,
    pub revision: u64,
    /// Authenticated completeness over all relevant authority/membership sources.
    /// The enclosing registry is a trusted operator boundary, never a network DTO.
    pub confirmed_through_ms: u64,
    pub revocation: RevocationFreshness,
    pub policies: BTreeMap<Name, DomainPolicy>,
    pub keys: BTreeMap<(AuthorityId, KeyId), PublicKey>,
    pub control_keys: BTreeMap<(AuthorityId, KeyId), PublicKey>,
    pub owners: Vec<OwnerSession>,
    pub profiles: BTreeMap<Digest, RegisteredProfile>,
    pub workers: BTreeMap<WorkerId, WorkerPolicy>,
    pub evidence: std::sync::Arc<dyn RegistryEvidence>,
    pub signer: std::sync::Arc<dyn GridControlSigner>,
    pub recovery_custody: std::sync::Arc<dyn RecoveryCustody>,
}
pub const MAX_REGISTRY_ITEMS: usize = 1024;

pub(crate) fn outgoing(role: ControlRole) -> bool {
    matches!(
        role,
        ControlRole::RegistrationChallenge
            | ControlRole::GridObservation
            | ControlRole::ConfirmRequest
            | ControlRole::StartCommand
            | ControlRole::CancelCommand
            | ControlRole::SettlementReceipt
            | ControlRole::RecoveryFenceRequest
    )
}
/// Disjoint credential families: Grid control, enrolled report, registry
/// authorization, physical custody/no-effect, original stop/recovery supervisor.
pub(crate) fn role_family(role: ControlRole) -> u8 {
    if outgoing(role) {
        return 2;
    }
    match role {
        ControlRole::NodeReport => 3,
        ControlRole::ExecutionAuthorization => 4,
        ControlRole::NodeConfirmation | ControlRole::NoDispatch | ControlRole::ExecutionBarrier => {
            5
        }
        ControlRole::StopAck | ControlRole::Reconcile => 6,
        _ => unreachable!("all control roles classified"),
    }
}
impl Registry {
    pub fn validate(&self, now: u64) -> Result<()> {
        self.revocation.deadline(self.confirmed_through_ms, now)?;
        if self.revision == 0 || self.authority_epoch == 0 || self.grid.0 == [0; 16] {
            return Err(Error::Invalid);
        }
        if [
            self.policies.len(),
            self.keys.len(),
            self.control_keys.len(),
            self.owners.len(),
            self.profiles.len(),
            self.workers.len(),
        ]
        .iter()
        .any(|n| *n > MAX_REGISTRY_ITEMS)
        {
            return Err(Error::Limit);
        }
        if self
            .keys
            .keys()
            .any(|id| self.control_keys.contains_key(id))
        {
            return Err(Error::Invalid);
        }
        let mut fingerprints = BTreeMap::new();
        for (family, keys) in [(1u8, &self.keys), (2, &self.control_keys)] {
            for ((issuer, key_id), key) in keys {
                match key {
                    PublicKey::Ed25519(k) if k.is_weak() => return Err(Error::Invalid),
                    PublicKey::Rs256(k) => {
                        PublicKey::validated_rsa(k)?;
                    }
                    _ => {}
                }
                if issuer.0 == [0; 16]
                    || key_id.0 == [0; 16]
                    || fingerprints
                        .insert(key.fingerprint(), (family, *issuer, *key_id))
                        .is_some()
                {
                    return Err(Error::Invalid);
                }
            }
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
            p.profile.bind_manifest(&p.manifest)?;
            let policy = self.policy(&p.profile.schema.domain)?;
            if *id != p.profile.reference()?.identity
                || !policy.profiles.0.contains(id)
                || !policy.profile_schemas.0.contains(&p.profile.schema)
                || !policy.operations.0.contains(&p.profile.operation)
                || !p
                    .profile
                    .capabilities
                    .0
                    .iter()
                    .all(|c| policy.capabilities.0.contains(c))
            {
                return Err(Error::Invalid);
            }
        }
        let mut hosts = BTreeSet::new();
        let mut node_services = BTreeSet::new();
        let mut control_families = BTreeMap::new();
        for (id, w) in &self.workers {
            w.inventory.validate()?;
            w.provider_policy.validate()?;
            let provider_digest = digest(&w.provider_policy)?;
            if w.provider_policy.host != w.inventory.host
                || w.inventory.worker != *id
                || !hosts.insert(w.inventory.host)
                || w.node_service == self.grid
                || w.node_service.0 == [0; 16]
                || !node_services.insert(w.node_service)
                || w.domains.is_empty()
                || !w.domains.iter().all(|d| self.policies.contains_key(d))
                || w.executors.len() > 16
                || w.executions.len() > MAX_REGISTRY_ITEMS
            {
                return Err(Error::Invalid);
            }
            validate_control_scopes(w.inventory.host, &w.scopes)?;
            let mut outgoing_roles = BTreeSet::new();
            for scope in &w.scopes.0 {
                let key = self
                    .control_keys
                    .get(&(scope.issuer, scope.key))
                    .ok_or(Error::Unauthorized)?;
                if scope.algorithm != key.algorithm()
                    || scope.grid != self.grid
                    || scope.authority_epoch != self.authority_epoch
                    || if outgoing(scope.role) {
                        scope.sender != self.grid
                            || scope.recipient != w.node_service
                            || !outgoing_roles.insert(scope.role)
                    } else {
                        scope.recipient != self.grid
                            || (scope.role != ControlRole::ExecutionAuthorization
                                && scope.sender != w.node_service)
                    }
                {
                    return Err(Error::Invalid);
                }
                let role = role_family(scope.role);
                if control_families
                    .insert(key.fingerprint(), role)
                    .is_some_and(|old| old != role)
                {
                    return Err(Error::Invalid);
                }
            }
            let mut exec_ids = BTreeSet::new();
            for e in &w.executors {
                e.validate()?;
                if e.host != w.inventory.host
                    || e.policy_digest != provider_digest
                    || !exec_ids.insert(e.executor)
                {
                    return Err(Error::Invalid);
                }
            }
            let mut plans = BTreeSet::new();
            for x in &w.executions {
                let a = self.execution_body(x)?;
                self.verify_control_signature(&x.authorization)?;
                let p = self
                    .profiles
                    .get(&a.profile.identity)
                    .ok_or(Error::Invalid)?;
                let e = w
                    .executors
                    .iter()
                    .find(|e| e.executor == a.executor)
                    .ok_or(Error::Invalid)?;
                let policy = self.policy(&p.profile.schema.domain)?;
                x.provision.bind(&p.manifest, &p.profile, e)?;
                w.inventory.bind_claim(&x.claim)?;
                a.binds_claim(&x.claim)?;
                if a.grid != self.grid
                    || a.authority_epoch != self.authority_epoch
                    || a.registry_rev != self.revision
                    || a.host != w.inventory.host
                    || a.worker != *id
                    || !w.domains.contains(&p.profile.schema.domain)
                    || a.profile != p.profile.reference()?
                    || a.operation != p.profile.operation
                    || a.manifest_digest != digest(&p.manifest)?
                    || a.descriptor_digest != digest(e)?
                    || a.provision_digest != digest(&x.provision)?
                    || a.inventory_digest != digest(&w.inventory)?
                    || a.topology_digest != digest(&w.inventory.topology)?
                    || a.node_policy_rev != w.provider_policy.generation
                    || a.node_policy_digest != provider_digest
                    || a.node_policy_digest != e.policy_digest
                    || a.domain_policy_digest != digest(policy)?
                    || !plans.insert((a.executor, a.profile.identity, encode(&x.claim)?))
                {
                    return Err(Error::Invalid);
                }
            }
        }
        for (i, o) in self.owners.iter().enumerate() {
            o.owner.validate()?;
            if o.expires_ms == 0
                || o.session.0 == [0; 32]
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
        let p = self.policy(&c.domain)?;
        p.permits_credential(c)?;
        c.validity.live(now, p.freshness.issuance_skew_ms)?;
        if c.audience != Audience::Grid || c.audience_id != self.grid {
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
        self.owners
            .iter()
            .find(|o| {
                o.owner == grant.body.key.owner
                    && o.session == grant.body.session
                    && now < o.expires_ms
            })
            .map(|o| o.expires_ms)
            .ok_or(Error::Unauthorized)
    }
    pub fn pair(
        &self,
        task: &TaskRequest,
        grant: &SignedOwnerGrant,
        admission: &SignedAdmission,
        now: u64,
    ) -> Result<u64> {
        let end = self.owner(task, grant, now)?;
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
            || a.operation != task.requirement.operation
            || a.context.audience_id != g.context.audience_id
            || a.dispatch_deadline_ms > end
        {
            return Err(Error::Unauthorized);
        }
        Ok(end)
    }
    pub(crate) fn execution_body<'a>(
        &self,
        x: &'a AuthorizedExecution,
    ) -> Result<&'a ExecutionAuthorization> {
        match &x.authorization.message.body {
            ControlBody::ExecutionAuthorization(a) => Ok(a),
            _ => Err(Error::Invalid),
        }
    }
    pub(crate) fn worker_by_host(&self, host: HostId) -> Result<&WorkerPolicy> {
        self.workers
            .values()
            .find(|w| w.inventory.host == host)
            .ok_or(Error::Unauthorized)
    }
    pub(crate) fn scope(&self, c: &ControlContext) -> Result<&ControlScope> {
        if c.grid != self.grid || c.authority_epoch != self.authority_epoch {
            return Err(Error::Unauthorized);
        }
        let w = self.worker_by_host(c.host)?;
        for scope in &w.scopes.0 {
            if scope.matches(c)? {
                return Ok(scope);
            }
        }
        Err(Error::Unauthorized)
    }
    /// Scope and real signature, without granting current liveness. Only
    /// historical evidence gates may call this without the fresh-time check.
    pub(crate) fn verify_control_signature(&self, s: &SignedControl) -> Result<Digest> {
        s.validate()?;
        let c = &s.message.context;
        self.scope(c)?;
        let key = self
            .control_keys
            .get(&(c.issuer, c.key))
            .ok_or(Error::Unauthorized)?;
        key.verify(
            c.algorithm,
            &control_signing_bytes(&s.message)?,
            &s.signature.0 .0,
        )?;
        Ok(key.fingerprint())
    }
    pub(crate) fn verify_control(&self, s: &SignedControl, now: u64) -> Result<Digest> {
        self.live(now)?;
        s.message.context.validity.live(now, 0)?;
        self.verify_control_signature(s)
    }
    pub(crate) fn sign_control(
        &self,
        host: HostId,
        body: ControlBody,
        nonce: Digest,
        validity: Validity,
        now: u64,
    ) -> Result<SignedControl> {
        let role = body.role();
        if !outgoing(role) {
            return Err(Error::Unauthorized);
        }
        let w = self.worker_by_host(host)?;
        let scope = w
            .scopes
            .0
            .iter()
            .find(|s| s.role == role)
            .ok_or(Error::Unauthorized)?;
        let context = ControlContext {
            role,
            issuer: scope.issuer,
            key: scope.key,
            algorithm: scope.algorithm,
            grid: scope.grid,
            authority_epoch: scope.authority_epoch,
            host,
            sender: scope.sender,
            recipient: scope.recipient,
            nonce,
            validity,
        };
        let message = ControlMessage { context, body };
        message.validate()?;
        let signature = self.signer.sign(&message)?;
        let signed = SignedControl { message, signature };
        self.verify_control(&signed, now)?;
        Ok(signed)
    }
}
pub(crate) fn verify_ed(key: &EdKey, message: &[u8], signature: &[u8; 64]) -> Result<()> {
    PublicKey::Ed25519(*key).verify(SignatureAlgorithm::Ed25519, message, signature)
}
