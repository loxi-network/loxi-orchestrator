//! Durable, monotonic trust and physical identity history. Budget changes do
//! not change a pool identity. Retired keys/scopes cannot be reactivated.
use crate::{auth::role_family, Error, PublicKey, Registry, Result};
use loxi_core::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::collections::BTreeSet;

const MAX_HISTORY: usize = 16384;
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct History {
    policies: Vec<(String, u64, [u8; 32], bool)>,
    inventories: Vec<([u8; 16], [u8; 16], u64, [u8; 32], bool)>,
    provider_policies: Vec<([u8; 16], u64, [u8; 32], bool)>,
    // host, worker, Node service, topology generation, exact topology digest.
    hosts: Vec<([u8; 16], [u8; 16], [u8; 16], u64, [u8; 32])>,
    keys: Vec<([u8; 16], [u8; 16], [u8; 32], bool, (u8, Vec<u8>, Vec<u8>))>,
    sessions: Vec<([u8; 32], bool, u64)>,
    // host + pool, stable descriptor hash (includes aliases, not capacity).
    pools: Vec<([u8; 16], [u8; 16], [u8; 32])>,
    roles: Vec<([u8; 32], u8, [u8; 32], bool)>,
    // Exact scope and half-open interval of registry revisions.
    scopes: Vec<(Vec<u8>, bool, u64, Option<u64>)>,
    reports: Vec<([u8; 16], u64, u64, [u8; 32])>,
}
fn session_digest(owner: &Owner, session: Digest) -> Result<[u8; 32]> {
    let mut h = Sha256::new();
    h.update(b"LOXI-GRID-SESSION-HISTORY\0\x01");
    h.update(encode(owner)?);
    h.update(session.0);
    Ok(h.finalize().into())
}
impl History {
    pub fn validate(&self) -> Result<()> {
        if [
            self.policies.len(),
            self.inventories.len(),
            self.provider_policies.len(),
            self.hosts.len(),
            self.keys.len(),
            self.sessions.len(),
            self.pools.len(),
            self.roles.len(),
            self.scopes.len(),
            self.reports.len(),
        ]
        .into_iter()
        .any(|n| n > MAX_HISTORY)
        {
            return Err(Error::Limit);
        }
        let mut unique = BTreeSet::new();
        for (name, generation, _, _) in &self.policies {
            if *generation == 0 || Name::new(name).is_err() || !unique.insert(name) {
                return Err(Error::Corrupt);
            }
        }
        let mut workers = BTreeSet::new();
        for (worker, host, generation, _, _) in &self.inventories {
            if *generation == 0 || *worker == [0; 16] || *host == [0; 16] || !workers.insert(worker)
            {
                return Err(Error::Corrupt);
            }
        }
        let mut hosts = BTreeSet::new();
        let mut providers = BTreeSet::new();
        let mut services = BTreeSet::new();
        for (host, worker, service, generation, _) in &self.hosts {
            if *host == [0; 16]
                || *worker == [0; 16]
                || *service == [0; 16]
                || *generation == 0
                || !hosts.insert(host)
                || !providers.insert(worker)
                || !services.insert(service)
            {
                return Err(Error::Corrupt);
            }
        }
        let mut policy_hosts = BTreeSet::new();
        for (host, generation, _, _) in &self.provider_policies {
            if *generation == 0 || !hosts.contains(host) || !policy_hosts.insert(host) {
                return Err(Error::Corrupt);
            }
        }
        let mut keys = BTreeSet::new();
        for (issuer, key, fp, _, material) in &self.keys {
            if *issuer == [0; 16]
                || *key == [0; 16]
                || !keys.insert((issuer, key))
                || PublicKey::from_history_material(material)?.fingerprint().0 != *fp
            {
                return Err(Error::Corrupt);
            }
        }
        let mut sessions = BTreeSet::new();
        for (id, _, expires) in &self.sessions {
            if *expires == 0 || !sessions.insert(id) {
                return Err(Error::Corrupt);
            }
        }
        let mut pools = BTreeSet::new();
        for (host, id, _) in &self.pools {
            if *host == [0; 16]
                || *id == [0; 16]
                || !hosts.contains(host)
                || !pools.insert((host, id))
            {
                return Err(Error::Corrupt);
            }
        }
        let mut roles = BTreeSet::new();
        for (fp, role, identity, active) in &self.roles {
            if !(1..=6).contains(role)
                || !roles.insert(fp)
                || !self.keys.iter().any(|(issuer, key, kfp, kactive, _)| {
                    identity[..16] == issuer[..]
                        && identity[16..] == key[..]
                        && fp == kfp
                        && (!*active || *kactive)
                })
            {
                return Err(Error::Corrupt);
            }
        }
        let mut scopes = BTreeSet::new();
        for (bytes, active, first, retired) in &self.scopes {
            let scope: ControlScope = decode(bytes)?;
            if !hosts.contains(&scope.host.0)
                || !scopes.insert(bytes)
                || *first == 0
                || *active != retired.is_none()
                || retired.is_some_and(|end| end <= *first)
            {
                return Err(Error::Corrupt);
            }
            let k = self
                .keys
                .iter()
                .find(|(i, k, _, _, _)| *i == scope.issuer.0 && *k == scope.key.0)
                .ok_or(Error::Corrupt)?;
            if !self
                .roles
                .iter()
                .any(|r| r.0 == k.2 && r.1 == role_family(scope.role) && (!*active || r.3))
                || (*active && !k.3)
            {
                return Err(Error::Corrupt);
            }
        }
        let mut reports = BTreeSet::new();
        for (host, seq, rev, _) in &self.reports {
            if *seq == 0 || *rev == 0 || !hosts.contains(host) || !reports.insert(host) {
                return Err(Error::Corrupt);
            }
        }
        Ok(())
    }
    pub fn update(&mut self, r: &Registry, held_hosts: &BTreeSet<HostId>) -> Result<()> {
        for old in &mut self.policies {
            if !r.policies.keys().any(|n| n.0 .0 == old.0) {
                old.3 = false
            }
        }
        for old in &mut self.inventories {
            if !r.workers.contains_key(&WorkerId(old.0)) {
                old.4 = false
            }
        }
        for old in &mut self.provider_policies {
            if !r.workers.values().any(|w| w.inventory.host.0 == old.0) {
                old.3 = false;
            }
        }
        for (name, p) in &r.policies {
            let name = name.0 .0.clone();
            let hash = digest(p)?.0;
            if let Some(old) = self.policies.iter_mut().find(|v| v.0 == name) {
                if p.generation < old.1 || (p.generation == old.1 && (hash != old.2 || !old.3)) {
                    return Err(Error::Stale);
                }
                old.1 = p.generation;
                old.2 = hash;
                old.3 = true;
            } else {
                self.policies.push((name, p.generation, hash, true))
            }
        }
        for (id, w) in &r.workers {
            let inv = &w.inventory;
            let p = &w.provider_policy;
            let pd = digest(p)?.0;
            if let Some(old) = self
                .provider_policies
                .iter_mut()
                .find(|v| v.0 == inv.host.0)
            {
                if p.generation < old.1 || (p.generation == old.1 && (pd != old.2 || !old.3)) {
                    return Err(Error::Stale);
                }
                old.1 = p.generation;
                old.2 = pd;
                old.3 = true;
            } else {
                self.provider_policies
                    .push((inv.host.0, p.generation, pd, true));
            }
            let t = &inv.topology;
            let hash = digest(inv)?.0;
            let td = digest(t)?.0;
            if let Some(old) = self.inventories.iter_mut().find(|v| v.0 == id.0) {
                if old.1 != inv.host.0
                    || inv.generation < old.2
                    || (inv.generation == old.2 && (hash != old.3 || !old.4))
                {
                    return Err(Error::Stale);
                }
                old.2 = inv.generation;
                old.3 = hash;
                old.4 = true;
            } else {
                self.inventories
                    .push((id.0, inv.host.0, inv.generation, hash, true))
            }
            if let Some(old) = self.hosts.iter_mut().find(|v| v.0 == inv.host.0) {
                if old.1 != id.0
                    || old.2 != w.node_service.0
                    || t.generation < old.3
                    || (t.generation == old.3 && td != old.4)
                {
                    return Err(Error::Conflict);
                }
                if held_hosts.contains(&inv.host) && td != old.4 {
                    return Err(Error::Busy);
                }
                old.3 = t.generation;
                old.4 = td;
            } else {
                if self
                    .hosts
                    .iter()
                    .any(|h| h.1 == id.0 || h.2 == w.node_service.0)
                    || held_hosts.contains(&inv.host)
                {
                    return Err(Error::Conflict);
                }
                self.hosts
                    .push((inv.host.0, id.0, w.node_service.0, t.generation, td));
            }
            for p in &t.pools.0 {
                let hash = t.pool_digest(p.pool)?.0;
                if let Some(old) = self
                    .pools
                    .iter()
                    .find(|v| v.0 == inv.host.0 && v.1 == p.pool.0)
                {
                    if old.2 != hash {
                        return Err(Error::Conflict);
                    }
                } else {
                    if held_hosts.contains(&inv.host) {
                        return Err(Error::Busy);
                    }
                    self.pools.push((inv.host.0, p.pool.0, hash))
                }
            }
        }
        for (issuer, key, _, active, _) in &mut self.keys {
            if !r.keys.contains_key(&(AuthorityId(*issuer), KeyId(*key)))
                && !r
                    .control_keys
                    .contains_key(&(AuthorityId(*issuer), KeyId(*key)))
            {
                *active = false
            }
        }
        for ((issuer, key), material) in r.keys.iter().chain(&r.control_keys) {
            let hash = material.fingerprint().0;
            if let Some(old) = self.keys.iter().find(|v| v.0 == issuer.0 && v.1 == key.0) {
                if !old.3 || old.2 != hash {
                    return Err(Error::Stale);
                }
            } else {
                if self.keys.iter().any(|k| k.2 == hash) {
                    return Err(Error::Conflict);
                }
                self.keys
                    .push((issuer.0, key.0, hash, true, material.history_material()))
            }
        }
        let mut current = BTreeSet::new();
        for o in &r.owners {
            let id = session_digest(&o.owner, o.session)?;
            current.insert(id);
            if let Some(old) = self.sessions.iter_mut().find(|v| v.0 == id) {
                if !old.1 || o.expires_ms > old.2 {
                    return Err(Error::Stale);
                }
                old.2 = o.expires_ms;
            } else {
                self.sessions.push((id, true, o.expires_ms))
            }
        }
        for (id, active, _) in &mut self.sessions {
            if !current.contains(id) {
                *active = false
            }
        }
        let mut active_roles = BTreeSet::new();
        for ((issuer, key), material) in &r.keys {
            let mut identity = [0; 32];
            identity[..16].copy_from_slice(&issuer.0);
            identity[16..].copy_from_slice(&key.0);
            self.role(material.fingerprint().0, 1, identity, &mut active_roles)?;
        }
        let mut active_scopes = BTreeSet::new();
        for w in r.workers.values() {
            for s in &w.scopes.0 {
                let material = r
                    .control_keys
                    .get(&(s.issuer, s.key))
                    .ok_or(Error::Unauthorized)?;
                let mut identity = [0; 32];
                identity[..16].copy_from_slice(&s.issuer.0);
                identity[16..].copy_from_slice(&s.key.0);
                self.role(
                    material.fingerprint().0,
                    role_family(s.role),
                    identity,
                    &mut active_roles,
                )?;
                let bytes = encode(s)?;
                if let Some(old) = self.scopes.iter().find(|v| v.0 == bytes) {
                    if !old.1 {
                        return Err(Error::Stale);
                    }
                } else {
                    self.scopes.push((bytes.clone(), true, r.revision, None))
                }
                active_scopes.insert(bytes);
            }
        }
        for (bytes, active, _, retired) in &mut self.scopes {
            if *active && !active_scopes.contains(bytes) {
                *active = false;
                *retired = Some(r.revision);
            }
        }
        for (fp, _, _, active) in &mut self.roles {
            if !active_roles.contains(fp) {
                *active = false
            }
        }
        self.validate()
    }
    // Historical signature and exact scope at the recorded registry revision;
    // this never authenticates a new command.
    pub(crate) fn verify_historical(&self, signed: &SignedControl, revision: u64) -> Result<()> {
        signed.validate()?;
        let c = &signed.message.context;
        let mut matched = false;
        for (bytes, _, first, end) in &self.scopes {
            if *first <= revision && end.is_none_or(|end| revision < end) {
                let scope: ControlScope = decode(bytes)?;
                if scope.matches(c)? {
                    matched = true;
                    break;
                }
            }
        }
        if !matched {
            return Err(Error::Unauthorized);
        }
        let key = self
            .keys
            .iter()
            .find(|k| k.0 == c.issuer.0 && k.1 == c.key.0)
            .ok_or(Error::Unauthorized)?;
        let material = PublicKey::from_history_material(&key.4)?;
        if material.fingerprint().0 != key.2 {
            return Err(Error::Corrupt);
        }
        material.verify(
            c.algorithm,
            &control_signing_bytes(&signed.message)?,
            &signed.signature.0 .0,
        )
    }
    fn role(
        &mut self,
        fp: [u8; 32],
        role: u8,
        identity: [u8; 32],
        active: &mut BTreeSet<[u8; 32]>,
    ) -> Result<()> {
        if let Some(old) = self.roles.iter().find(|r| r.0 == fp) {
            if old.1 != role || old.2 != identity || !old.3 {
                return Err(Error::Stale);
            }
        } else {
            self.roles.push((fp, role, identity, true))
        }
        active.insert(fp);
        Ok(())
    }
    pub fn record_report(&mut self, s: &NodeSnapshot) -> Result<()> {
        let hash = digest(s)?.0;
        if let Some(old) = self.reports.iter_mut().find(|x| x.0 == s.host.0) {
            if s.seq <= old.1 || s.custody_rev < old.2 {
                return Err(Error::Stale);
            }
            old.1 = s.seq;
            old.2 = s.custody_rev;
            old.3 = hash;
        } else {
            self.reports.push((s.host.0, s.seq, s.custody_rev, hash))
        }
        self.validate()
    }
}
