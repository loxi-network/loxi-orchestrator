//! Persistent local trust history. New registry snapshots may revoke identities
//! but cannot silently reset key IDs, policy generations, inventory identities
//! or session history after reopen.
use crate::{Error, PublicKey, Registry, Result};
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
    keys: Vec<([u8; 16], [u8; 16], [u8; 32], bool)>,
    sessions: Vec<([u8; 32], bool, u64)>,
    resources: Vec<([u8; 16], [u8; 16], [u8; 32])>,
    // Fingerprint, role, stable role identity, active. Never repurpose material.
    roles: Vec<([u8; 32], u8, [u8; 32], bool)>,
    // Supervisors can cover several workers; each grant of that scope
    // has a separate irreversible retirement record.
    supervisor_scopes: Vec<([u8; 16], [u8; 32], bool)>,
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
            self.keys.len(),
            self.sessions.len(),
            self.resources.len(),
            self.roles.len(),
            self.supervisor_scopes.len(),
        ]
        .into_iter()
        .any(|n| n > MAX_HISTORY)
        {
            return Err(Error::Limit);
        }
        let mut names = BTreeSet::new();
        for (name, generation, _, _) in &self.policies {
            if *generation == 0 || Name::new(name).is_err() || !names.insert(name) {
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
        let mut keys = BTreeSet::new();
        for (issuer, key, _, _) in &self.keys {
            if *issuer == [0; 16] || *key == [0; 16] || !keys.insert((issuer, key)) {
                return Err(Error::Corrupt);
            }
        }
        let mut sessions = BTreeSet::new();
        for (id, _, expires) in &self.sessions {
            if *expires == 0 || !sessions.insert(id) {
                return Err(Error::Corrupt);
            }
        }
        let mut resources = BTreeSet::new();
        for (host, id, _) in &self.resources {
            if *host == [0; 16] || *id == [0; 16] || !resources.insert((host, id)) {
                return Err(Error::Corrupt);
            }
        }
        let mut roles = BTreeSet::new();
        for (fingerprint, role, _, _) in &self.roles {
            if !(1..=3).contains(role) || !roles.insert(fingerprint) {
                return Err(Error::Corrupt);
            }
        }
        let mut scopes = BTreeSet::new();
        let mut active_supervisors = BTreeSet::new();
        for (worker, fingerprint, active) in &self.supervisor_scopes {
            if *worker == [0; 16]
                || !scopes.insert((worker, fingerprint))
                || !self
                    .roles
                    .iter()
                    .any(|r| r.0 == *fingerprint && r.1 == 3 && (!*active || r.3))
                || (*active && !active_supervisors.insert(worker))
            {
                return Err(Error::Corrupt);
            }
        }
        for (fingerprint, role, _, active) in &self.roles {
            if *role == 3
                && *active
                    != self
                        .supervisor_scopes
                        .iter()
                        .any(|s| s.1 == *fingerprint && s.2)
            {
                return Err(Error::Corrupt);
            }
        }
        Ok(())
    }
    pub fn update(&mut self, registry: &Registry, held_hosts: &BTreeSet<HostId>) -> Result<()> {
        for old in &mut self.policies {
            if !registry.policies.keys().any(|n| n.0 .0 == old.0) {
                old.3 = false
            }
        }
        for old in &mut self.inventories {
            if !registry.workers.contains_key(&WorkerId(old.0)) {
                old.4 = false
            }
        }
        for (name, p) in &registry.policies {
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
        for (id, w) in &registry.workers {
            let inv = &w.inventory;
            let hash = digest(inv)?.0;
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
            for slice in &inv.slices.0 {
                let hash = digest(slice)?.0;
                if let Some(old) = self
                    .resources
                    .iter()
                    .find(|v| v.0 == slice.host.0 && v.1 == slice.resource.0)
                {
                    if old.2 != hash {
                        return Err(Error::Conflict);
                    }
                } else {
                    // No new physical mapping for a host with an unresolved hold.
                    if held_hosts.contains(&slice.host) {
                        return Err(Error::Busy);
                    }
                    self.resources.push((slice.host.0, slice.resource.0, hash));
                }
            }
        }
        for (issuer, key, _, active) in &mut self.keys {
            if !registry
                .keys
                .contains_key(&(AuthorityId(*issuer), KeyId(*key)))
            {
                *active = false
            }
        }
        for ((issuer, key), material) in &registry.keys {
            let hash = material.fingerprint().0;
            if let Some(old) = self.keys.iter().find(|v| v.0 == issuer.0 && v.1 == key.0) {
                if !old.3 || old.2 != hash {
                    return Err(Error::Stale);
                }
            } else {
                self.keys.push((issuer.0, key.0, hash, true))
            }
        }
        let mut current = BTreeSet::new();
        for o in &registry.owners {
            let id = session_digest(&o.owner, o.session)?;
            current.insert(id);
            if let Some(old) = self.sessions.iter_mut().find(|v| v.0 == id) {
                // A session identity cannot be reactivated or extended. Reauth
                // issues a different session identity, not a longer old token.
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
        for ((issuer, key), material) in &registry.keys {
            let mut identity = [0; 32];
            identity[..16].copy_from_slice(&issuer.0);
            identity[16..].copy_from_slice(&key.0);
            self.role(material.fingerprint().0, 1, identity, &mut active_roles)?;
        }
        for (worker, w) in &registry.workers {
            let mut identity = [0; 32];
            identity[..16].copy_from_slice(&worker.0);
            self.role(
                PublicKey::Ed25519(w.worker_key).fingerprint().0,
                2,
                identity,
                &mut active_roles,
            )?;
        }
        let mut active_scopes = BTreeSet::new();
        for (worker, k) in &registry.supervisors {
            let fingerprint = PublicKey::Ed25519(*k).fingerprint().0;
            self.role(fingerprint, 3, [0; 32], &mut active_roles)?;
            let scope = (worker.0, fingerprint);
            if let Some(old) = self.supervisor_scopes.iter().find(|s| (s.0, s.1) == scope) {
                if !old.2 {
                    return Err(Error::Stale);
                }
            } else {
                self.supervisor_scopes.push((scope.0, scope.1, true));
            }
            active_scopes.insert(scope);
        }
        for (worker, fingerprint, active) in &mut self.supervisor_scopes {
            if !active_scopes.contains(&(*worker, *fingerprint)) {
                *active = false;
            }
        }
        for (fingerprint, _, _, active) in &mut self.roles {
            if !active_roles.contains(fingerprint) {
                *active = false
            }
        }
        self.validate()
    }
    fn role(
        &mut self,
        fingerprint: [u8; 32],
        role: u8,
        identity: [u8; 32],
        active: &mut BTreeSet<[u8; 32]>,
    ) -> Result<()> {
        if let Some(old) = self.roles.iter().find(|r| r.0 == fingerprint) {
            if old.1 != role || old.2 != identity || !old.3 {
                return Err(Error::Stale);
            }
        } else {
            self.roles.push((fingerprint, role, identity, true))
        }
        active.insert(fingerprint);
        Ok(())
    }
}
