use loxi_core::*;
use loxi_orchestrator::*;
use std::sync::{
    atomic::{AtomicU64, AtomicU8, Ordering},
    Arc,
};
#[allow(dead_code)]
mod support;
use support::*;
#[derive(Clone)]
struct ProbeClock(Arc<AtomicU64>);
impl Clock for ProbeClock {
    fn now_ms(&self) -> Result<u64> {
        Ok(NOW)
    }
    fn monotonic_ms(&self) -> Result<u64> {
        Ok(self.0.load(Ordering::SeqCst))
    }
}
struct EdgeEvidence {
    mono: Arc<AtomicU64>,
    remaining: AtomicU8,
}
impl RegistryEvidence for EdgeEvidence {
    fn invocation_revocation(
        &self,
        _: &InvocationRecords<'_>,
        _: u64,
        _: u64,
        _: u64,
    ) -> Result<InvocationRevocation> {
        Ok(InvocationRevocation::Clear)
    }
    fn snapshot(
        &self,
        i: &ResourceInventory,
        r: &SignedControl,
        s: &NodeSnapshot,
        now: u64,
    ) -> Result<()> {
        Evidence.snapshot(i, r, s, now)
    }
    fn execution(
        &self,
        p: &RegisteredProfile,
        i: &ResourceInventory,
        s: &NodeSnapshot,
        e: &ExecutorDescriptor,
        x: &AuthorizedExecution,
        provider: &ProviderPolicy,
        task: &TaskRequest,
        now: u64,
    ) -> Result<()> {
        Evidence.execution(p, i, s, e, x, provider, task, now)?;
        if self
            .remaining
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |v| v.checked_sub(1))
            == Ok(1)
        {
            self.mono.store(100_000, Ordering::SeqCst);
        }
        Ok(())
    }
}
fn setup() -> (
    Temp,
    Fixture,
    Arc<EdgeEvidence>,
    Grid<ProbeClock>,
    SignedOwnerGrant,
    Hold,
) {
    let temp = Temp::new();
    let f = fixture("domain-a", "execute");
    let custody = Arc::new(Custody {
        dir: temp.custody(),
        mode: AtomicU8::new(0),
    });
    let mono = Arc::new(AtomicU64::new(0));
    let evidence = Arc::new(EdgeEvidence {
        mono: mono.clone(),
        remaining: AtomicU8::new(0),
    });
    let mut r = registry(&f, custody);
    r.evidence = evidence.clone();
    let mut g = Grid::create(&temp.store(), r, ProbeClock(mono)).unwrap();
    register(&mut g, &f, f.snapshot.clone(), NOW);
    let gr = grant(&f.task, 1);
    let offer = g.catalogue(&f.task, &gr).unwrap().remove(0);
    let body = g
        .propose(
            &f.task,
            &gr,
            context("domain-a", Purpose::Admission, Audience::Grid),
            &offer,
        )
        .unwrap();
    let a = SignedAdmission {
        signature: signature(&body),
        body,
    };
    let AdmissionOutcome::Pending(h) = g.admit(&f.task, &gr, &a).unwrap() else {
        panic!("expected Pending")
    };
    (temp, f, evidence, g, gr, h)
}
#[test]
fn confirm_must_not_send_after_monotonic_edge() {
    let (_temp, f, evidence, mut g, gr, _h) = setup();
    evidence.remaining.store(2, Ordering::SeqCst);
    let mut c = Confirm {
        calls: 0,
        response: None,
        now: NOW,
        fail: false,
    };
    let result = g.confirm_once(&f.task, &gr, &mut c);
    assert_eq!(evidence.mono.load(Ordering::SeqCst), 100_000);
    assert!(result.is_err());
    assert_eq!(c.calls, 0, "role5 escaped after monotonic deadline");
}
#[test]
fn dispatch_must_not_send_after_monotonic_edge() {
    let (_temp, f, evidence, mut g, gr, h) = setup();
    let mut c = Confirm {
        calls: 0,
        response: None,
        now: NOW,
        fail: false,
    };
    assert_eq!(
        g.confirm_once(&f.task, &gr, &mut c).unwrap(),
        ConfirmationOutcome::Confirmed
    );
    let mut s = f.snapshot.clone();
    s.seq = 2;
    s.custody_rev = 2;
    add_charge(&mut s, &h, ChargeState::Confirmed);
    register(&mut g, &f, s, NOW);
    evidence.remaining.store(2, Ordering::SeqCst);
    let mut start = Start::default();
    let result = g.dispatch_once(&f.task, &gr, &mut start);
    assert_eq!(evidence.mono.load(Ordering::SeqCst), 100_000);
    assert!(result.is_err());
    assert_eq!(start.calls, 0, "role7 escaped after monotonic deadline");
}

struct ReadEdgeEvidence {
    mono: Arc<AtomicU64>,
    edge: u64,
    remaining: AtomicU8,
}
impl RegistryEvidence for ReadEdgeEvidence {
    fn invocation_revocation(
        &self,
        _: &InvocationRecords<'_>,
        _: u64,
        _: u64,
        _: u64,
    ) -> Result<InvocationRevocation> {
        Ok(InvocationRevocation::Clear)
    }
    fn snapshot(
        &self,
        i: &ResourceInventory,
        r: &SignedControl,
        s: &NodeSnapshot,
        now: u64,
    ) -> Result<()> {
        Evidence.snapshot(i, r, s, now)?;
        if self
            .remaining
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |v| v.checked_sub(1))
            == Ok(1)
        {
            self.mono.store(self.edge, Ordering::SeqCst);
        }
        Ok(())
    }
    fn execution(
        &self,
        p: &RegisteredProfile,
        i: &ResourceInventory,
        s: &NodeSnapshot,
        e: &ExecutorDescriptor,
        x: &AuthorizedExecution,
        provider: &ProviderPolicy,
        task: &TaskRequest,
        now: u64,
    ) -> Result<()> {
        Evidence.execution(p, i, s, e, x, provider, task, now)
    }
}
struct ReadProbe {
    scope: ReadScope,
    checkpoint: ReadCheckpoint,
    ttl: u64,
}
impl ReadAccess for ReadProbe {
    fn revalidate(&mut self, scope: &ReadScope, checkpoint: &ReadCheckpoint) -> Result<ReadTime> {
        assert_eq!(scope, &self.scope);
        assert_eq!(checkpoint, &self.checkpoint);
        Ok(ReadTime {
            observed_ms: NOW,
            expires_ms: NOW + self.ttl,
        })
    }
}
impl ReadAuthority for ReadProbe {
    fn with_read(
        &mut self,
        scope: &ReadScope,
        operation: impl FnOnce(&mut dyn ReadAccess) -> Result<()>,
    ) -> Result<()> {
        assert_eq!(scope, &self.scope);
        operation(self)
    }
}
#[test]
fn independent_f1_disclosure_must_not_escape_after_last_evidence_callback() {
    use sha2::{Digest as _, Sha256};
    // Original regression, exact authority boundary, and local session
    // horizon shorter than the independent read authority's lifetime.
    for (edge, ttl) in [(100_000, 50), (50, 50), (5000, 10_000)] {
        let temp = Temp::new();
        let f = fixture("domain-a", "execute");
        let custody = Arc::new(Custody {
            dir: temp.custody(),
            mode: AtomicU8::new(0),
        });
        let mono = Arc::new(AtomicU64::new(0));
        let evidence = Arc::new(ReadEdgeEvidence {
            mono: mono.clone(),
            edge,
            remaining: AtomicU8::new(0),
        });
        let mut r = registry(&f, custody);
        r.evidence = evidence.clone();
        let mut g = Grid::create(&temp.store(), r, ProbeClock(mono.clone())).unwrap();
        let handle = register(&mut g, &f, f.snapshot.clone(), NOW);
        let mut auth = ReadProbe {
            scope: ReadScope::WorkerNode(handle.clone()),
            ttl,
            checkpoint: ReadCheckpoint {
                grid: GRID,
                registry_revision: 1,
                snapshot: loxi_core::Digest(
                    Sha256::digest(std::fs::read(temp.store().join("state.v1")).unwrap()).into(),
                ),
            },
        };
        assert!(g.observe_node(&handle, &mut auth).is_ok());
        evidence.remaining.store(3, Ordering::SeqCst);
        let result = g.observe_node(&handle, &mut auth);
        assert_eq!(mono.load(Ordering::SeqCst), edge);
        assert!(
            result.is_err(),
            "F1 disclosed after final evidence callback crossed mono expiry"
        );
    }
}
