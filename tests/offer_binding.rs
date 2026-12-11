//! Exact offer seam regressions using real Grid and synthetic signed sources.
//! No physical execution or real clock/fsync duration is established here.
use loxi_core::*;
use loxi_orchestrator::*;
use std::{
    cell::RefCell,
    collections::VecDeque,
    rc::Rc,
    sync::{
        atomic::{AtomicU64, AtomicU8, Ordering},
        Arc,
    },
};
#[allow(dead_code)]
mod support;
use support::*;

fn short_fixture() -> Fixture {
    let mut f = fixture("domain-a", "execute");
    for g in &mut f.executor.guarantees.0 {
        g.validity.expires_ms = NOW + 100;
    }
    f.provision.descriptor_digest = digest(&f.executor).unwrap();
    f.authorization.descriptor_digest = digest(&f.executor).unwrap();
    f.authorization.provision_digest = digest(&f.provision).unwrap();
    f
}
fn short_registry(f: &Fixture, temp: &Temp) -> Registry {
    let mut r = registry(
        f,
        Arc::new(Custody {
            dir: temp.custody(),
            mode: AtomicU8::new(0),
        }),
    );
    // E=t+500, M=500 at registration; guarantee expiry t+100 is
    // deliberately shorter than the authenticated session horizon.
    r.revocation.max_staleness_ms = 500;
    r
}
fn selected<C: Clock>(g: &mut Grid<C>, f: &Fixture, gr: &SignedOwnerGrant) -> Offer {
    let mut offers = g.catalogue(&f.task, gr).unwrap();
    assert_eq!(offers.len(), 1);
    offers.remove(0)
}
fn propose_selected<C: Clock>(
    g: &mut Grid<C>,
    f: &Fixture,
    gr: &SignedOwnerGrant,
    offer: &Offer,
) -> Result<SignedAdmission> {
    let body = g.propose(
        &f.task,
        gr,
        context("domain-a", Purpose::Admission, Audience::Grid),
        offer,
    )?;
    assert_eq!(body.offer_digest, digest(offer)?);
    Ok(SignedAdmission {
        signature: signature(&body),
        body,
    })
}
fn disk(temp: &Temp) -> Vec<u8> {
    std::fs::read(temp.store().join("state.v1")).unwrap()
}
fn no_hold<C: Clock>(g: &mut Grid<C>, temp: &Temp, f: &Fixture, gr: &SignedOwnerGrant) {
    assert!(g.entry(&f.task, gr).unwrap().is_none());
    assert!(!temp.custody().exists());
}

#[test]
fn exact_selected_preimage_survives_clock_progress_and_read_only_replay() {
    let temp = Temp::new();
    let f = short_fixture();
    let clock = ManualClock::new();
    let mut g = Grid::create(&temp.store(), short_registry(&f, &temp), clock.clone()).unwrap();
    register(&mut g, &f, f.snapshot.clone(), NOW);
    let gr = grant(&f.task, 1);
    let before = disk(&temp);
    let offer = selected(&mut g, &f, &gr);
    assert_eq!(offer.validity.expires_ms, NOW + 100);
    assert_eq!(selected(&mut g, &f, &gr), offer);
    assert_eq!(disk(&temp), before);
    clock.0.set(NOW + 1);
    clock.1.set(1);
    let later = selected(&mut g, &f, &gr);
    assert_ne!(digest(&later).unwrap(), digest(&offer).unwrap());
    assert_eq!(later.placement, offer.placement);
    let a = propose_selected(&mut g, &f, &gr, &offer).unwrap();
    assert_eq!(a.body.dispatch_deadline_ms, NOW + 100);
    no_hold(&mut g, &temp, &f, &gr);
    // Proposal may durably allocate identities, but does not consume grant.
    let a2 = propose_selected(&mut g, &f, &gr, &offer).unwrap();
    assert_ne!(a.body.lease, a2.body.lease);
    assert!(a2.body.fence > a.body.fence);
    let h = pending(&mut g, &f.task, &gr, &a);
    assert_eq!(h.admission_digest, digest(&a.body).unwrap());
    let committed = disk(&temp);
    assert_eq!(
        g.entry(&f.task, &gr).unwrap().unwrap().state,
        TaskState::Pending
    );
    assert_eq!(
        g.entry(&f.task, &gr).unwrap().unwrap().state,
        TaskState::Pending
    );
    assert_eq!(disk(&temp), committed);
    assert_eq!(
        g.admit(&f.task, &gr, &a).unwrap(),
        AdmissionOutcome::CredentialReplay
    );
    assert!(propose_selected(&mut g, &f, &gr, &offer).is_err());
    let mut changed = f.task.clone();
    changed.requirement.inputs.0[0].content = d(99);
    assert!(matches!(
        g.entry(&changed, &grant(&changed, 2)),
        Err(loxi_orchestrator::Error::Unauthorized)
    ));
    assert_eq!(disk(&temp), committed);
}

#[test]
fn frozen_utc_cannot_extend_original_observation_cap() {
    for edge in [99, 100, 101] {
        let temp = Temp::new();
        let f = short_fixture();
        let clock = ManualClock::new();
        let mut g = Grid::create(&temp.store(), short_registry(&f, &temp), clock.clone()).unwrap();
        register(&mut g, &f, f.snapshot.clone(), NOW);
        let gr = grant(&f.task, 1);
        let offer = selected(&mut g, &f, &gr);
        let before = disk(&temp);
        clock.1.set(edge);
        assert_eq!(
            g.catalogue(&f.task, &gr).unwrap().len(),
            usize::from(edge < 100)
        );
        assert_eq!(disk(&temp), before);
        let a = propose_selected(&mut g, &f, &gr, &offer);
        if edge == 99 {
            let a = a.unwrap();
            assert_eq!(a.body.dispatch_deadline_ms, NOW + 100);
            no_hold(&mut g, &temp, &f, &gr);
            clock.1.set(100);
            assert!(g.admit(&f.task, &gr, &a).is_err());
        } else {
            assert!(a.is_err());
            assert_eq!(disk(&temp), before);
        }
        no_hold(&mut g, &temp, &f, &gr);
    }
    // Positive admit at the last permissible monotonic instant, followed
    // by confirmation denial at the exact immutable edge.
    let temp = Temp::new();
    let f = short_fixture();
    let clock = ManualClock::new();
    let mut g = Grid::create(&temp.store(), short_registry(&f, &temp), clock.clone()).unwrap();
    register(&mut g, &f, f.snapshot.clone(), NOW);
    let gr = grant(&f.task, 1);
    let offer = selected(&mut g, &f, &gr);
    clock.1.set(99);
    let a = propose_selected(&mut g, &f, &gr, &offer).unwrap();
    pending(&mut g, &f.task, &gr, &a);
    clock.1.set(100);
    let mut confirm = Confirm {
        calls: 0,
        response: None,
        now: NOW,
        fail: false,
    };
    assert!(g.confirm_once(&f.task, &gr, &mut confirm).is_err());
    assert_eq!(confirm.calls, 0);
    assert_eq!(
        g.entry(&f.task, &gr).unwrap().unwrap().state,
        TaskState::Pending
    );
}

#[test]
fn unsigned_timestamps_are_bounded_not_provenance_or_authority() {
    let temp = Temp::new();
    let f = short_fixture();
    let clock = ManualClock::new();
    let mut g = Grid::create(&temp.store(), short_registry(&f, &temp), clock.clone()).unwrap();
    register(&mut g, &f, f.snapshot.clone(), NOW);
    let gr = grant(&f.task, 1);
    let offer = selected(&mut g, &f, &gr);
    let before = disk(&temp);
    for invalid in [
        {
            let mut x = offer.clone();
            x.validity.issued_ms = NOW + 1;
            x
        },
        {
            let mut x = offer.clone();
            x.validity.expires_ms = NOW + 101;
            x
        },
        {
            let mut x = offer.clone();
            x.validity.expires_ms = NOW - 1;
            x.validity.issued_ms = NOW - 2;
            x
        },
        {
            let mut x = offer.clone();
            x.placement.claim_digest = d(99);
            x
        },
        {
            let mut x = offer.clone();
            x.duration.estimate_ms = Some(1);
            x
        },
        {
            let mut x = offer.clone();
            x.placement.registry_rev += 1;
            x
        },
    ] {
        assert!(propose_selected(&mut g, &f, &gr, &invalid).is_err());
        assert_eq!(disk(&temp), before);
    }
    let mut bounded = offer.clone();
    bounded.validity.issued_ms = NOW - 1;
    bounded.validity.expires_ms = NOW + 90;
    let a = propose_selected(&mut g, &f, &gr, &bounded).unwrap();
    assert_eq!(a.body.dispatch_deadline_ms, NOW + 90);
    let mut context = context("domain-a", Purpose::Admission, Audience::Grid);
    context.validity.expires_ms = NOW + 60;
    let a2 = g.propose(&f.task, &gr, context.clone(), &offer).unwrap();
    assert_eq!(a2.dispatch_deadline_ms, NOW + 60);
    assert_eq!(a2.offer_digest, digest(&offer).unwrap());
    clock.1.set(60);
    assert!(g.propose(&f.task, &gr, context, &offer).is_err());
    let a2 = SignedAdmission {
        signature: signature(&a2),
        body: a2,
    };
    assert!(g.admit(&f.task, &gr, &a2).is_err());
    let mut short_grant = gr.clone();
    short_grant.body.context.validity.expires_ms = NOW + 60;
    short_grant.signature = signature(&short_grant.body);
    assert!(g.catalogue(&f.task, &short_grant).unwrap().is_empty());
    no_hold(&mut g, &temp, &f, &gr);
    clock.1.set(90);
    assert!(g.admit(&f.task, &gr, &a).is_err());
    no_hold(&mut g, &temp, &f, &gr);
}

#[test]
fn explicit_non_first_plan_and_no_fallback_after_report_change() {
    let temp = Temp::new();
    let a = fixture_for("domain-a", "execute", 8, 3, 27);
    let b = fixture_for("domain-a", "execute", 9, 4, 28);
    assert_eq!(a.profile, b.profile);
    let custody = Arc::new(Custody {
        dir: temp.custody(),
        mode: AtomicU8::new(0),
    });
    let mut r = registry(&a, custody.clone());
    let rb = registry(&b, custody);
    r.workers.extend(rb.workers);
    r.control_keys.extend(rb.control_keys);
    let clock = ManualClock::new();
    let mut g = Grid::create(&temp.store(), r, clock).unwrap();
    register(&mut g, &a, a.snapshot.clone(), NOW);
    register(&mut g, &b, b.snapshot.clone(), NOW);
    let gr = grant(&a.task, 1);
    let offers = g.catalogue(&a.task, &gr).unwrap();
    assert_eq!(offers.len(), 2);
    assert_eq!(offers[0].placement.worker, a.inventory.worker);
    assert_eq!(offers[1].placement.worker, b.inventory.worker);
    let old = offers[1].clone();
    let mut refresh = b.snapshot.clone();
    refresh.seq += 1;
    register(&mut g, &b, refresh, NOW);
    let before = disk(&temp);
    assert!(propose_selected(&mut g, &a, &gr, &old).is_err());
    assert_eq!(disk(&temp), before);
    let offers = g.catalogue(&a.task, &gr).unwrap();
    assert_eq!(offers.len(), 2);
    let p = propose_selected(&mut g, &a, &gr, &offers[1]).unwrap();
    assert_eq!(p.body.placement, offers[1].placement);
    assert_eq!(p.body.placement.worker, b.inventory.worker);
    let hold = pending(&mut g, &a.task, &gr, &p);
    assert_eq!(hold.placement.worker, b.inventory.worker);
    let mut another = a.task.clone();
    another.key.request = RequestId([9; 16]);
    let another_gr = grant(&another, 2);
    // G has changed, and the pending lane makes the selected Node
    // ineligible. The other Node remains available but cannot substitute.
    let before = disk(&temp);
    let remaining = g.catalogue(&another, &another_gr).unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].placement.worker, a.inventory.worker);
    assert!(g
        .propose(
            &another,
            &another_gr,
            context("domain-a", Purpose::Admission, Audience::Grid),
            &offers[1],
        )
        .is_err());
    assert_eq!(disk(&temp), before);
    assert!(g.entry(&another, &another_gr).unwrap().is_none());
}

#[test]
fn registry_and_provider_change_deny_original_selected_plan_even_with_alternative() {
    let temp = Temp::new();
    let a = fixture_for("domain-a", "execute", 8, 3, 27);
    let mut b = fixture_for("domain-a", "execute", 9, 4, 28);
    let custody = Arc::new(Custody {
        dir: temp.custody(),
        mode: AtomicU8::new(0),
    });
    let mut r = registry(&a, custody.clone());
    let rb = registry(&b, custody);
    r.workers.extend(rb.workers);
    r.control_keys.extend(rb.control_keys);
    let clock = ManualClock::new();
    let mut g = Grid::create(&temp.store(), r.clone(), clock).unwrap();
    register(&mut g, &a, a.snapshot.clone(), NOW);
    register(&mut g, &b, b.snapshot.clone(), NOW);
    let gr = grant(&a.task, 1);
    let offers = g.catalogue(&a.task, &gr).unwrap();
    assert_eq!(offers.len(), 2);
    let old = offers[1].clone();
    let p = propose_selected(&mut g, &a, &gr, &old).unwrap();
    r.revision += 1;
    b.provider_policy.generation += 1;
    b.provider_policy.rules = List(vec![]);
    b.snapshot.node_policy_rev = b.provider_policy.generation;
    b.snapshot.node_policy_digest = digest(&b.provider_policy).unwrap();
    b.executor.policy_digest = b.snapshot.node_policy_digest;
    b.provision.descriptor_digest = digest(&b.executor).unwrap();
    let w = r.workers.get_mut(&b.inventory.worker).unwrap();
    w.provider_policy = b.provider_policy.clone();
    w.executors[0] = b.executor.clone();
    w.executions[0].provision = b.provision.clone();
    for w in r.workers.values_mut() {
        let ControlBody::ExecutionAuthorization(mut auth) =
            w.executions[0].authorization.message.body.clone()
        else {
            panic!()
        };
        auth.registry_rev = r.revision;
        auth.node_policy_rev = w.provider_policy.generation;
        auth.node_policy_digest = digest(&w.provider_policy).unwrap();
        auth.descriptor_digest = digest(&w.executors[0]).unwrap();
        auth.provision_digest = digest(&w.executions[0].provision).unwrap();
        w.executions[0].authorization = control(
            ControlBody::ExecutionAuthorization(auth),
            w.inventory.host,
            NOW,
            30_000,
        );
    }
    g.replace_registry(r).unwrap();
    let mut sa = a.snapshot.clone();
    sa.seq += 1;
    register(&mut g, &a, sa, NOW);
    let mut sb = b.snapshot.clone();
    sb.seq += 1;
    register(&mut g, &b, sb, NOW);
    let remaining = g.catalogue(&a.task, &gr).unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].placement.worker, a.inventory.worker);
    let before = disk(&temp);
    assert!(propose_selected(&mut g, &a, &gr, &old).is_err());
    assert!(g.admit(&a.task, &gr, &p).is_err());
    assert_eq!(disk(&temp), before);
    no_hold(&mut g, &temp, &a, &gr);
}

#[test]
fn report_registry_and_restart_never_reanchor_selected_offer() {
    let temp = Temp::new();
    let f = short_fixture();
    let clock = ManualClock::new();
    let r = short_registry(&f, &temp);
    let mut g = Grid::create(&temp.store(), r.clone(), clock.clone()).unwrap();
    register(&mut g, &f, f.snapshot.clone(), NOW);
    let gr = grant(&f.task, 1);
    let offer = selected(&mut g, &f, &gr);
    let p = propose_selected(&mut g, &f, &gr, &offer).unwrap();
    drop(g);
    // Reopening requires time evidence at least the durable restart floor
    // (the old registry horizon), not a fabricated fresh wall clock.
    let mut g = reopened(&temp, r, &clock, NOW + 500);
    assert!(g.catalogue(&f.task, &gr).unwrap().is_empty());
    assert!(propose_selected(&mut g, &f, &gr, &offer).is_err());
    assert!(g.admit(&f.task, &gr, &p).is_err());
    no_hold(&mut g, &temp, &f, &gr);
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
        policy: &ProviderPolicy,
        task: &TaskRequest,
        now: u64,
    ) -> Result<()> {
        Evidence.execution(p, i, s, e, x, policy, task, now)?;
        if self
            .remaining
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |v| v.checked_sub(1))
            == Ok(1)
        {
            self.mono.store(100, Ordering::SeqCst);
        }
        Ok(())
    }
}
#[derive(Clone)]
struct EdgeClock {
    mono: Arc<AtomicU64>,
    script: Rc<RefCell<VecDeque<u64>>>,
}
impl Clock for EdgeClock {
    fn now_ms(&self) -> Result<u64> {
        Ok(NOW)
    }
    fn monotonic_ms(&self) -> Result<u64> {
        if let Some(v) = self.script.borrow_mut().pop_front() {
            self.mono.store(v, Ordering::SeqCst);
        }
        Ok(self.mono.load(Ordering::SeqCst))
    }
}
fn edge_setup() -> (Temp, Fixture, EdgeClock, Arc<EdgeEvidence>, Grid<EdgeClock>) {
    let temp = Temp::new();
    let f = short_fixture();
    let mono = Arc::new(AtomicU64::new(0));
    let clock = EdgeClock {
        mono: mono.clone(),
        script: Rc::new(RefCell::new(VecDeque::new())),
    };
    let evidence = Arc::new(EdgeEvidence {
        mono,
        remaining: AtomicU8::new(0),
    });
    let mut r = short_registry(&f, &temp);
    r.evidence = evidence.clone();
    let mut g = Grid::create(&temp.store(), r, clock.clone()).unwrap();
    register(&mut g, &f, f.snapshot.clone(), NOW);
    (temp, f, clock, evidence, g)
}
#[test]
fn evidence_callbacks_and_post_flush_edges_do_not_disclose_proposal_or_create_new_hold() {
    for mode in 0..5 {
        let (temp, f, clock, evidence, mut g) = edge_setup();
        let gr = grant(&f.task, 1);
        let offer = selected(&mut g, &f, &gr);
        let before = disk(&temp);
        match mode {
            0 => {
                evidence.remaining.store(1, Ordering::SeqCst);
                assert!(g.catalogue(&f.task, &gr).unwrap().is_empty());
                assert_eq!(disk(&temp), before);
            }
            1 | 2 => {
                // First or post-commit eligibility callback crosses cap.
                evidence.remaining.store(mode, Ordering::SeqCst);
                assert!(propose_selected(&mut g, &f, &gr, &offer).is_err());
                assert_eq!(disk(&temp) == before, mode == 1);
            }
            3 => {
                // The first sample after commit_prepared (durable fsync)
                // crosses the cap. The allocation is retained, not exposed.
                *clock.script.borrow_mut() = [0, 0, 0, 100].into_iter().collect();
                assert!(propose_selected(&mut g, &f, &gr, &offer).is_err());
                assert_ne!(disk(&temp), before);
            }
            _ => {
                let p = propose_selected(&mut g, &f, &gr, &offer).unwrap();
                let before = disk(&temp);
                evidence.remaining.store(1, Ordering::SeqCst);
                assert!(g.admit(&f.task, &gr, &p).is_err());
                assert_eq!(disk(&temp), before);
            }
        }
        assert_eq!(clock.mono.load(Ordering::SeqCst), 100);
        no_hold(&mut g, &temp, &f, &gr);
    }
}

#[test]
fn post_flush_admission_expiry_retains_durable_uncertainty_without_confirmation() {
    let (temp, f, clock, _, mut g) = edge_setup();
    let gr = grant(&f.task, 1);
    let offer = selected(&mut g, &f, &gr);
    let p = propose_selected(&mut g, &f, &gr, &offer).unwrap();
    // Commit succeeded but the first post-flush sample crosses the exact
    // bound. Never report Pending success or authorize physical effect.
    *clock.script.borrow_mut() = [0, 0, 0, 0, 0, 100].into_iter().collect();
    assert!(g.admit(&f.task, &gr, &p).is_err());
    assert_eq!(clock.mono.load(Ordering::SeqCst), 100);
    assert!(temp.custody().exists());
    assert_eq!(
        g.entry(&f.task, &gr).unwrap().unwrap().state,
        TaskState::Unknown
    );
    let mut confirm = Confirm {
        calls: 0,
        response: None,
        now: NOW,
        fail: false,
    };
    assert!(g.confirm_once(&f.task, &gr, &mut confirm).is_err());
    assert_eq!(confirm.calls, 0);
}
