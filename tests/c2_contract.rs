//! C2 contract integration tests with synthetic authorities.
use loxi_core::*;
use loxi_orchestrator::*;
use std::sync::{
    atomic::{AtomicU8, Ordering},
    Arc,
};
#[allow(dead_code)]
mod support;
use support::*;
fn setup() -> (
    Temp,
    Fixture,
    Arc<Custody>,
    Registry,
    ManualClock,
    Grid<ManualClock>,
) {
    let temp = Temp::new();
    let f = fixture("domain-a", "execute");
    let custody = Arc::new(Custody {
        dir: temp.custody(),
        mode: AtomicU8::new(0),
    });
    let r = registry(&f, custody.clone());
    let clock = ManualClock::new();
    let mut g = Grid::create(&temp.store(), r.clone(), clock.clone()).unwrap();
    register(&mut g, &f, f.snapshot.clone(), NOW);
    (temp, f, custody, r, clock, g)
}
#[test]
fn custody_denial_and_persist_failure_do_not_commit_pending() {
    for mode in [1, 2] {
        let (temp, f, custody, _, _, mut g) = setup();
        let gr = grant(&f.task, 1);
        let a = propose(&mut g, &f.task, &gr);
        let old = std::fs::read(temp.store().join("state.v1")).unwrap();
        custody.mode.store(mode, Ordering::SeqCst);
        assert!(g.admit(&f.task, &gr, &a).is_err());
        assert_eq!(std::fs::read(temp.store().join("state.v1")).unwrap(), old);
        assert!(g.entry(&f.task, &gr).unwrap().is_none());
        let mut c = Confirm {
            calls: 0,
            response: None,
            now: NOW,
            fail: false,
        };
        assert!(g.confirm_once(&f.task, &gr, &mut c).is_err());
        assert_eq!(c.calls, 0);
    }
}
#[test]
fn pending_custody_confirm_refresh_and_exact_union() {
    let (temp, f, custody, _, _, mut g) = setup();
    let gr = grant(&f.task, 1);
    let offer = g.catalogue(&f.task, &gr).unwrap().remove(0);
    let a = propose(&mut g, &f.task, &gr);
    let h = pending(&mut g, &f.task, &gr, &a);
    let secret = custody.secret(&h);
    assert_ne!(secret, [0; 32]);
    let bytes = std::fs::read(temp.store().join("state.v1")).unwrap();
    // Exact journal contains the commitment in canonical hold, not preimage.
    assert!(!bytes.windows(32).any(|x| x == secret));
    let encoded = serde_json::to_vec(&secret).unwrap();
    assert!(!bytes.windows(encoded.len()).any(|x| x == encoded));
    let mut other = f.task.clone();
    other.key.request = RequestId([2; 16]);
    let other_gr = grant(&other, 2);
    assert!(g.catalogue(&other, &other_gr).unwrap().is_empty());
    assert!(g
        .propose(
            &other,
            &other_gr,
            context("domain-a", Purpose::Admission, Audience::Grid),
            &offer,
        )
        .is_err());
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
    assert_eq!(c.calls, 1);
    let mut start = Start::default();
    assert!(g.dispatch_once(&f.task, &gr, &mut start).is_err());
    assert_eq!(start.calls, 0);
    let mut s = f.snapshot.clone();
    s.seq = 2;
    s.custody_rev = 2;
    add_charge(&mut s, &h, ChargeState::Confirmed);
    register(&mut g, &f, s, NOW);
    // G ∪ N deduplicates the same charge and permits another exact quota request.
    let other_a = propose(&mut g, &other, &other_gr);
    assert_eq!(other_a.body.resources, h.resources);
    g.dispatch_once(&f.task, &gr, &mut start).unwrap();
    assert_eq!(start.calls, 1);
    assert!(g.dispatch_once(&f.task, &gr, &mut start).is_err());
    assert_eq!(start.calls, 1);
}
#[test]
fn stopped_physical_charge_never_dispatches() {
    let (_temp, f, _custody, _registry, _clock, mut g) = setup();
    let gr = grant(&f.task, 1);
    let a = propose(&mut g, &f.task, &gr);
    let h = pending(&mut g, &f.task, &gr, &a);
    let mut c = Confirm {
        calls: 0,
        response: None,
        now: NOW,
        fail: false,
    };
    g.confirm_once(&f.task, &gr, &mut c).unwrap();
    let mut s = f.snapshot.clone();
    s.seq = 2;
    s.custody_rev = 3;
    add_charge(&mut s, &h, ChargeState::StoppedAwaitReceipt);
    register(&mut g, &f, s, NOW);
    let mut start = Start::default();
    assert!(g.dispatch_once(&f.task, &gr, &mut start).is_err());
    assert_eq!(start.calls, 0);
    assert!(g.entry(&f.task, &gr).unwrap().is_some());
}
#[test]
fn restart_pending_without_confirm_recovers_original_external_preimage_and_role13() {
    let (temp, f, custody, r, clock, mut g) = setup();
    let gr = grant(&f.task, 1);
    let a = propose(&mut g, &f.task, &gr);
    let h = pending(&mut g, &f.task, &gr, &a);
    drop(g);
    // No in-memory Grid state or assignment was used to obtain this preimage.
    let fresh_custody = Custody {
        dir: custody.dir.clone(),
        mode: AtomicU8::new(0),
    };
    let secret = fresh_custody.secret(&h);
    let now = NOW + 10_000;
    let mut g = reopened(&temp, r, &clock, now);
    let b = recovery(&h, now, None, None);
    let mut tr = Fence {
        calls: 0,
        now,
        response: None,
    };
    let before = std::fs::read(temp.store().join("state.v1")).unwrap();
    assert!(g.fence_never_confirmed(&b, &[0; 32], &mut tr).is_err());
    assert_eq!(tr.calls, 0);
    assert_eq!(
        std::fs::read(temp.store().join("state.v1")).unwrap(),
        before
    );
    assert_eq!(
        g.fence_never_confirmed(&b, &secret, &mut tr).unwrap(),
        ConfirmationOutcome::NeverConfirmed
    );
    assert_eq!(tr.calls, 1);
    let sr = tr.response.unwrap();
    let ControlBody::NodeConfirmation(c) = sr.message.body else {
        panic!()
    };
    let p = NoDispatchProof {
        correlation: LeaseCorrelation::from_hold(&h).unwrap(),
        confirmation_digest: None,
        rejection_digest: Some(digest(&c).unwrap()),
        intent_digest: None,
        start_evidence_digest: None,
        evidence: EvidenceKind::NeverEnqueued,
        evidence_digest: d(81),
        stopped_custody_rev: 4,
        stopped_ms: now,
    };
    let proof = ReleaseProof::NeverDispatched(control(
        ControlBody::NoDispatchProof(p),
        h.placement.host,
        now,
        now + 200,
    ));
    assert_eq!(g.cancellation_requests().unwrap().len(), 1);
    g.settle(proof.clone(), None).unwrap();
    assert!(g.cancellation_requests().unwrap().is_empty());
    assert!(g.settle(proof, None).is_err());
}
#[test]
fn expired_original_role6_is_only_historical_recovery_not_new_dispatch() {
    let (temp, f, custody, r, clock, mut g) = setup();
    let gr = grant(&f.task, 1);
    let a = propose(&mut g, &f.task, &gr);
    let h = pending(&mut g, &f.task, &gr, &a);
    let mut c = Confirm {
        calls: 0,
        response: None,
        now: NOW,
        fail: true,
    };
    assert!(g.confirm_once(&f.task, &gr, &mut c).is_err());
    let sr = c.response.unwrap();
    drop(g);
    let now = NOW + 10_000;
    let mut g = reopened(&temp, r, &clock, now);
    let b = recovery(&h, now, None, None);
    let secret = custody.secret(&h);
    assert!(g.recover_confirmation(&sr, &b, &[0; 32]).is_err());
    let mut invalid = sr.clone();
    invalid.signature.0 .0[0] ^= 1;
    assert!(g.recover_confirmation(&invalid, &b, &secret).is_err());
    assert_eq!(
        g.recover_confirmation(&sr, &b, &secret).unwrap(),
        ConfirmationOutcome::Existing
    );
    let mut start = Start::default();
    assert!(g.dispatch_once(&f.task, &gr, &mut start).is_err());
    assert_eq!(start.calls, 0);
    let ControlBody::NodeConfirmation(c) = sr.message.body else {
        panic!()
    };
    let b = recovery(&h, now + 1, Some(digest(&c).unwrap()), None);
    clock.0.set(now + 1);
    let proof = NoDispatchProof {
        correlation: LeaseCorrelation::from_hold(&h).unwrap(),
        confirmation_digest: Some(digest(&c).unwrap()),
        rejection_digest: None,
        intent_digest: None,
        start_evidence_digest: None,
        evidence: EvidenceKind::NeverEnqueued,
        evidence_digest: d(82),
        stopped_custody_rev: 3,
        stopped_ms: now + 1,
    };
    g.settle(
        ReleaseProof::NeverDispatched(control(
            ControlBody::NoDispatchProof(proof),
            h.placement.host,
            now + 1,
            now + 200,
        )),
        Some((&b, &secret)),
    )
    .unwrap();
    assert!(g.cancellation_requests().unwrap().is_empty());
}

#[test]
fn subprocess_custody_crash_helper() {
    let Ok(path) = std::env::var("LOXI_C2_CRASH_FIXTURE") else {
        return;
    };
    let mode = std::env::var("LOXI_C2_CRASH_MODE").unwrap();
    let p = std::path::PathBuf::from(path);
    assert!(p.starts_with(
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target/test-state")
    ));
    let f = fixture("domain-a", "execute");
    let custody = Arc::new(Custody {
        dir: p.join("external-recovery"),
        mode: AtomicU8::new(if mode == "pre" { 3 } else { 0 }),
    });
    let r = registry(&f, custody);
    let mut g = Grid::create(&p.join("journal"), r, ManualClock::new()).unwrap();
    register(&mut g, &f, f.snapshot.clone(), NOW);
    let gr = grant(&f.task, 1);
    let a = propose(&mut g, &f.task, &gr);
    let _h = pending(&mut g, &f.task, &gr, &a);
    assert_eq!(mode, "post");
    std::process::exit(74);
}

#[test]
fn process_crash_before_and_after_pending_commit() {
    for (mode, exit) in [("pre", 73), ("post", 74)] {
        let temp = Temp::new();
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "subprocess_custody_crash_helper", "--nocapture"])
            .env("LOXI_C2_CRASH_FIXTURE", &temp.0)
            .env("LOXI_C2_CRASH_MODE", mode)
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(exit));
        let paths = std::fs::read_dir(temp.custody())
            .unwrap()
            .collect::<std::io::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(paths.len(), 1);
        let external = std::fs::read(paths[0].path()).unwrap();
        let secret: [u8; 32] = external[..32].try_into().unwrap();
        let len = u64::from_be_bytes(external[32..40].try_into().unwrap()) as usize;
        let at = 40 + len;
        let hold_len = u64::from_be_bytes(external[at..at + 8].try_into().unwrap()) as usize;
        let h: Hold = decode(&external[at + 8..at + 8 + hold_len]).unwrap();
        assert_eq!(commitment(&secret), h.recovery_commitment);
        let disk = std::fs::read(temp.store().join("state.v1")).unwrap();
        assert!(!disk.windows(32).any(|x| x == secret));
        let encoded = serde_json::to_vec(&secret).unwrap();
        assert!(!disk.windows(encoded.len()).any(|x| x == encoded));
        let f = fixture("domain-a", "execute");
        let custody = Arc::new(Custody {
            dir: temp.custody(),
            mode: AtomicU8::new(0),
        });
        let r = registry(&f, custody);
        let now = NOW + 10_000;
        let mut g = reopened(&temp, r, &ManualClock::new(), now);
        let b = recovery(&h, now, None, None);
        let mut tr = Fence {
            calls: 0,
            now,
            response: None,
        };
        if mode == "pre" {
            assert!(g.cancellation_requests().unwrap().is_empty());
            assert!(g.fence_never_confirmed(&b, &secret, &mut tr).is_err());
            assert_eq!(tr.calls, 0);
        } else {
            assert_eq!(g.cancellation_requests().unwrap().len(), 1);
            assert_eq!(
                g.fence_never_confirmed(&b, &secret, &mut tr).unwrap(),
                ConfirmationOutcome::NeverConfirmed
            );
            assert_eq!(tr.calls, 1);
        }
    }
}

#[test]
fn exact_union_consumes_each_quota_once_and_denies_fifth() {
    let (_temp, f, _, _, _, mut g) = setup();
    let offer = g.catalogue(&f.task, &grant(&f.task, 5)).unwrap().remove(0);
    let mut s = f.snapshot.clone();
    for n in 1..=4u8 {
        let mut task = f.task.clone();
        task.key.request = RequestId([n; 16]);
        let gr = grant(&task, n);
        let a = propose(&mut g, &task, &gr);
        let h = pending(&mut g, &task, &gr, &a);
        let mut c = Confirm {
            calls: 0,
            response: None,
            now: NOW,
            fail: false,
        };
        assert_eq!(
            g.confirm_once(&task, &gr, &mut c).unwrap(),
            ConfirmationOutcome::Confirmed
        );
        s.seq += 1;
        s.custody_rev += 1;
        add_charge(&mut s, &h, ChargeState::Confirmed);
        register(&mut g, &f, s.clone(), NOW);
    }
    let mut task = f.task.clone();
    task.key.request = RequestId([5; 16]);
    let gr = grant(&task, 5);
    assert!(g.catalogue(&task, &gr).unwrap().is_empty());
    assert!(g
        .propose(
            &task,
            &gr,
            context("domain-a", Purpose::Admission, Audience::Grid),
            &offer,
        )
        .is_err());
    assert!(g.entry(&task, &gr).unwrap().is_none());
}

#[test]
fn retired_role6_key_only_authenticates_original_historical_scope() {
    let (temp, f, custody, mut r, clock, mut g) = setup();
    let gr = grant(&f.task, 1);
    let a = propose(&mut g, &f.task, &gr);
    let h = pending(&mut g, &f.task, &gr, &a);
    let mut c = Confirm {
        calls: 0,
        response: None,
        now: NOW,
        fail: true,
    };
    assert!(g.confirm_once(&f.task, &gr, &mut c).is_err());
    let original = c.response.unwrap();
    drop(g);
    r.control_keys
        .remove(&(AuthorityId([25; 16]), KeyId([25; 16])))
        .unwrap();
    r.control_keys.insert(
        (AuthorityId([35; 16]), KeyId([35; 16])),
        PublicKey::Ed25519(key(35).verifying_key()),
    );
    for w in r.workers.values_mut() {
        for s in &mut w.scopes.0 {
            if s.key == KeyId([25; 16]) {
                s.key = KeyId([35; 16]);
                s.issuer = AuthorityId([35; 16]);
            }
        }
        w.scopes.0.sort_by_key(|s| encode(s).unwrap());
    }
    let now = NOW + 10000;
    let mut g = reopened(&temp, r, &clock, now);
    let b = recovery(&h, now, None, None);
    let secret = custody.secret(&h);
    let mut substituted = original.message.clone();
    substituted.context.key = KeyId([35; 16]);
    substituted.context.issuer = AuthorityId([35; 16]);
    assert!(g
        .recover_confirmation(&signed(substituted, 35), &b, &secret)
        .is_err());
    assert_eq!(
        g.recover_confirmation(&original, &b, &secret).unwrap(),
        ConfirmationOutcome::Existing
    );
    let mut start = Start::default();
    assert!(g.dispatch_once(&f.task, &gr, &mut start).is_err());
    assert_eq!(start.calls, 0);
}

#[test]
fn recovery_attempt_reserve_preserves_late_exact_rejection_and_receipt() {
    struct LostFence(Fence);
    impl RecoveryTransport for LostFence {
        fn fence_never_confirmed(&mut self, a: RecoveryAssignment<'_>) -> Result<SignedControl> {
            self.0.fence_never_confirmed(a)?;
            Err(loxi_orchestrator::Error::TransportUnknown)
        }
    }
    let (temp, f, custody, r, clock, mut g) = setup();
    let gr = grant(&f.task, 1);
    let a = propose(&mut g, &f.task, &gr);
    let h = pending(&mut g, &f.task, &gr, &a);
    drop(g);
    let now = NOW + 10000;
    let mut g = reopened(&temp, r, &clock, now);
    let secret = custody.secret(&h);
    let mut tr = LostFence(Fence {
        calls: 0,
        now,
        response: None,
    });
    for n in 0..14 {
        clock.0.set(now + n);
        tr.0.now = now + n;
        let b = recovery(&h, now + n, None, None);
        assert!(matches!(
            g.fence_never_confirmed(&b, &secret, &mut tr),
            Err(loxi_orchestrator::Error::TransportUnknown)
        ));
        assert!(g.fence_never_confirmed(&b, &secret, &mut tr).is_err());
        assert_eq!(tr.0.calls, n as usize + 1);
    }
    let response = tr.0.response.take().unwrap();
    let at = now + 1000;
    clock.0.set(at);
    let b = recovery(&h, at, None, None);
    assert!(g.fence_never_confirmed(&b, &secret, &mut tr).is_err());
    assert_eq!(tr.0.calls, 14);
    let mut invalid = response.message.clone();
    let ControlBody::NodeConfirmation(ref mut c) = invalid.body else {
        panic!()
    };
    c.committed_ms = at;
    invalid.context.validity = Validity {
        issued_ms: at,
        expires_ms: at + 200,
    };
    assert!(g
        .recover_confirmation(&signed(invalid, 25), &b, &secret)
        .is_err());
    assert_eq!(g.cancellation_requests().unwrap().len(), 1);
    assert_eq!(
        g.recover_confirmation(&response, &b, &secret).unwrap(),
        ConfirmationOutcome::NeverConfirmed
    );
    let ControlBody::NodeConfirmation(c) = response.message.body else {
        panic!()
    };
    let p = NoDispatchProof {
        correlation: LeaseCorrelation::from_hold(&h).unwrap(),
        confirmation_digest: None,
        rejection_digest: Some(digest(&c).unwrap()),
        intent_digest: None,
        start_evidence_digest: None,
        evidence: EvidenceKind::NeverEnqueued,
        evidence_digest: d(81),
        stopped_custody_rev: 4,
        stopped_ms: at,
    };
    g.settle(
        ReleaseProof::NeverDispatched(control(
            ControlBody::NoDispatchProof(p),
            h.placement.host,
            at,
            at + 200,
        )),
        None,
    )
    .unwrap();
    assert!(g.cancellation_requests().unwrap().is_empty());
}

#[test]
fn provider_duration_denials_are_exact_not_clamped() {
    for case in 0..13 {
        let temp = Temp::new();
        let mut f = fixture_for_duration(
            "domain-a",
            "execute",
            8,
            3,
            27,
            if case == 2 { None } else { Some(2000) },
        );
        // Capture a genuine previously eligible offer. The provider policy
        // below no longer admits this plan; no alternate plan may substitute.
        let offer = {
            let old = Temp::new();
            let custody = Arc::new(Custody {
                dir: old.custody(),
                mode: AtomicU8::new(0),
            });
            let mut grid =
                Grid::create(&old.store(), registry(&f, custody), ManualClock::new()).unwrap();
            register(&mut grid, &f, f.snapshot.clone(), NOW);
            grid.catalogue(&f.task, &grant(&f.task, 1))
                .unwrap()
                .remove(0)
        };
        let rule = &mut f.provider_policy.rules.0[0];
        match case {
            0 => {
                rule.duration.max_execution_ms = Some(1999);
                rule.duration.allow_unbounded = false;
            }
            1 => rule.duration.max_estimate_ms = Some(1799),
            2 => rule.duration.allow_unbounded = false,
            3 => {
                f.task.requirement.policy.duration.estimate_ms = None;
                rule.duration.allow_unknown_estimate = false;
            }
            4 => rule.continuation = List(vec![ContinuationMode::StopOnAuthorityLoss]),
            5 => rule.operation = q("domain-a", "different-op"),
            6 => rule.module = q("domain-a", "different-module"),
            7 => rule.profile.identity = d(97),
            8 => rule.executor = ExecutorId([98; 16]),
            9 => rule.permissions = List(vec![]),
            10 => rule.bounds.axes.0[0].max = 900,
            11 => {
                rule.required_guarantees = List(vec![GuaranteeRef {
                    kind: GuaranteeKind::StorageLimit,
                    scheme: d(99),
                }])
            }
            _ => {
                rule.required_guarantees = List(vec![GuaranteeRef {
                    kind: GuaranteeKind::CpuLimit,
                    scheme: d(99),
                }])
            }
        }
        let pd = digest(&f.provider_policy).unwrap();
        f.snapshot.node_policy_digest = pd;
        f.executor.policy_digest = pd;
        f.provision.descriptor_digest = digest(&f.executor).unwrap();
        f.authorization.node_policy_digest = pd;
        f.authorization.descriptor_digest = digest(&f.executor).unwrap();
        f.authorization.provision_digest = digest(&f.provision).unwrap();
        let custody = Arc::new(Custody {
            dir: temp.custody(),
            mode: AtomicU8::new(0),
        });
        let r = registry(&f, custody);
        let mut g = Grid::create(&temp.store(), r, ManualClock::new()).unwrap();
        register(&mut g, &f, f.snapshot.clone(), NOW);
        let gr = grant(&f.task, 1);
        assert!(g.catalogue(&f.task, &gr).unwrap().is_empty());
        assert!(g
            .propose(
                &f.task,
                &gr,
                context("domain-a", Purpose::Admission, Audience::Grid),
                &offer,
            )
            .is_err());
        assert!(g.entry(&f.task, &gr).unwrap().is_none());
    }
}

#[test]
fn provider_policy_change_before_first_effect_never_rebinds_original_hold() {
    let (_temp, f, _custody, mut r, _clock, mut g) = setup();
    let gr = grant(&f.task, 1);
    let a = propose(&mut g, &f.task, &gr);
    let h = pending(&mut g, &f.task, &gr, &a);
    let mut c = Confirm {
        calls: 0,
        response: None,
        now: NOW,
        fail: false,
    };
    g.confirm_once(&f.task, &gr, &mut c).unwrap();
    let mut s = f.snapshot.clone();
    s.seq = 2;
    s.custody_rev = 2;
    add_charge(&mut s, &h, ChargeState::Confirmed);
    register(&mut g, &f, s, NOW);
    r.revision += 1;
    let w = r.workers.get_mut(&f.inventory.worker).unwrap();
    w.provider_policy.generation += 1;
    w.provider_policy.rules = List(vec![]);
    let pd = digest(&w.provider_policy).unwrap();
    w.executors[0].policy_digest = pd;
    let ed = digest(&w.executors[0]).unwrap();
    w.executions[0].provision.descriptor_digest = ed;
    let ControlBody::ExecutionAuthorization(mut auth) =
        w.executions[0].authorization.message.body.clone()
    else {
        panic!()
    };
    auth.registry_rev = r.revision;
    auth.node_policy_rev = w.provider_policy.generation;
    auth.node_policy_digest = pd;
    auth.descriptor_digest = ed;
    auth.provision_digest = digest(&w.executions[0].provision).unwrap();
    w.executions[0].authorization = control(
        ControlBody::ExecutionAuthorization(auth),
        f.inventory.host,
        NOW,
        30_000,
    );
    g.replace_registry(r).unwrap();
    let mut start = Start::default();
    assert!(g.dispatch_once(&f.task, &gr, &mut start).is_err());
    assert_eq!(start.calls, 0);
    assert_eq!(
        g.entry(&f.task, &gr).unwrap().unwrap().state,
        TaskState::Unknown
    );
    assert!(g
        .cancellation_requests()
        .unwrap()
        .contains(&LeaseCorrelation::from_hold(&h).unwrap()));
}

#[test]
fn independent_positive_no_effect_recovery_after_role11_rotation() {
    let (temp, f, custody, mut r, clock, mut g) = setup();
    let gr = grant(&f.task, 1);
    let a = propose(&mut g, &f.task, &gr);
    let h = pending(&mut g, &f.task, &gr, &a);
    let mut c = Confirm {
        calls: 0,
        response: None,
        now: NOW,
        fail: true,
    };
    assert!(g.confirm_once(&f.task, &gr, &mut c).is_err());
    let original = c.response.unwrap();
    drop(g);
    r.control_keys
        .remove(&(AuthorityId([25; 16]), KeyId([25; 16])))
        .unwrap();
    r.control_keys.insert(
        (AuthorityId([35; 16]), KeyId([35; 16])),
        PublicKey::Ed25519(key(35).verifying_key()),
    );
    for w in r.workers.values_mut() {
        for s in &mut w.scopes.0 {
            if s.key == KeyId([25; 16]) {
                s.key = KeyId([35; 16]);
                s.issuer = AuthorityId([35; 16]);
            }
        }
        w.scopes.0.sort_by_key(|s| encode(s).unwrap());
    }
    let now = NOW + 10_000;
    let mut g = reopened(&temp, r.clone(), &clock, now);
    let status = recovery(&h, now, None, None);
    let secret = custody.secret(&h);
    assert_eq!(
        g.recover_confirmation(&original, &status, &secret).unwrap(),
        ConfirmationOutcome::Existing
    );
    let ControlBody::NodeConfirmation(c) = original.message.body else {
        panic!()
    };
    clock.0.set(now + 1);
    let binding = recovery(&h, now + 1, Some(digest(&c).unwrap()), None);
    let proof = NoDispatchProof {
        correlation: LeaseCorrelation::from_hold(&h).unwrap(),
        confirmation_digest: Some(digest(&c).unwrap()),
        rejection_digest: None,
        intent_digest: None,
        start_evidence_digest: None,
        evidence: EvidenceKind::NeverEnqueued,
        evidence_digest: d(82),
        stopped_custody_rev: 3,
        stopped_ms: now + 1,
    };
    let old = control(
        ControlBody::NoDispatchProof(proof),
        h.placement.host,
        now + 1,
        now + 200,
    );
    let mut message = old.message.clone();
    message.context.issuer = AuthorityId([35; 16]);
    message.context.key = KeyId([35; 16]);
    let current = signed(message, 35);
    let before = std::fs::read(temp.store().join("state.v1")).unwrap();
    assert!(
        g.settle(ReleaseProof::NeverDispatched(current.clone()), None)
            .is_err(),
        "rotated role11 must not retroactively become original direct authority"
    );
    assert!(
        g.settle(
            ReleaseProof::NeverDispatched(old),
            Some((&binding, &secret))
        )
        .is_err(),
        "retired role11 must not issue a fresh proof"
    );
    assert!(g
        .settle(
            ReleaseProof::NeverDispatched(current.clone()),
            Some((&status, &secret))
        )
        .is_err());
    assert!(g
        .settle(
            ReleaseProof::NeverDispatched(current.clone()),
            Some((&binding, &[0; 32]))
        )
        .is_err());
    assert_eq!(
        std::fs::read(temp.store().join("state.v1")).unwrap(),
        before
    );
    let proof = ReleaseProof::NeverDispatched(current);
    let receipt = g.settle(proof.clone(), Some((&binding, &secret))).unwrap();
    assert!(g.cancellation_requests().unwrap().is_empty());
    drop(g);
    r.revision = 2;
    let mut g = reopened(&temp, r, &clock, now + 10_000);
    struct RecoveryRead(ReadScope, ReadCheckpoint, u64);
    impl ReadAccess for RecoveryRead {
        fn revalidate(
            &mut self,
            scope: &ReadScope,
            checkpoint: &ReadCheckpoint,
        ) -> Result<ReadTime> {
            assert_eq!(scope, &self.0);
            assert_eq!(checkpoint, &self.1);
            Ok(ReadTime {
                observed_ms: self.2,
                expires_ms: self.2 + 50,
            })
        }
    }
    impl ReadAuthority for RecoveryRead {
        fn with_read(
            &mut self,
            scope: &ReadScope,
            operation: impl FnOnce(&mut dyn ReadAccess) -> Result<()>,
        ) -> Result<()> {
            assert_eq!(scope, &self.0);
            operation(self)
        }
    }
    use sha2::{Digest as _, Sha256};
    let corr = LeaseCorrelation::from_hold(&h).unwrap();
    let mut read = RecoveryRead(
        ReadScope::WorkerSettlement(corr.clone()),
        ReadCheckpoint {
            grid: GRID,
            registry_revision: 3,
            snapshot: loxi_core::Digest(
                Sha256::digest(std::fs::read(temp.store().join("state.v1")).unwrap()).into(),
            ),
        },
        now + 10_000,
    );
    assert_eq!(
        g.read_worker_settlement(&corr, &mut read).unwrap(),
        Some(SettlementReadback { proof, receipt })
    );
}

#[test]
fn independent_running_without_original_intent_must_not_enqueue_role7() {
    for state in [ChargeState::Running, ChargeState::Intent] {
        let (temp, f, _custody, _registry, _clock, mut g) = setup();
        let gr = grant(&f.task, 1);
        let a = propose(&mut g, &f.task, &gr);
        let h = pending(&mut g, &f.task, &gr, &a);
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
        s.custody_rev = 3;
        add_charge(&mut s, &h, state);
        register(&mut g, &f, s, NOW);
        let before = std::fs::read(temp.store().join("state.v1")).unwrap();
        let mut start = Start::default();
        let result = g.dispatch_once(&f.task, &gr, &mut start);
        assert_eq!(start.calls, 0, "role7 sent for an already Running reported charge without any original intent/barrier, result={:?}", result);
        assert!(result.is_err());
        assert_eq!(
            std::fs::read(temp.store().join("state.v1")).unwrap(),
            before
        );
    }
}
