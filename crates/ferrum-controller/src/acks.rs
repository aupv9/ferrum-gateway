//! ACK ConfigMap reading, pruning and the `Programmed` computation (design sections 4 and 9).

use std::collections::BTreeMap;

use ferrum_gwapi::Condition;
use ferrum_k8s_contract::{AckRecord, AckResult, FORMAT};
use serde_json::Value;

use crate::util::sanitize_message;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PodAck {
    pub pod: String,
    pub record: AckRecord,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PodInfo {
    pub name: String,
    pub uid: String,
    /// `ferrum.io/listener-hash` of the pod template this pod was created from (what the API
    /// server says, not what the pod claims).
    pub listener_hash: Option<String>,
    pub ready: bool,
}

/// Parses `data` of the status ConfigMap. Returns the valid records and the keys that did not parse
/// (those are pruned like keys of vanished pods).
pub fn parse_acks(data: &BTreeMap<String, String>) -> (Vec<PodAck>, Vec<String>) {
    let mut ok = Vec::new();
    let mut bad = Vec::new();
    for (k, v) in data {
        match serde_json::from_str::<AckRecord>(v) {
            Ok(r) if r.format == FORMAT => ok.push(PodAck {
                pod: k.clone(),
                record: r,
            }),
            _ => bad.push(k.clone()),
        }
    }
    (ok, bad)
}

/// `data` of a ConfigMap JSON value.
pub fn data_of(cm: &Value) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    if let Some(m) = cm["data"].as_object() {
        for (k, v) in m {
            if let Some(s) = v.as_str() {
                out.insert(k.clone(), s.to_string());
            }
        }
    }
    out
}

/// Splits parsed ACK records into trusted ones and the keys of untrusted ones.
///
/// The status ConfigMap is writable by every pod of the Gateway (one shared ServiceAccount), so a
/// record is only believed when the API server's own view of the pod backs it up (design
/// amendment "ACK trust model"):
/// - the key names a live, non-terminating pod of this Gateway (informer), and
/// - `podUid` equals that pod's UID (a record of a previous incarnation, or one a neighbour
///   fabricated for this pod name without knowing the UID, is not trusted), and
/// - the record's `listenerHash` equals the `ferrum.io/listener-hash` annotation of the pod
///   template the pod was created from (a pod cannot claim to belong to another generation of
///   the Deployment: stale ReplicaSet pods never count towards the current listener set).
///
/// Untrusted keys are returned so that the caller prunes them.
pub fn trusted(acks: Vec<PodAck>, pods: &[PodInfo]) -> (Vec<PodAck>, Vec<String>) {
    let mut ok = Vec::new();
    let mut untrusted = Vec::new();
    for a in acks {
        let backed = pods.iter().any(|p| {
            p.name == a.pod
                && !p.uid.is_empty()
                && p.uid == a.record.pod_uid
                && p.listener_hash.as_deref() == Some(a.record.listener_hash.as_str())
        });
        if backed {
            ok.push(a);
        } else {
            untrusted.push(a.pod);
        }
    }
    (ok, untrusted)
}

/// Keys to delete from the ConfigMap: unparsable ones and those of pods that no longer exist.
pub fn stale_keys(keys: &[String], bad: &[String], pods: &[PodInfo]) -> Vec<String> {
    let mut out: Vec<String> = bad.to_vec();
    for k in keys {
        if !pods.iter().any(|p| &p.name == k) && !out.contains(k) {
            out.push(k.clone());
        }
    }
    out.sort();
    out
}

pub struct ProgrammedInput<'a> {
    pub cluster_ip: Option<&'a str>,
    pub desired_revision: u64,
    pub listener_hash: &'a str,
    pub replicas: i32,
    pub pods: &'a [PodInfo],
    pub acks: &'a [PodAck],
}

fn ack_for<'a>(pod: &PodInfo, acks: &'a [PodAck]) -> Option<&'a AckRecord> {
    acks.iter()
        .find(|a| a.pod == pod.name && a.record.pod_uid == pod.uid)
        .map(|a| &a.record)
}

/// Gateway-level `Programmed` (design section 9).
pub fn programmed(i: &ProgrammedInput<'_>) -> Condition {
    let mk = |status: bool, reason: &str, message: String| Condition {
        type_: "Programmed".into(),
        status,
        reason: reason.into(),
        message,
    };
    let converged = i
        .pods
        .iter()
        .filter(|p| p.ready)
        .filter(|p| {
            ack_for(p, i.acks).is_some_and(|r| {
                r.result == AckResult::Applied
                    && r.applied_revision == i.desired_revision
                    && r.desired_revision == i.desired_revision
                    && r.listener_hash == i.listener_hash
            })
        })
        .count();
    let Some(_ip) = i.cluster_ip.filter(|s| !s.is_empty() && *s != "None") else {
        return mk(false, "Pending", "waiting for the Service address".into());
    };
    if converged > 0 {
        let n = (i.replicas.max(0) as usize).max(i.pods.len());
        return mk(
            true,
            "Programmed",
            format!(
                "{converged} of {n} replicas at revision {}",
                i.desired_revision
            ),
        );
    }
    if !i.pods.is_empty() {
        let rejected: Vec<&AckRecord> = i
            .pods
            .iter()
            .filter_map(|p| ack_for(p, i.acks))
            .filter(|r| r.result == AckResult::Rejected && r.desired_revision == i.desired_revision)
            .collect();
        if rejected.len() == i.pods.len() {
            let msg = rejected
                .first()
                .map(|r| sanitize_message(&r.message, 256))
                .unwrap_or_default();
            return mk(
                false,
                "Invalid",
                format!("data plane rejected revision {}: {msg}", i.desired_revision),
            );
        }
    }
    mk(
        false,
        "Pending",
        format!(
            "waiting for a ready replica at revision {}",
            i.desired_revision
        ),
    )
}

/// Highest revision any (trusted) pod has reported, so a recreated Secret never goes backwards.
/// Each record is clamped on its own: one claiming more than `ceiling` is ignored without
/// discarding the honest ones.
pub fn max_reported_revision(acks: &[PodAck], ceiling: u64) -> u64 {
    acks.iter()
        .map(|a| a.record.desired_revision.max(a.record.applied_revision))
        .filter(|r| *r <= ceiling)
        .max()
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(uid: &str, desired: u64, applied: u64, result: AckResult, lh: &str) -> AckRecord {
        AckRecord {
            format: FORMAT,
            pod_uid: uid.into(),
            desired_revision: desired,
            applied_revision: applied,
            result,
            digest: "d".into(),
            listener_hash: lh.into(),
            reason: None,
            message: "boom\nsecond line".into(),
            observed_at: "2026-12-04T10:00:00Z".into(),
            ferrum_version: "0.3.0".into(),
        }
    }

    fn pod(n: &str, ready: bool) -> PodInfo {
        PodInfo {
            name: n.into(),
            uid: format!("uid-{n}"),
            listener_hash: Some("lh".into()),
            ready,
        }
    }

    fn ack(n: &str, r: AckRecord) -> PodAck {
        PodAck {
            pod: n.into(),
            record: r,
        }
    }

    fn input<'a>(
        ip: Option<&'a str>,
        pods: &'a [PodInfo],
        acks: &'a [PodAck],
    ) -> ProgrammedInput<'a> {
        ProgrammedInput {
            cluster_ip: ip,
            desired_revision: 3,
            listener_hash: "lh",
            replicas: 2,
            pods,
            acks,
        }
    }

    #[test]
    fn fr16_programmed_true_when_one_ready_pod_converged() {
        let pods = [pod("a", true), pod("b", true)];
        let acks = [
            ack("a", rec("uid-a", 3, 3, AckResult::Applied, "lh")),
            ack("b", rec("uid-b", 3, 2, AckResult::Applied, "lh")),
        ];
        let c = programmed(&input(Some("10.0.0.1"), &pods, &acks));
        assert!(c.status);
        assert_eq!(c.reason, "Programmed");
        assert_eq!(c.message, "1 of 2 replicas at revision 3");
    }

    #[test]
    fn fr16_programmed_requires_ready_matching_uid_and_listener_hash() {
        let acks = [ack("a", rec("uid-a", 3, 3, AckResult::Applied, "lh"))];
        // not ready
        let c = programmed(&input(Some("1.1.1.1"), &[pod("a", false)], &acks));
        assert!(!c.status && c.reason == "Pending");
        // pod recreated with the same name but a new uid: stale record ignored
        let mut p = pod("a", true);
        p.uid = "other".into();
        let c = programmed(&input(Some("1.1.1.1"), &[p], &acks));
        assert!(!c.status && c.reason == "Pending");
        // old process booted with other listeners
        let acks = [ack("a", rec("uid-a", 3, 3, AckResult::Applied, "old"))];
        let c = programmed(&input(Some("1.1.1.1"), &[pod("a", true)], &acks));
        assert!(!c.status && c.reason == "Pending");
    }

    #[test]
    fn fr16_programmed_pending_without_address_or_acks() {
        let c = programmed(&input(None, &[pod("a", true)], &[]));
        assert!(!c.status && c.reason == "Pending");
        let c = programmed(&input(Some("None"), &[], &[]));
        assert!(!c.status && c.reason == "Pending");
        let c = programmed(&input(Some("1.1.1.1"), &[], &[]));
        assert!(!c.status && c.reason == "Pending");
    }

    #[test]
    fn fr16_programmed_invalid_only_when_every_pod_rejected_current_revision() {
        let pods = [pod("a", true), pod("b", true)];
        let rejected = |u: &str| rec(u, 3, 2, AckResult::Rejected, "lh");
        let acks = [ack("a", rejected("uid-a")), ack("b", rejected("uid-b"))];
        let c = programmed(&input(Some("1.1.1.1"), &pods, &acks));
        assert!(!c.status);
        assert_eq!(c.reason, "Invalid");
        assert!(c.message.contains("boomsecond line"), "{}", c.message);
        // one pod has not reported: Pending
        let c = programmed(&input(Some("1.1.1.1"), &pods, &acks[..1]));
        assert_eq!(c.reason, "Pending");
        // rejection of an older revision does not count
        let mut old = rejected("uid-a");
        old.desired_revision = 2;
        let c = programmed(&input(Some("1.1.1.1"), &[pod("a", true)], &[ack("a", old)]));
        assert_eq!(c.reason, "Pending");
    }

    #[test]
    fn fr16_rolling_update_stays_programmed_while_a_converged_pod_serves() {
        let pods = [pod("old", true), pod("new", false)];
        let acks = [ack("old", rec("uid-old", 3, 3, AckResult::Applied, "lh"))];
        assert!(programmed(&input(Some("1.1.1.1"), &pods, &acks)).status);
    }

    #[test]
    fn fr16_stale_ack_keys_are_pruned() {
        let keys = vec!["a".to_string(), "gone".to_string(), "bad".to_string()];
        let stale = stale_keys(&keys, &["bad".to_string()], &[pod("a", true)]);
        assert_eq!(stale, vec!["bad".to_string(), "gone".to_string()]);
    }

    #[test]
    fn fr16_parse_acks_separates_garbage() {
        let mut data = BTreeMap::new();
        data.insert(
            "a".to_string(),
            serde_json::to_string(&rec("u", 1, 1, AckResult::Applied, "x")).unwrap_or_default(),
        );
        data.insert("b".to_string(), "{not json".to_string());
        let mut wrong_format = rec("u", 1, 1, AckResult::Applied, "x");
        wrong_format.format = 99;
        data.insert(
            "c".to_string(),
            serde_json::to_string(&wrong_format).unwrap_or_default(),
        );
        let (ok, bad) = parse_acks(&data);
        assert_eq!(ok.len(), 1);
        assert_eq!(bad, vec!["b".to_string(), "c".to_string()]);
        assert_eq!(max_reported_revision(&ok, 100), 1);
    }

    #[test]
    fn fr16_ack_spoof_foreign_stale_and_wrong_generation_records_are_untrusted() {
        let pods = [pod("a", true), pod("b", true)];
        let acks = vec![
            // honest
            ack("a", rec("uid-a", 3, 3, AckResult::Applied, "lh")),
            // pod "a" writes a record under pod "b"'s key with a guessed uid
            ack("b", rec("uid-guess", 9, 9, AckResult::Applied, "lh")),
            // key of a pod that does not exist (neighbour fabricates an entry)
            ack("ghost", rec("uid-ghost", 9, 9, AckResult::Applied, "lh")),
            // a pod claims a listener hash other than the template it was created from
            ack("c", rec("uid-c", 3, 3, AckResult::Applied, "other")),
        ];
        let mut pods = pods.to_vec();
        pods.push(pod("c", true));
        let (ok, bad) = trusted(acks, &pods);
        assert_eq!(ok.len(), 1);
        assert_eq!(ok[0].pod, "a");
        assert_eq!(
            bad,
            vec!["b".to_string(), "ghost".to_string(), "c".to_string()]
        );
        // a pod without the template annotation (unknown generation) is never trusted
        let mut p = pod("d", true);
        p.listener_hash = None;
        let (ok, bad) = trusted(
            vec![ack("d", rec("uid-d", 1, 1, AckResult::Applied, "lh"))],
            &[p],
        );
        assert!(ok.is_empty());
        assert_eq!(bad, vec!["d".to_string()]);
    }

    #[test]
    fn fr16_ack_spoof_revisions_are_clamped_per_record() {
        let acks = [
            ack("a", rec("uid-a", 5, 5, AckResult::Applied, "lh")),
            ack(
                "b",
                rec("uid-b", u64::MAX, u64::MAX, AckResult::Applied, "lh"),
            ),
        ];
        // the hostile record does not discard the honest one
        assert_eq!(max_reported_revision(&acks, 100), 5);
        assert_eq!(max_reported_revision(&acks[1..], 100), 0);
    }
}
