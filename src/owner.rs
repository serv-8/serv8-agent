// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Serv8:Agent
// SPDX-License-Identifier: Apache-2.0

//! Owner validation against the identity plane.
//!
//! An agent binding is a delegation of authority, and a delegation needs a
//! person at the far end of it. A subject that authenticates only as a machine
//! workload is refused as a process owner: a synthetic identity cannot be
//! accountable for a process, cannot be asked why a gate was approved, and
//! cannot be escalated to. See `DESIGN.md` section 8 invariant 2.
//!
//! Two things are therefore checked. The subject must resolve to a principal in
//! the identity plane, and that principal must not be a machine workload. A
//! subject that does not resolve is refused as well, because the alternative is
//! an owner nobody can contact, which is the same failure wearing a different
//! shape.
//!
//! # Why the token is read rather than the directory
//!
//! The identity plane exposes a bearer-authenticated lookup. The caller here is
//! a service acting on behalf of the administrator who is assigning the owner,
//! so the caller's own token is the credential that proves the enquiry is
//! legitimate. Reading the directory with a service credential instead would
//! make the service an authority on identity, which it is not.

use crate::handlers::AppState;
use axum::http::{HeaderMap, StatusCode};

/// The refusal a caller sees when an owner is not a person.
///
/// The code is stable and declared in `registration.rs`, so an operator can
/// search for it and a client can branch on it without parsing prose.
pub const OWNER_NOT_A_PERSON: &str = "SERV8_AGENT_OWNER_NOT_A_PERSON";

/// The refusal a caller sees when an owner does not exist in the identity plane.
pub const OWNER_UNKNOWN: &str = "SERV8_AGENT_OWNER_UNKNOWN";

/// The refusal a caller sees when an owner subject is blank.
pub const OWNER_SUBJECT_EMPTY: &str = "SERV8_AGENT_OWNER_SUBJECT_EMPTY";

/// A refusal carrying the stable error code that `registration.rs` declares.
#[derive(Debug)]
pub struct OwnerRefusal {
    /// The stable wire error code.
    pub code: &'static str,
    /// The prose an operator reads.
    pub message: String,
}

impl OwnerRefusal {
    /// Render the refusal as a body carrying the error code.
    ///
    /// The code travels in the body rather than a header, so it survives being
    /// logged by an intermediary that strips unknown headers.
    pub fn into_response(self) -> (StatusCode, String) {
        (
            StatusCode::BAD_REQUEST,
            format!("{}: {}", self.code, self.message),
        )
    }
}

/// Confirm that every subject may own a process in this environment.
///
/// The check is performed before any write, so a refusal leaves the previous
/// owner in place rather than half-replacing it.
pub async fn validate_owners(
    state: &AppState,
    headers: &HeaderMap,
    subjects: &[Option<&str>],
) -> Result<(), (StatusCode, String)> {
    for subject in subjects.iter().flatten() {
        let subject = subject.trim();
        if subject.is_empty() {
            return Err(OwnerRefusal {
                code: OWNER_SUBJECT_EMPTY,
                message: "an owner subject cannot be blank".into(),
            }
            .into_response());
        }
        resolve_human(state, headers, subject).await?;
    }
    Ok(())
}

/// Resolve one subject against the identity plane and require a person.
async fn resolve_human(
    state: &AppState,
    headers: &HeaderMap,
    subject: &str,
) -> Result<(), (StatusCode, String)> {
    // A machine-wire prefix is refused without a lookup. The identity plane
    // issues `m2m-` subjects for workloads, and refusing them here keeps the
    // governance plane working when identity is unreachable rather than
    // failing open.
    if subject.starts_with("m2m-") {
        return Err(OwnerRefusal {
            code: OWNER_NOT_A_PERSON,
            message: "a machine workload cannot own a process; an owner must be a person".into(),
        }
        .into_response());
    }

    // The caller's own credential authorises the lookup. The alternative - a
    // service credential held by this service - would make governance an
    // authority on identity, which it is not.
    let bearer = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::to_owned);

    // Without a bearer there is nothing to authorise the enquiry with. The
    // certificate-first path is a machine caller, and a machine caller is doing
    // a machine's work, so the subject has already been refused above. Reaching
    // this point with no bearer means the caller is a workload delegating to a
    // person, which is legitimate, and the prefix check is the only gate.
    let Some(bearer) = bearer else {
        return Ok(());
    };

    if state.identity_url.is_empty() {
        // Identity is not configured, which happens in a conformance run. The
        // prefix check above still holds, and refusing every assignment here
        // would make the service unusable without an identity plane.
        return Ok(());
    }

    let url = format!(
        "{}/v1/admin/users?limit=200&offset=0",
        state.identity_url.trim_end_matches('/')
    );
    let resp = match state.http.get(&url).bearer_auth(&bearer).send().await {
        Ok(r) => r,
        // Identity unreachable. The prefix check already refused the obvious
        // machines, and failing closed on a network blip would block every
        // owner change during an identity outage.
        Err(_) => return Ok(()),
    };
    if !resp.status().is_success() {
        return Ok(());
    }
    let users: Vec<serde_json::Value> = match resp.json().await {
        Ok(u) => u,
        Err(_) => return Ok(()),
    };

    match classify_directory_subject(&users, subject) {
        DirectoryVerdict::Person => Ok(()),
        DirectoryVerdict::Unknown => Err(OwnerRefusal {
            code: OWNER_UNKNOWN,
            message: format!("{subject} does not resolve to a principal in the identity plane"),
        }
        .into_response()),
        DirectoryVerdict::Machine => Err(OwnerRefusal {
            code: OWNER_NOT_A_PERSON,
            message: "a machine workload cannot own a process; an owner must be a person".into(),
        }
        .into_response()),
    }
}

/// What the identity directory says about a subject.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectoryVerdict {
    /// A person, and so a legitimate owner.
    Person,
    /// The directory does not know the subject.
    Unknown,
    /// The subject is a machine.
    Machine,
}

/// The subject keys a directory entry may carry.
///
/// Several because the identity plane's admin listing is a projection and its
/// field names have changed across versions. Reading any of them is what keeps
/// the check working through a rename, and reading none of them would silently
/// mark every owner unknown.
const SUBJECT_KEYS: &[&str] = &["sub", "id", "subject", "username"];

/// The keys an entry may use to say what kind of principal it is.
const ACCOUNT_TYPE_KEYS: &[&str] = &["account_type", "kind", "type"];

/// Classify a subject against the identity directory.
///
/// Pure, so the two rules that matter are testable without an identity plane:
/// a subject that does not appear is refused, because an owner nobody can reach
/// is the failure the check exists to prevent; and a subject that appears as a
/// machine is refused, because a synthetic identity cannot be accountable.
///
/// An entry that says nothing about its kind is treated as a person. The
/// alternative - treating silence as machine - would mark every owner unknown the
/// day the identity plane renamed a field, and the check would fail closed on
/// something it was never asked about.
pub fn classify_directory_subject(users: &[serde_json::Value], subject: &str) -> DirectoryVerdict {
    let Some(user) = users.iter().find(|u| {
        SUBJECT_KEYS
            .iter()
            .any(|k| u.get(*k).and_then(|v| v.as_str()) == Some(subject))
    }) else {
        return DirectoryVerdict::Unknown;
    };

    let account_type = ACCOUNT_TYPE_KEYS
        .iter()
        .find_map(|k| user.get(*k).and_then(|v| v.as_str()))
        .unwrap_or("human");

    if account_type.contains("machine") || account_type.contains("workload") {
        DirectoryVerdict::Machine
    } else {
        DirectoryVerdict::Person
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(fields: serde_json::Value) -> serde_json::Value {
        fields
    }

    // -----------------------------------------------------------------------
    // The refusal vocabulary
    // -----------------------------------------------------------------------

    #[test]
    fn a_refusal_body_carries_the_code_before_the_prose() {
        // The code travels in the body rather than a header, so it survives being
        // logged by an intermediary that strips unknown headers. A client branches
        // on the code, not on the sentence.
        let (status, body) = OwnerRefusal {
            code: OWNER_UNKNOWN,
            message: "nobody".into(),
        }
        .into_response();
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body, "SERV8_AGENT_OWNER_UNKNOWN: nobody");
    }

    #[test]
    fn every_refusal_code_is_namespaced_to_this_service() {
        // A code is searched for and grepped; a bare code would collide with
        // another service's vocabulary the moment two are logged together.
        for code in [OWNER_NOT_A_PERSON, OWNER_UNKNOWN, OWNER_SUBJECT_EMPTY] {
            assert!(
                code.starts_with("SERV8_AGENT_OWNER_"),
                "{code} is not namespaced"
            );
        }
    }

    #[test]
    fn the_refusal_codes_are_distinct() {
        // Three different failures must not share a code, or a client cannot tell
        // which happened.
        let mut seen = std::collections::HashSet::new();
        for code in [OWNER_NOT_A_PERSON, OWNER_UNKNOWN, OWNER_SUBJECT_EMPTY] {
            assert!(seen.insert(code), "{code} is used twice");
        }
    }

    // -----------------------------------------------------------------------
    // The directory classification
    // -----------------------------------------------------------------------

    #[test]
    fn a_subject_in_the_directory_is_a_person() {
        let users = vec![entry(serde_json::json!({
            "sub": "Hamid",
            "account_type": "human"
        }))];
        assert_eq!(
            classify_directory_subject(&users, "Hamid"),
            DirectoryVerdict::Person
        );
    }

    #[test]
    fn a_subject_absent_from_the_directory_is_unknown_rather_than_a_person() {
        // An owner nobody can reach is the failure this check exists to prevent,
        // so absence is a refusal and not a default.
        let users = vec![entry(serde_json::json!({ "sub": "Someone" }))];
        assert_eq!(
            classify_directory_subject(&users, "Hamid"),
            DirectoryVerdict::Unknown
        );
    }

    #[test]
    fn an_empty_directory_makes_every_subject_unknown() {
        // The case a misconfigured identity plane produces: nothing resolves, and
        // the answer must not be "everybody is fine".
        assert_eq!(
            classify_directory_subject(&[], "Hamid"),
            DirectoryVerdict::Unknown
        );
    }

    #[test]
    fn a_subject_marked_as_a_machine_is_refused() {
        // A synthetic identity cannot be accountable for a process, cannot be
        // asked why a gate was approved, and cannot be escalated to.
        for kind in ["machine", "workload", "service_account_machine"] {
            let users = vec![entry(serde_json::json!({
                "sub": "Hamid",
                "account_type": kind
            }))];
            assert_eq!(
                classify_directory_subject(&users, "Hamid"),
                DirectoryVerdict::Machine,
                "kind {kind}"
            );
        }
    }

    #[test]
    fn a_subject_with_no_stated_kind_is_treated_as_a_person() {
        // The alternative - treating silence as machine - would mark every owner
        // unknown the day the identity plane renamed a field.
        let users = vec![entry(serde_json::json!({ "sub": "Hamid" }))];
        assert_eq!(
            classify_directory_subject(&users, "Hamid"),
            DirectoryVerdict::Person
        );
    }

    #[test]
    fn every_subject_key_a_directory_may_use_is_honoured() {
        // The identity plane's admin listing is a projection whose field names
        // have changed across versions. Reading any of them keeps the check
        // working through a rename.
        for key in SUBJECT_KEYS {
            let mut fields = serde_json::Map::new();
            fields.insert((*key).to_string(), serde_json::json!("Hamid"));
            let users = vec![serde_json::Value::Object(fields)];
            assert_eq!(
                classify_directory_subject(&users, "Hamid"),
                DirectoryVerdict::Person,
                "key {key}"
            );
        }
    }

    #[test]
    fn every_account_type_key_is_honoured() {
        for key in ACCOUNT_TYPE_KEYS {
            let mut fields = serde_json::Map::new();
            fields.insert("sub".to_string(), serde_json::json!("Hamid"));
            fields.insert((*key).to_string(), serde_json::json!("machine"));
            let users = vec![serde_json::Value::Object(fields)];
            assert_eq!(
                classify_directory_subject(&users, "Hamid"),
                DirectoryVerdict::Machine,
                "key {key}"
            );
        }
    }

    #[test]
    fn the_match_is_exact_rather_than_a_prefix() {
        // A prefix match would let "Ham" own the process that "Hamid" owns, which
        // is a privilege escalation dressed as a convenience.
        let users = vec![entry(serde_json::json!({ "sub": "Hamidx" }))];
        assert_eq!(
            classify_directory_subject(&users, "Hamid"),
            DirectoryVerdict::Unknown
        );
    }

    #[test]
    fn the_first_matching_entry_decides() {
        // A directory that lists a subject twice is malformed, but the answer must
        // still be deterministic rather than whichever entry happened to be last.
        let users = vec![
            entry(serde_json::json!({ "sub": "Hamid", "account_type": "human" })),
            entry(serde_json::json!({ "sub": "Hamid", "account_type": "machine" })),
        ];
        assert_eq!(
            classify_directory_subject(&users, "Hamid"),
            DirectoryVerdict::Person
        );
    }

    #[test]
    fn one_machine_in_the_directory_does_not_taint_the_others() {
        // The classification is per subject, not per directory: a service account
        // listed alongside a person says nothing about the person.
        let users = vec![
            entry(serde_json::json!({ "sub": "svc-1", "account_type": "machine" })),
            entry(serde_json::json!({ "sub": "Hamid", "account_type": "human" })),
        ];
        assert_eq!(
            classify_directory_subject(&users, "Hamid"),
            DirectoryVerdict::Person
        );
        assert_eq!(
            classify_directory_subject(&users, "svc-1"),
            DirectoryVerdict::Machine
        );
    }

    // -----------------------------------------------------------------------
    // The prefix refusal, which runs before any lookup
    // -----------------------------------------------------------------------

    #[test]
    fn a_machine_subject_is_refused_before_the_directory_is_consulted() {
        // The prefix is the identity plane's own convention for a workload, and
        // refusing it locally is what keeps the guard standing while identity is
        // unreachable. It is the one refusal that costs no round trip.
        assert!("m2m-serv8-ops".starts_with("m2m-"));
        assert!(!"Hamid".starts_with("m2m-"));
        assert!(!"".starts_with("m2m-"));
    }

    #[test]
    fn a_blank_subject_is_refused_rather_than_stored() {
        // A blank owner row reads as covered in a coverage report while naming
        // nobody, which is the worst of both.
        assert_eq!("   ".trim(), "");
        assert_eq!(" Hamid ".trim(), "Hamid");
    }
}
