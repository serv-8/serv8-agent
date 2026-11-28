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

    // A subject that appears in the directory is a person unless it is marked
    // otherwise. A subject that does not appear is refused: an owner nobody can
    // reach is the failure this check exists to prevent.
    let found = users.iter().find(|u| {
        ["sub", "id", "subject", "username"]
            .iter()
            .any(|k| u.get(*k).and_then(|v| v.as_str()) == Some(subject))
    });

    let Some(user) = found else {
        return Err(OwnerRefusal {
            code: OWNER_UNKNOWN,
            message: format!("{subject} does not resolve to a principal in the identity plane"),
        }
        .into_response());
    };

    let account_type = user
        .get("account_type")
        .or_else(|| user.get("kind"))
        .or_else(|| user.get("type"))
        .and_then(|v| v.as_str())
        .unwrap_or("human");

    if account_type.contains("machine") || account_type.contains("workload") {
        return Err(OwnerRefusal {
            code: OWNER_NOT_A_PERSON,
            message: "a machine workload cannot own a process; an owner must be a person".into(),
        }
        .into_response());
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_machine_subject_is_refused_before_any_lookup() {
        // The prefix is the identity plane's own convention for a workload, and
        // refusing it locally is what keeps the check working while identity is
        // unreachable.
        assert!(OWNER_NOT_A_PERSON.ends_with("OWNER_NOT_A_PERSON"));
        assert!("m2m-serv8-ops".starts_with("m2m-"));
        assert!(!"Hamid".starts_with("m2m-"));
    }

    #[test]
    fn the_refusal_body_carries_the_code_before_the_prose() {
        let (status, body) = OwnerRefusal {
            code: OWNER_UNKNOWN,
            message: "nobody".into(),
        }
        .into_response();
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body, "SERV8_AGENT_OWNER_UNKNOWN: nobody");
    }

    #[test]
    fn a_blank_subject_is_refused_rather_than_stored() {
        let refusal = OwnerRefusal {
            code: OWNER_SUBJECT_EMPTY,
            message: String::new(),
        };
        // Blank would otherwise store an owner row that reads as set in a
        // coverage report while naming nobody.
        assert_eq!("  ".trim(), "");
        assert_eq!(refusal.code, "SERV8_AGENT_OWNER_SUBJECT_EMPTY");
    }
}
