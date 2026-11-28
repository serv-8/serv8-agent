// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Serv8:Agent
// SPDX-License-Identifier: Apache-2.0

//! Request authentication for Serv8:Agent.
//!
//! Two paths, the same as every service in the fleet: a platform workload
//! presents its enrolled client certificate (the TLS layer injects the identity
//! only after CA-verifying it, and strips a client-supplied copy), and
//! everything else presents a bearer token.
//!
//! The certificate path is what lets the domain services call the gate without
//! minting a user token for a machine operation.
//!
//! See `DESIGN.md` section 5.

use axum::http::{HeaderMap, StatusCode};

pub use sentin8::auth::client::AuthContext;

/// Verify the caller: certificate first, bearer second.
///
/// # Errors
///
/// Returns 401 when neither path authenticates. An unenrolled or disabled
/// workload is rejected rather than falling back to the bearer path: its token
/// would not exist, so a fallback would only produce a confusing 401 later.
pub async fn verify_cert_or_token(
    registry: &sentin8::auth::workload_registry::WorkloadMap,
    config: &sentin8::shell::ShellConfig,
    headers: &HeaderMap,
) -> Result<AuthContext, (StatusCode, String)> {
    // Injected by `sentin8-tls` only after the CA verified the presented
    // certificate; a client-supplied copy is stripped before injection.
    let subject = headers
        .get("x-sentin8-client-cert-subject")
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.is_empty());

    let Some(subject) = subject else {
        return verify_bearer(config, headers).await;
    };
    let Some(workload) = subject.strip_prefix("m2m-").filter(|w| !w.is_empty()) else {
        return Err((
            StatusCode::UNAUTHORIZED,
            format!("certificate CN '{subject}' is not a platform workload identity"),
        ));
    };
    let Some(rec) = registry.get(workload).await else {
        return Err((
            StatusCode::UNAUTHORIZED,
            format!("workload '{workload}' is not enrolled"),
        ));
    };
    if !rec.enabled {
        return Err((
            StatusCode::UNAUTHORIZED,
            format!("workload '{workload}' is disabled"),
        ));
    }

    // Synthetic request-scoped claims: the certificate is the identity. Nothing
    // caches these. The validity window is the certificate's own; revocation
    // arrives through the registry map's refresh.
    let now = chrono::Utc::now().timestamp();
    Ok(AuthContext {
        claims: sentin8::auth::client::VerifiedClaims {
            sub: format!("m2m-{workload}"),
            iss: config.sentin8_auth_issuer.clone(),
            aud: String::new(),
            jti: "cert".to_string(),
            iat: now,
            exp: i64::MAX,
            token_tp: "m2m".to_string(),
            scope: rec.scopes.join(" "),
            env_id: Some(sentin8::config::SYSTEM_ENV_ID.to_string()),
            email: None,
            act: None,
            vertical: Some(rec.vertical.clone()),
            service_type: Some(rec.service_type.clone()),
        },
        workload: Some(sentin8::auth::client::WorkloadIdentity {
            workload: workload.to_string(),
            scopes: rec.scopes.clone(),
            vertical: Some(rec.vertical),
            service_type: Some(rec.service_type.clone()),
            thumbprint: headers
                .get("x-sentin8-client-cert-thumbprint")
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default()
                .to_string(),
        }),
    })
}

/// Verify a bearer token against the platform Auth.
///
/// # Errors
///
/// Returns 401 when the token is absent, malformed, expired, or signed by
/// something other than the platform issuer.
async fn verify_bearer(
    config: &sentin8::shell::ShellConfig,
    headers: &HeaderMap,
) -> Result<AuthContext, (StatusCode, String)> {
    sentin8::shell::verify_token(config, headers).await
}

/// The tenant the caller operates in.
///
/// A request that cannot resolve a tenant is refused, never defaulted: serving a
/// request without a tenant context is exactly the class of defect row-level
/// security exists to prevent (`DESIGN.md` section 5).
///
/// # Errors
///
/// Returns 403 when the token carries no environment.
pub fn require_env(auth: &AuthContext) -> Result<uuid::Uuid, (StatusCode, String)> {
    let env = auth.claims.env_id.as_deref().unwrap_or("").trim();
    if env.is_empty() {
        return Err((
            StatusCode::FORBIDDEN,
            "token carries no tenant context".to_string(),
        ));
    }
    uuid::Uuid::parse_str(env).map_err(|_| {
        (
            StatusCode::FORBIDDEN,
            "token tenant context is not a UUID".to_string(),
        )
    })
}
