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

/// The header a service caller uses to name the tenant it is acting for.
///
/// The platform tenancy contract: `x-sentin8-env-id` is replaced by the TLS
/// context middleware from the Host mapping (the platform-plane host maps to
/// the SYSTEM env), so a caller on a tenant's behalf must name the tenant
/// explicitly on this header - the same one func, storage, cron and the CLI
/// lane read. The TLS middleware never strips it.
pub const TARGET_ENV_HEADER: &str = "x-sentin8-target-env-id";

/// The tenant the caller operates in, preferring an explicit tenant on the
/// platform tenancy contract.
///
/// Three sources, in order:
///
/// 1. `x-sentin8-target-env-id` - a service caller naming the tenant it is
///    acting for. Tenancy travels per request while OWNERSHIP stays per
///    identity (`sentin8-bus/DESIGN.md` section 4.3).
/// 2. `x-sentin8-env-id` - the TLS-injected environment. It is derived from the
///    Host mapping; for a tenant host it is the tenant, for a platform host it
///    is the SYSTEM env.
/// 3. The token's `env_id` - the environment the session was minted in (a
///    staff sign-in carries the staff env).
///
/// The tenant is DATA on the request, never derived from a hostname
/// (`AGENTS.md`: "Services read these headers - never do their own
/// hostname-based tenant resolution").
///
/// # Errors
///
/// Returns 403 when none of the sources yields a UUID environment.
pub fn require_request_env(
    headers: &HeaderMap,
    auth: &AuthContext,
) -> Result<uuid::Uuid, (StatusCode, String)> {
    // The platform tenancy contract first: a malformed target is a 400 naming
    // the field, never a silent fallback to another tenant.
    if let Some(raw) = headers
        .get(TARGET_ENV_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return uuid::Uuid::parse_str(raw).map_err(|e| {
            (
                StatusCode::BAD_REQUEST,
                format!("invalid target_env_id: {e}"),
            )
        });
    }
    if let Some(env) = headers
        .get("x-sentin8-env-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|s| uuid::Uuid::parse_str(s).ok())
    {
        return Ok(env);
    }
    require_env(auth)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::{HeaderMap, HeaderValue, StatusCode};

    /// A header map carrying an injected certificate subject.
    ///
    /// The TLS layer injects this only after CA-verifying the presented
    /// certificate and strips any client-supplied copy, so in a test the header
    /// stands in for that verification having happened.
    fn cert(subject: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-sentin8-client-cert-subject",
            HeaderValue::from_str(subject).expect("a header value"),
        );
        headers
    }

    /// A header map carrying a bearer token nobody can verify.
    fn bearer(token: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {token}")).expect("a header value"),
        );
        headers
    }

    /// A registry that holds nothing.
    ///
    /// The certificate path looks the workload up in this map, so an empty map is
    /// the unenrolled case - which is the one that must fail closed.
    fn empty_registry() -> sentin8::auth::workload_registry::WorkloadMap {
        sentin8::auth::workload_registry::WorkloadMap::boot_load_empty("test")
    }

    /// Install the post-quantum provider once per process.
    ///
    /// Building an auth client constructs a `reqwest` client, which panics
    /// without a provider installed. The shell's boot does this for a real
    /// process; a fixture has to do it for itself, before the config is built.
    fn install_provider() {
        use std::sync::Once;
        static ONCE: Once = Once::new();
        ONCE.call_once(|| {
            let _ = sentin8::tls::crypto::sentin8_pq_provider().install_default();
        });
    }

    /// A shell config naming an issuer nobody can reach.
    ///
    /// Verification fails rather than hanging, which is what makes the bearer
    /// assertions deterministic and fast.
    fn config() -> sentin8::shell::ShellConfig {
        install_provider();
        sentin8::shell::ShellConfig {
            service_type: "test",
            port: 0,
            database_url: "postgres://nobody@127.0.0.1:1/none".to_string(),
            sentin8_auth_issuer: "https://auth.invalid".to_string(),
            sentin8_bus_url: "https://bus.invalid".to_string(),
            sentin8_auth_client: sentin8::auth::client::Client::new(
                sentin8::auth::client::ClientOptions {
                    base_url: "https://auth.invalid".to_string(),
                    ..Default::default()
                },
            ),
            valkey_url: String::new(),
        }
    }

    // -----------------------------------------------------------------------
    // The certificate path
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn a_certificate_subject_that_is_not_a_workload_identity_is_refused() {
        // The certificate CN must carry the `m2m-` prefix the platform enrols
        // workloads under. A bare CN is a certificate this service did not issue
        // a workload to, and accepting it would let any CA-signed certificate act
        // as a service account.
        let refusal = verify_cert_or_token(&empty_registry(), &config(), &cert("Hamid"))
            .await
            .unwrap_err();
        assert_eq!(refusal.0, StatusCode::UNAUTHORIZED);
        assert!(
            refusal.1.contains("not a platform workload identity"),
            "{}",
            refusal.1
        );
    }

    #[tokio::test]
    async fn a_certificate_subject_with_an_empty_workload_is_refused() {
        // `m2m-` with nothing after it names no workload. It would otherwise look
        // up the empty string, which is a lookup nobody intended.
        let refusal = verify_cert_or_token(&empty_registry(), &config(), &cert("m2m-"))
            .await
            .unwrap_err();
        assert_eq!(refusal.0, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn an_unenrolled_workload_is_refused_rather_than_falling_back() {
        // The comment in the handler is explicit: an unenrolled workload is
        // rejected rather than falling back to the bearer path, because its token
        // would not exist and a fallback would only produce a confusing 401 later.
        let refusal = verify_cert_or_token(&empty_registry(), &config(), &cert("m2m-serv8-ops"))
            .await
            .unwrap_err();
        assert_eq!(refusal.0, StatusCode::UNAUTHORIZED);
        assert!(refusal.1.contains("not enrolled"), "{}", refusal.1);
    }

    #[tokio::test]
    async fn an_empty_certificate_header_falls_through_to_the_bearer_path() {
        // The TLS layer sets the header only when it verified a certificate. An
        // empty value is the same as no certificate, and the request must then be
        // judged as a bearer request - which, with no token, is a 401.
        let refusal = verify_cert_or_token(&empty_registry(), &config(), &cert(""))
            .await
            .unwrap_err();
        assert_eq!(refusal.0, StatusCode::UNAUTHORIZED);
    }

    // -----------------------------------------------------------------------
    // The bearer path
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn a_request_with_no_credential_at_all_is_refused() {
        // The floor: neither a certificate nor a token. This is the assertion the
        // whole suite rests on.
        let refusal = verify_cert_or_token(&empty_registry(), &config(), &HeaderMap::new())
            .await
            .unwrap_err();
        assert_eq!(refusal.0, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn a_token_the_issuer_cannot_vouch_for_is_refused() {
        // Signature verification is the identity plane's job, and an issuer that
        // cannot be reached is not an issuer that said yes.
        let refusal = verify_cert_or_token(&empty_registry(), &config(), &bearer("not-a-jwt"))
            .await
            .unwrap_err();
        assert_eq!(refusal.0, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn a_certificate_header_takes_precedence_over_a_bearer_token() {
        // The certificate is the stronger identity and the one a machine presents.
        // If the certificate path fails, the request fails - it must not quietly
        // succeed on the token, because the caller asked to be identified by the
        // certificate.
        let mut headers = cert("m2m-not-enrolled");
        headers.insert(
            axum::http::header::AUTHORIZATION,
            HeaderValue::from_static("Bearer whatever"),
        );
        let refusal = verify_cert_or_token(&empty_registry(), &config(), &headers)
            .await
            .unwrap_err();
        assert_eq!(refusal.0, StatusCode::UNAUTHORIZED);
        assert!(refusal.1.contains("not enrolled"), "{}", refusal.1);
    }

    // -----------------------------------------------------------------------
    // The tenant requirement
    // -----------------------------------------------------------------------

    /// A minimal authenticated context, so `require_env` can be exercised alone.
    fn context(env_id: Option<&str>) -> AuthContext {
        AuthContext {
            claims: sentin8::auth::client::VerifiedClaims {
                sub: "someone".to_string(),
                iss: "https://auth.invalid".to_string(),
                aud: String::new(),
                jti: "j".to_string(),
                iat: 0,
                exp: i64::MAX,
                token_tp: "user".to_string(),
                scope: String::new(),
                env_id: env_id.map(str::to_string),
                email: None,
                act: None,
                vertical: None,
                service_type: None,
            },
            workload: None,
        }
    }

    #[test]
    fn a_token_carrying_an_environment_resolves_to_it() {
        // The happy path: the tenant comes from the token and nothing else.
        let env = require_env(&context(Some("0b7c1e8e-0000-4000-8000-000000000001")))
            .expect("a valid tenant resolves");
        assert_eq!(env.to_string(), "0b7c1e8e-0000-4000-8000-000000000001");
    }

    #[test]
    fn a_token_carrying_no_environment_is_refused_rather_than_defaulted() {
        // Serving a request without a tenant context is exactly the class of defect
        // row-level security exists to prevent, so there is no default.
        let refusal = require_env(&context(None)).unwrap_err();
        assert_eq!(refusal.0, StatusCode::FORBIDDEN);
        assert!(refusal.1.contains("no tenant"), "{}", refusal.1);
    }

    #[test]
    fn a_blank_environment_is_refused() {
        // A blank value is not a tenant, and treating it as one would bind the
        // policies to an environment that does not exist.
        let refusal = require_env(&context(Some("   "))).unwrap_err();
        assert_eq!(refusal.0, StatusCode::FORBIDDEN);
    }

    #[test]
    fn an_environment_that_is_not_a_uuid_is_refused() {
        // The policies key on a UUID; a malformed value reaching them would either
        // error inside SQL or, worse, compare equal to nothing and pass.
        let refusal = require_env(&context(Some("production"))).unwrap_err();
        assert_eq!(refusal.0, StatusCode::FORBIDDEN);
        assert!(refusal.1.contains("not a UUID"), "{}", refusal.1);
    }

    #[test]
    fn the_tenant_refusal_never_leaks_whether_the_environment_exists() {
        // Both refusals are 403 with a generic message, so an unauthenticated
        // probe cannot enumerate environments by reading the difference.
        for env in [None, Some(""), Some("not-a-uuid")] {
            assert_eq!(
                require_env(&context(env)).unwrap_err().0,
                StatusCode::FORBIDDEN
            );
        }
    }
}
