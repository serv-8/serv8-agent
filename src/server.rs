// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Serv8:Agent
// SPDX-License-Identifier: Apache-2.0

//! Axum state construction and the router.
//!
//! The shell owns the pool, the TLS posture, the middleware stack, the outbox
//! relay and the audit pusher. This module adds the governance state: the
//! configuration, the workload registry used by the certificate path, the Shield
//! engine, and the process-local binding cache.
//!
//! See `DESIGN.md` section 2 and section 7.

use std::collections::HashMap;
use std::sync::Arc;

use axum::routing::{get, post, put};
use uuid::Uuid;

use serv8::agent::contracts::BindingResolution;

use crate::handlers::{self, AppState};

/// A resolved binding plus the instant it entered the cache.
#[derive(Debug, Clone)]
struct CachedBinding {
    /// The binding as the caller receives it.
    binding: BindingResolution,
    /// When it was cached, for the TTL comparison.
    inserted_at: std::time::Instant,
}

/// The process-local binding cache.
///
/// A demotion must take effect quickly, so an entry expires after the declared
/// TTL and, in the normal case, is removed the moment the change is published.
/// The TTL is the backstop for a missed event, not the primary mechanism
/// (`DESIGN.md` section 6, "Cache staleness after promotion").
#[derive(Debug, Default)]
pub struct BindingCache {
    inner: std::sync::RwLock<HashMap<(Uuid, String), CachedBinding>>,
}

impl BindingCache {
    /// An empty cache.
    pub fn new() -> Self {
        Self::default()
    }

    /// Read a fresh entry, or `None` when absent, expired, or caching is off.
    pub fn get(&self, env_id: Uuid, agent: &str, ttl_secs: u64) -> Option<BindingResolution> {
        if ttl_secs == 0 {
            return None;
        }
        let guard = self.inner.read().ok()?;
        let entry = guard.get(&(env_id, agent.to_string()))?;
        if entry.inserted_at.elapsed().as_secs() >= ttl_secs {
            return None;
        }
        Some(entry.binding.clone())
    }

    /// Store an entry with the given lifetime.
    pub fn insert(&self, env_id: Uuid, agent: &str, binding: BindingResolution, ttl_secs: u64) {
        if ttl_secs == 0 {
            return;
        }
        let Ok(mut guard) = self.inner.write() else {
            return;
        };
        // Drop expired entries on write so a retired agent does not accumulate.
        guard.retain(|_, v| v.inserted_at.elapsed().as_secs() < ttl_secs);
        guard.insert(
            (env_id, agent.to_string()),
            CachedBinding {
                binding,
                inserted_at: std::time::Instant::now(),
            },
        );
    }

    /// Drop one entry. Called on every recorded binding change.
    pub fn invalidate(&self, env_id: Uuid, agent: &str) {
        if let Ok(mut guard) = self.inner.write() {
            guard.remove(&(env_id, agent.to_string()));
        }
    }

    /// The number of live entries, for the health surface.
    pub fn len(&self) -> usize {
        self.inner.read().map(|g| g.len()).unwrap_or(0)
    }

    /// Whether the cache is empty.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Build the service state inside the shell's `with_state` closure.
///
/// # Errors
///
/// A failure here is fatal on purpose: a governance service that started without
/// a Shield engine would answer every gate evaluation with a verdict it could
/// not justify.
pub async fn build_state(core: sentin8::shell::ServiceCore) -> anyhow::Result<AppState> {
    let config = crate::config::AgentConfig::from_env();

    // The certificate-first path needs the workload map. A Valkey outage at boot
    // degrades rather than stops the service: the bearer path keeps serving and
    // certificate-workload calls fail closed until the next boot.
    let workload_registry =
        match sentin8::auth::workload_registry::WorkloadMap::boot_load("serv8:agent").await {
            Ok(map) => map,
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "serv8-agent: workload registry unavailable at boot - certificate-workload \
                     calls fail closed until the next boot"
                );
                sentin8::auth::workload_registry::WorkloadMap::boot_load_empty("serv8:agent")
            }
        };

    // Event-driven env-init: subscribe to `sentin8:sys:env:created` and seed
    // the new environment's governance vocabulary (FitSM processes + risk
    // classes). Spawned AFTER the state is assembled so a Bus outage at boot
    // degrades to delayed seeding (the consumer group retains the event)
    // rather than a failed startup - the migration's back-fill loop cannot
    // reach an environment that has no rows yet, which left every newly
    // created environment unseeded.
    crate::event_consumer::spawn(
        core.pool.clone(),
        core.config.sentin8_bus_url.clone(),
        core.config.sentin8_auth_issuer.clone(),
    );

    Ok(AppState {
        config: Arc::new(config),
        pool: core.pool.clone(),
        shell_config: core.config.clone(),
        workload_registry,
        policy: core.admin.policy.clone(),
        admin: core.admin.clone(),
        binding_cache: Arc::new(BindingCache::new()),
        identity_url: core.config.sentin8_auth_issuer.clone(),
        http: reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(5))
            .build()
            .map_err(|e| anyhow::anyhow!("identity client: {e}"))?,
    })
}

/// Add this service's routes onto the shell-provided router.
///
/// The policy-admin routes use the shared handlers, generic over this service's
/// state, so the admin surface and the request path evaluate the same engine
/// instance the shell booted.
pub fn routes(router: axum::Router<AppState>) -> axum::Router<AppState> {
    use sentin8::shield::admin as adm;

    router
        .route("/v1/health", get(handlers::health))
        .route(
            "/v1/internal/status",
            get(crate::status::operational_status),
        )
        .route("/v1/admin/ui/{page}", get(crate::admin::render_page))
        .route("/v1/admin/{resource}", get(crate::admin::render_rows))
        .route(
            "/v1/processes",
            get(handlers::list_processes).post(handlers::create_process),
        )
        .route("/v1/processes/{id}/owner", put(handlers::set_owner))
        .route("/v1/owners", get(handlers::list_owners))
        .route(
            "/v1/validate/binding",
            post(crate::validate::validate_binding),
        )
        .route(
            "/v1/audit/correlation/{correlation_id}",
            get(crate::notify::correlation_trail),
        )
        .route("/v1/owners/coverage", get(crate::notify::owner_coverage))
        .route(
            "/v1/owners/coverage/fan-out",
            post(crate::notify::coverage_fan_out),
        )
        .route("/v1/gate/parked", get(crate::notify::list_parked))
        .route(
            "/v1/gate/parked/summary",
            get(crate::notify::parked_summary),
        )
        .route(
            "/v1/internal/owner-validity",
            post(crate::notify::check_owner_validity),
        )
        .route(
            "/v1/bindings",
            get(handlers::list_bindings).post(handlers::create_binding),
        )
        .route("/v1/bindings/resolve", get(handlers::resolve_binding))
        .route("/v1/bindings/{id}/promote", post(handlers::promote_binding))
        .route("/v1/bindings/{id}/demote", post(handlers::demote_binding))
        .route("/v1/bindings/{id}/suspend", post(handlers::suspend_binding))
        .route("/v1/gate/evaluate", post(handlers::evaluate_gate))
        .route("/v1/gate/decisions", get(handlers::list_gate_decisions))
        .route("/v1/gate/decisions/{id}/claim", post(handlers::claim_gate))
        .route(
            "/v1/gate/decisions/{id}/delegate",
            post(handlers::delegate_gate),
        )
        .route(
            "/v1/gate/decisions/{id}/suspend",
            post(handlers::suspend_gate),
        )
        .route(
            "/v1/gate/decisions/{id}/decide",
            post(handlers::decide_gate),
        )
        // Sentin8:Policy admin API (shared implementation).
        .route(
            "/v1/admin/policy-sets",
            get(adm::list_policy_sets::<AppState>),
        )
        .route(
            "/v1/admin/policy-sets/{name}",
            get(adm::get_policy_set::<AppState>)
                .put(adm::put_policy_set::<AppState>)
                .delete(adm::delete_policy_set::<AppState>),
        )
        .route(
            "/v1/admin/policy-sets/{name}/test",
            post(adm::test_policy_set::<AppState>),
        )
        .route(
            "/v1/admin/policy-sets/enforce",
            post(adm::admin_enforce_policy_set::<AppState>),
        )
        .route(
            "/v1/admin/policy-sets/shadow",
            post(adm::admin_shadow_policy_set::<AppState>),
        )
        .route(
            "/v1/admin/policy-sets/disable",
            post(adm::admin_disable_policy_set::<AppState>),
        )
        .route(
            "/v1/admin/relations",
            get(adm::list_relations::<AppState>)
                .put(adm::put_relation::<AppState>)
                .delete(adm::delete_relation::<AppState>),
        )
        .route(
            "/v1/admin/relations/check",
            get(adm::check_relation::<AppState>),
        )
        .route(
            "/v1/admin/attributes",
            get(adm::list_attributes::<AppState>)
                .put(adm::put_attribute::<AppState>)
                .delete(adm::delete_attribute::<AppState>),
        )
}
