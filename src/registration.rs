// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Serv8:Agent
// SPDX-License-Identifier: Apache-2.0

//! Service self-registration data for Serv8:Agent.
//!
//! Output via `--print-registration`. `sentin8-cli vertical enroll` runs the
//! binary with this flag and provisions the platform and vertical rows from the
//! emitted JSON. Nothing about serv8 is compiled into the platform.
//!
//! See `registry.md` and `DESIGN.md` section 4.

use sentin8::registration::{
    AdminScope, EventTriggerDecl, M2mGrant, PgRole, PolicySetDecl, Registration, SqlMigration,
};

/// The pages Sentin8:Dash renders for this service.
///
/// Declared rather than discovered: Dash builds its sidebar from this list,
/// so a page that is not here is unreachable no matter what the renderer knows
/// about. The icons are Material Icons code points.
const ADMIN_PAGES: &[sentin8::registration::AdminUiPage] = &[
    sentin8::registration::AdminUiPage {
        route: "processes",
        label: "Processes",
        ui_endpoint: "/v1/admin/ui/processes",
        data_endpoint: "/v1/admin/processes",
        icon: "0xe7ef",
    },
    sentin8::registration::AdminUiPage {
        route: "owners",
        label: "Owners",
        ui_endpoint: "/v1/admin/ui/owners",
        data_endpoint: "/v1/admin/owners",
        icon: "0xe7ef",
    },
    sentin8::registration::AdminUiPage {
        route: "bindings",
        label: "Agent bindings",
        ui_endpoint: "/v1/admin/ui/bindings",
        data_endpoint: "/v1/admin/bindings",
        icon: "0xe7ef",
    },
    sentin8::registration::AdminUiPage {
        route: "gates",
        label: "Gate ledger",
        ui_endpoint: "/v1/admin/ui/gates",
        data_endpoint: "/v1/admin/gates",
        icon: "0xe7ef",
    },
];

const SQL_1_INIT: &str = include_str!("../sql/init.sql");

const PG_ROLES: &[PgRole] = &[PgRole {
    scope: "serv8:agent:read,serv8:agent:write",
    role: "serv8_agent_service",
    bypass_rls: false,
    // Grants live in the serv8 vertical database only (database-per-vertical,
    // schema-per-service). Every inter-service read goes through a public API or
    // an event, so this list stays empty.
    database: "serv8",
    cross_schema_grants: &[],
}];

const ADMIN_SCOPES: &[AdminScope] = &[
    AdminScope::Tuple("serv8:agent:admin", "serv8:agent:process:read"),
    AdminScope::Tuple("serv8:agent:admin", "serv8:agent:process:write"),
    AdminScope::Tuple("serv8:agent:admin", "serv8:agent:owner:read"),
    AdminScope::Tuple("serv8:agent:admin", "serv8:agent:owner:write"),
    AdminScope::Tuple("serv8:agent:admin", "serv8:agent:binding:read"),
    AdminScope::Tuple("serv8:agent:admin", "serv8:agent:binding:write"),
    // The owner-only transitions. These are granted to the process-owner role,
    // not the admin role, because only the accountable person may move an
    // agent's autonomy.
    AdminScope::Tuple("serv8:agent:process-owner", "serv8:agent:binding:promote"),
    AdminScope::Tuple("serv8:agent:process-owner", "serv8:agent:binding:demote"),
    AdminScope::Tuple("serv8:agent:process-owner", "serv8:agent:binding:suspend"),
    AdminScope::Tuple("serv8:agent:admin", "serv8:agent:gate:read"),
    // The hand-off lifecycle. A decision is claimed and taken by an eligible
    // person, so the scope is granted to the process-owner role.
    AdminScope::Tuple("serv8:agent:process-owner", "serv8:agent:gate:decide"),
    // The two machine-only hot paths. Granted to the domain-service workloads
    // that call them; never reachable from the browser proxy.
    AdminScope::Tuple("serv8:agent:service", "serv8:agent:internal:resolve"),
    AdminScope::Tuple("serv8:agent:service", "serv8:agent:internal:gate"),
];

const M2M_GRANTS: &[M2mGrant] = &[
    // The service's own client: produces its events and consumes the policy
    // hot-reload stream.
    M2mGrant {
        workload: "serv8:agent",
        scopes: &["sentin8:bus:produce", "sentin8:bus:consume"],
    },
    M2mGrant {
        workload: "agent",
        scopes: &["sentin8:bus:produce", "sentin8:bus:consume"],
    },
    // Shield hot-reload consumer.
    M2mGrant {
        workload: "serv8:agent-policy",
        scopes: &["sentin8:bus:consume", "sentin8:stat:measure"],
    },
    M2mGrant {
        workload: "agent-policy",
        scopes: &["sentin8:bus:consume", "sentin8:stat:measure"],
    },
    // The audit spill-journal pusher the shell spawns.
    M2mGrant {
        workload: "agent-audit",
        scopes: &["sentin8:sys:audit:write"],
    },
    // The database-free HostContextResolver's resolve workload: on a
    // cache miss it calls Sys `GET /v1/resolve/hostname` with this
    // certificate identity (sentin8-tls context.rs `resolve_transport`).
    // Without it the resolve 401s and every tenant hostname answers 421
    // (Misdirected Request) - the app shows "Could not load".
    M2mGrant {
        workload: "serv8-agent-tls",
        scopes: &["sentin8:sys:instances:read"],
    },

];

const POLICIES: &[PolicySetDecl] = &[PolicySetDecl {
    policy_set_name: "serv8-agent-authorization",
    description: "Who may read governance, who may write it, and who may move an agent's autonomy.",
    policies: r#"
permit(
    principal,
    action == Action::"serv8:agent:process:read",
    resource
) when {
    principal.env_id != ""
    && (principal.scopes.contains("serv8:agent:process:read")
        || principal.scopes.contains("serv8:agent:admin"))
};

permit(
    principal,
    action == Action::"serv8:agent:process:write",
    resource
) when {
    principal.scopes.contains("serv8:agent:process:write")
    || principal.scopes.contains("serv8:agent:admin")
};

permit(
    principal,
    action == Action::"serv8:agent:owner:read",
    resource
) when {
    principal.env_id != ""
    && (principal.scopes.contains("serv8:agent:owner:read")
        || principal.scopes.contains("serv8:agent:admin"))
};

permit(
    principal,
    action == Action::"serv8:agent:owner:write",
    resource
) when {
    principal.scopes.contains("serv8:agent:owner:write")
    || principal.scopes.contains("serv8:agent:admin")
};

permit(
    principal,
    action == Action::"serv8:agent:binding:read",
    resource
) when {
    principal.env_id != ""
    && (principal.scopes.contains("serv8:agent:binding:read")
        || principal.scopes.contains("serv8:agent:admin"))
};

permit(
    principal,
    action == Action::"serv8:agent:binding:write",
    resource
) when {
    principal.scopes.contains("serv8:agent:binding:write")
    || principal.scopes.contains("serv8:agent:admin")
};

permit(
    principal,
    action == Action::"serv8:agent:binding:promote",
    resource
) when {
    principal.scopes.contains("serv8:agent:binding:promote")
    || principal.scopes.contains("serv8:agent:process-owner")
};

permit(
    principal,
    action == Action::"serv8:agent:binding:demote",
    resource
) when {
    principal.scopes.contains("serv8:agent:binding:demote")
    || principal.scopes.contains("serv8:agent:process-owner")
};

permit(
    principal,
    action == Action::"serv8:agent:binding:suspend",
    resource
) when {
    principal.scopes.contains("serv8:agent:binding:suspend")
    || principal.scopes.contains("serv8:agent:process-owner")
};

permit(
    principal,
    action == Action::"serv8:agent:gate:read",
    resource
) when {
    principal.env_id != ""
    && (principal.scopes.contains("serv8:agent:gate:read")
        || principal.scopes.contains("serv8:agent:admin"))
};

permit(
    principal,
    action == Action::"serv8:agent:gate:decide",
    resource
) when {
    principal.scopes.contains("serv8:agent:gate:decide")
    || principal.scopes.contains("serv8:agent:process-owner")
};

permit(
    principal,
    action == Action::"serv8:agent:internal:resolve",
    resource
) when {
    principal.scopes.contains("serv8:agent:internal:resolve")
    || principal.scopes.contains("serv8:agent:service")
};

permit(
    principal,
    action == Action::"serv8:agent:internal:gate",
    resource
) when {
    principal.scopes.contains("serv8:agent:internal:gate")
    || principal.scopes.contains("serv8:agent:service")
};
"#,
    schema: Some(
        r#"entity User { scopes: Set<String>, env_id: String };
entity Resource;
action "serv8:agent:binding:demote" appliesTo { principal: [User], resource: [Resource] };
action "serv8:agent:binding:promote" appliesTo { principal: [User], resource: [Resource] };
action "serv8:agent:binding:read" appliesTo { principal: [User], resource: [Resource] };
action "serv8:agent:binding:suspend" appliesTo { principal: [User], resource: [Resource] };
action "serv8:agent:binding:write" appliesTo { principal: [User], resource: [Resource] };
action "serv8:agent:gate:decide" appliesTo { principal: [User], resource: [Resource] };
action "serv8:agent:gate:read" appliesTo { principal: [User], resource: [Resource] };
action "serv8:agent:internal:gate" appliesTo { principal: [User], resource: [Resource] };
action "serv8:agent:internal:resolve" appliesTo { principal: [User], resource: [Resource] };
action "serv8:agent:owner:read" appliesTo { principal: [User], resource: [Resource] };
action "serv8:agent:owner:write" appliesTo { principal: [User], resource: [Resource] };
action "serv8:agent:process:read" appliesTo { principal: [User], resource: [Resource] };
action "serv8:agent:process:write" appliesTo { principal: [User], resource: [Resource] };"#,
    ),
    mode: "enforced",
    default_enabled: true,
}];

/// The event triggers this service consumes.
///
/// `serde_json::json!` is not callable in a `const`, so the slice is built once
/// per process and leaked. Registration runs once, either at boot or under
/// `--print-registration`, so the leak is bounded by construction.
fn event_triggers() -> &'static [EventTriggerDecl] {
    use std::sync::OnceLock;
    static TRIGGERS: OnceLock<&'static [EventTriggerDecl]> = OnceLock::new();
    TRIGGERS.get_or_init(|| {
        let decls = vec![
            // A new environment is created with NO governance vocabulary: the
            // migration's back-fill loop iterates environments that already
            // have rows, so it can never reach a brand-new one. This consumer
            // seeds the FitSM processes and risk classes from the event the
            // env-create transaction itself published - which is why the loop
            // (event_consumer.rs) reads the tenant id from the PAYLOAD: the
            // envelope is stamped with the SYSTEM env.
            EventTriggerDecl {
                event_type: "sentin8:sys:env:created",
                target: serde_json::json!({ "kind": "direct" }),
                consumer_group: crate::event_consumer::ENV_INIT_CONSUMER_GROUP,
                retry: serde_json::json!({ "max_retries": 5, "backoff": "exponential" }),
            },
            // An environment gaining a service means governance may need new
            // processes and bindings. This service consumes its own stream
            // rather than routing the event through a function.
            EventTriggerDecl {
                event_type: "sentin8:sys:service:updated",
                target: serde_json::json!({ "kind": "direct" }),
                consumer_group: crate::event_consumer::ENV_INIT_CONSUMER_GROUP,
                retry: serde_json::json!({ "max_retries": 5, "backoff": "exponential" }),
            },
        ];
        Box::leak(decls.into_boxed_slice())
    })
}

/// Print the registration JSON for the CLI.
///
/// `section` selects a fragment (`m2m_grants`, `admin_scopes`, ...).
///
/// # Errors
///
/// Propagates a serialization failure from the shared printer rather than
/// The error codes this service returns on a refused write.
///
/// Declared rather than inlined so the CLI can surface them at enrollment and a
/// client can branch on a stable string instead of parsing prose. The owner
/// codes are declared here because an owner refusal is the governance plane's
/// most consequential 400: it is what stops a delegation of authority being
/// handed to something that cannot be accountable for it.
const ERROR_CODES: &[sentin8::registration::ErrorCode] = &[
    sentin8::registration::ErrorCode {
        enum_name: "OwnerNotAPerson",
        error_code: crate::owner::OWNER_NOT_A_PERSON,
        status_code: 400,
    },
    sentin8::registration::ErrorCode {
        enum_name: "OwnerUnknown",
        error_code: crate::owner::OWNER_UNKNOWN,
        status_code: 400,
    },
    sentin8::registration::ErrorCode {
        enum_name: "OwnerSubjectEmpty",
        error_code: crate::owner::OWNER_SUBJECT_EMPTY,
        status_code: 400,
    },
];

/// emitting a partial document the CLI would act on.
pub fn print(section: Option<String>) -> anyhow::Result<()> {
    let reg = Registration {
        service_type: "serv8:agent",
        subdomain: "agent",
        health_path: "/v1/health",
        exposure: "internal",
        admin_scopes: ADMIN_SCOPES,
        error_codes: ERROR_CODES,
        consent_providers: &[],
        consent_flows: &[],
        admin_ui: Some(sentin8::registration::AdminUi {
            label: "Serv8 Agent",
            icon: "0xe7ef",
            service_flag: "serv8_agent",
            pages: ADMIN_PAGES,
        }),
        sql_migrations: vec![SqlMigration {
            version: 1,
            name: "init",
            sql: SQL_1_INIT,
        }],
        pg_roles: PG_ROLES,
        policies: POLICIES,
        relations: &[],
        event_triggers: event_triggers(),
        schedules: &[],
        audit_findings: None,
        service_actions: None,
        m2m_grants: Some(M2M_GRANTS),
        openapi_url: "/openapi.json",
        openapi: crate::openapi::dump,
    };
    sentin8::registration::print_registration(section, &reg, crate::openapi::dump)
}
