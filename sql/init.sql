-- SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
-- SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
-- SPDX-FileCopyrightText: Copyright Contributors to the Serv8:Agent
-- SPDX-License-Identifier: Apache-2.0

-- Serv8:Agent - the governance schema. Six domain tables, all env-scoped and
-- FORCE-RLS (design `serv8-agent/DESIGN.md` section 3).
--
-- The outbox and audit-journal shapes are the platform's canonical DDL
-- (`sentin8_outbox::outbox_table_sql("agent")`,
-- `sentin8_audit::audit_journal_sql("agent")`), reproduced here so this file
-- stands alone as a migration.

CREATE SCHEMA IF NOT EXISTS agent;

-- ---------------------------------------------------------------------------
-- processes - the fourteen FitSM process codes, seeded at enrollment
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS agent.processes (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id          UUID NOT NULL,
    code            TEXT NOT NULL,
    name            TEXT NOT NULL,
    description     TEXT,
    parent_id       UUID REFERENCES agent.processes (id) ON DELETE RESTRICT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT processes_env_code_key UNIQUE (env_id, code)
);

CREATE INDEX IF NOT EXISTS idx_agent_processes_env ON agent.processes (env_id);
CREATE INDEX IF NOT EXISTS idx_agent_processes_parent ON agent.processes (parent_id)
    WHERE parent_id IS NOT NULL;

ALTER TABLE agent.processes ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.processes FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS processes_dml ON agent.processes;
CREATE POLICY processes_dml ON agent.processes
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id())
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());

-- ---------------------------------------------------------------------------
-- process_owners - exactly one accountable human per process
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS agent.process_owners (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id          UUID NOT NULL,
    process_id      UUID NOT NULL REFERENCES agent.processes (id) ON DELETE RESTRICT,
    owner_sub       TEXT NOT NULL,
    backup_sub      TEXT,
    since           TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT process_owners_process_key UNIQUE (env_id, process_id)
);

CREATE INDEX IF NOT EXISTS idx_agent_process_owners_sub
    ON agent.process_owners (env_id, owner_sub);

ALTER TABLE agent.process_owners ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.process_owners FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS process_owners_dml ON agent.process_owners;
CREATE POLICY process_owners_dml ON agent.process_owners
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id())
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());

-- ---------------------------------------------------------------------------
-- risk_classes - the seeded gating vocabulary, extensible per environment
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS agent.risk_classes (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id          UUID NOT NULL,
    code            TEXT NOT NULL,
    severity        TEXT NOT NULL DEFAULT 'medium',
    requires_approval BOOLEAN NOT NULL DEFAULT true,
    description     TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT risk_classes_env_code_key UNIQUE (env_id, code)
);

ALTER TABLE agent.risk_classes ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.risk_classes FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS risk_classes_dml ON agent.risk_classes;
CREATE POLICY risk_classes_dml ON agent.risk_classes
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id())
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());

-- ---------------------------------------------------------------------------
-- agent_bindings - the autonomy ladder, one binding per agent per environment
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS agent.agent_bindings (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id              UUID NOT NULL,
    process_id          UUID NOT NULL REFERENCES agent.processes (id) ON DELETE RESTRICT,
    agent_name          TEXT NOT NULL,
    autonomy            TEXT NOT NULL DEFAULT 'shadow'
        CHECK (autonomy IN ('shadow', 'advise', 'execute_gated', 'execute_auto')),
    state               TEXT NOT NULL DEFAULT 'enabled'
        CHECK (state IN ('enabled', 'suspended')),
    confidence_threshold_bp INTEGER CHECK (confidence_threshold_bp BETWEEN 0 AND 10000),
    spend_threshold     NUMERIC(18, 4),
    gated_risk_classes  JSONB NOT NULL DEFAULT '[]',
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT agent_bindings_env_agent_key UNIQUE (env_id, agent_name)
);

CREATE INDEX IF NOT EXISTS idx_agent_bindings_env_process
    ON agent.agent_bindings (env_id, process_id);

ALTER TABLE agent.agent_bindings ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.agent_bindings FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS agent_bindings_dml ON agent.agent_bindings;
CREATE POLICY agent_bindings_dml ON agent.agent_bindings
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id())
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());

-- A process cannot carry a binding without an owner. Enforcement at the
-- storage layer means no code path can create one by mistake; the write path
-- also checks it so the caller gets a typed error rather than a constraint
-- violation (design section 8 invariant 1).
CREATE OR REPLACE FUNCTION agent.require_process_owner() RETURNS TRIGGER
LANGUAGE plpgsql AS $fn$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM agent.process_owners po
        WHERE po.process_id = NEW.process_id AND po.env_id = NEW.env_id
    ) THEN
        RAISE EXCEPTION 'process % has no owner; an agent cannot be bound to an ownerless process',
            NEW.process_id
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END;
$fn$;

DROP TRIGGER IF EXISTS agent_bindings_require_owner ON agent.agent_bindings;
CREATE TRIGGER agent_bindings_require_owner
    BEFORE INSERT OR UPDATE OF process_id ON agent.agent_bindings
    FOR EACH ROW EXECUTE FUNCTION agent.require_process_owner();

-- ---------------------------------------------------------------------------
-- autonomy_history - append-only; the promotion evidence lives here
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS agent.autonomy_history (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id          UUID NOT NULL,
    binding_id      UUID NOT NULL REFERENCES agent.agent_bindings (id) ON DELETE RESTRICT,
    from_level      TEXT NOT NULL,
    to_level        TEXT NOT NULL,
    decided_by      TEXT NOT NULL,
    evidence_ref    TEXT NOT NULL,
    at              TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_agent_autonomy_history_binding
    ON agent.autonomy_history (env_id, binding_id, at DESC);

ALTER TABLE agent.autonomy_history ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.autonomy_history FORCE ROW LEVEL SECURITY;
-- Append-only: SELECT and INSERT only. There is no UPDATE or DELETE policy,
-- so neither is possible even for the owning role.
DROP POLICY IF EXISTS autonomy_history_select ON agent.autonomy_history;
CREATE POLICY autonomy_history_select ON agent.autonomy_history FOR SELECT
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id());
DROP POLICY IF EXISTS autonomy_history_insert ON agent.autonomy_history;
CREATE POLICY autonomy_history_insert ON agent.autonomy_history FOR INSERT
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());

-- ---------------------------------------------------------------------------
-- gate_decisions - the ledger: one row per evaluation, whether it allowed,
-- parked or denied. Append-only except the claim fields, which only move
-- forward (design section 8 invariants 6 and 7).
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS agent.gate_decisions (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id          UUID NOT NULL,
    binding_id      UUID REFERENCES agent.agent_bindings (id) ON DELETE RESTRICT,
    agent_name      TEXT NOT NULL,
    action          TEXT NOT NULL,
    risk_class      TEXT NOT NULL,
    confidence_bp   INTEGER,
    spend_amount    NUMERIC(18, 4),
    result          TEXT NOT NULL CHECK (result IN ('allow', 'park', 'deny')),
    reason          TEXT,
    record_ref      TEXT NOT NULL,
    -- The park lifecycle. All nullable until the gate parks.
    candidate_group TEXT,
    claimed_by      TEXT,
    claimed_at      TIMESTAMPTZ,
    delegated_to    TEXT,
    delegation_expires_at TIMESTAMPTZ,
    suspended_at    TIMESTAMPTZ,
    suspended_reason TEXT,
    due_at          TIMESTAMPTZ,
    decided_by      TEXT,
    decided_at      TIMESTAMPTZ,
    idempotency_key TEXT NOT NULL,
    -- The correlation id of the request that produced this evaluation. It is what
    -- lets an agent-originated change be joined back to the platform run and the
    -- tool call that asked for it: without it the audit journal holds the
    -- decisions and the platform holds the runs, and nothing connects the two.
    correlation_id  TEXT,
    at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT gate_decisions_env_idem_key UNIQUE (env_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_agent_gate_decisions_env_at
    ON agent.gate_decisions (env_id, at DESC);
CREATE INDEX IF NOT EXISTS idx_agent_gate_decisions_parked
    ON agent.gate_decisions (env_id, due_at)
    WHERE result = 'park' AND decided_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_agent_gate_decisions_agent
    ON agent.gate_decisions (env_id, agent_name, at DESC);

ALTER TABLE agent.gate_decisions ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.gate_decisions FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS gate_decisions_dml ON agent.gate_decisions;
CREATE POLICY gate_decisions_dml ON agent.gate_decisions
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id())
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());

-- ---------------------------------------------------------------------------
-- Seeds: the fourteen FitSM process codes and the risk-class vocabulary.
-- Idempotent upserts, so re-running the migration converges (design
-- section 3, S8-V-08). The seeds are PLATFORM VOCABULARY: every environment
-- speaks the same fourteen process codes and the same risk classes, because
-- they are the vertical's own model, not tenant data. They are therefore
-- written for the system environment AND fanned out to every environment that
-- already exists, and the same fan-out runs again whenever a new environment is
-- provisioned (the `agent_seed_platform_vocabulary` helper below).
--
-- Without the fan-out only the SYSTEM env held them, so a tenant's governance
-- screen listed zero processes and every read looked like an empty register.
-- ---------------------------------------------------------------------------
INSERT INTO agent.risk_classes (env_id, code, severity, requires_approval, description)
VALUES
    ('00000000-0000-0000-0000-000000000002', 'read', 'low', false, 'Reading a record.'),
    ('00000000-0000-0000-0000-000000000002', 'write', 'medium', true, 'Writing a record.'),
    ('00000000-0000-0000-0000-000000000002', 'financial', 'high', true, 'Committing spend.'),
    ('00000000-0000-0000-0000-000000000002', 'production', 'high', true, 'Touching a production environment.'),
    ('00000000-0000-0000-0000-000000000002', 'identity', 'high', true, 'Creating, changing or disabling an identity.'),
    ('00000000-0000-0000-0000-000000000002', 'security', 'critical', true, 'Acting inside a security case.')
ON CONFLICT (env_id, code) DO UPDATE
    SET severity = EXCLUDED.severity,
        requires_approval = EXCLUDED.requires_approval,
        description = EXCLUDED.description;

INSERT INTO agent.processes (env_id, code, name, description)
VALUES
    ('00000000-0000-0000-0000-000000000002', 'SPM', 'Service Portfolio Management', 'The service register and its lifecycle.'),
    ('00000000-0000-0000-0000-000000000002', 'SLM', 'Service Level Management', 'Contracts, targets and escalation.'),
    ('00000000-0000-0000-0000-000000000002', 'SRM', 'Service Reporting Management', 'Standard reports and executive summaries.'),
    ('00000000-0000-0000-0000-000000000002', 'SACM', 'Service Availability and Continuity Management', 'Availability targets, recovery objectives and tested restore.'),
    ('00000000-0000-0000-0000-000000000002', 'CAPM', 'Capacity Management', 'Utilisation against thresholds and forward forecasts.'),
    ('00000000-0000-0000-0000-000000000002', 'CRM', 'Customer Relationship Management', 'Customer groups, contacts and feedback.'),
    ('00000000-0000-0000-0000-000000000002', 'SUPP', 'Supplier Management', 'The supplier register and vendor tickets.'),
    ('00000000-0000-0000-0000-000000000002', 'ISRM', 'Incident and Service Request Management', 'Omnichannel intake, triage, fulfilment and major incidents.'),
    ('00000000-0000-0000-0000-000000000002', 'PM', 'Problem Management', 'Recurrence clustering, problems and known errors.'),
    ('00000000-0000-0000-0000-000000000002', 'CONFM', 'Configuration Management', 'Configuration items, dependencies and drift.'),
    ('00000000-0000-0000-0000-000000000002', 'CHM', 'Change Management', 'Classification, assessment, approval and verification.'),
    ('00000000-0000-0000-0000-000000000002', 'REL', 'Release and Deployment Management', 'Deployments linked to approved changes.'),
    ('00000000-0000-0000-0000-000000000002', 'ISM', 'Information Security Management', 'Security cases, containment and revocation.'),
    ('00000000-0000-0000-0000-000000000002', 'CSI', 'Continual Service Improvement', 'The improvement register and the optimisation scan.')
ON CONFLICT (env_id, code) DO UPDATE
    SET name = EXCLUDED.name,
        description = EXCLUDED.description;

-- ---------------------------------------------------------------------------
-- outbox - DBX producer (canonical sentin8_outbox DDL, schema "agent")
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS agent.outbox (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id          UUID NOT NULL,
    event_type      TEXT NOT NULL,
    stream_family   TEXT NOT NULL,
    payload         JSONB NOT NULL,
    publisher_id_token  TEXT,
    publisher_subject   TEXT,
    relayed         BOOLEAN NOT NULL DEFAULT false,
    relayed_at      TIMESTAMPTZ,
    relay_attempts  INT NOT NULL DEFAULT 0,
    next_retry_at   TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_agent_outbox_unrelayed
    ON agent.outbox (created_at) WHERE relayed = false;
ALTER TABLE agent.outbox ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.outbox FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS outbox_select ON agent.outbox;
CREATE POLICY outbox_select ON agent.outbox FOR SELECT
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id());
DROP POLICY IF EXISTS outbox_insert ON agent.outbox;
CREATE POLICY outbox_insert ON agent.outbox FOR INSERT
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());
DROP POLICY IF EXISTS outbox_update ON agent.outbox;
CREATE POLICY outbox_update ON agent.outbox FOR UPDATE
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id())
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());

CREATE OR REPLACE FUNCTION agent.agent_notify_outbox() RETURNS TRIGGER
LANGUAGE plpgsql AS $fn$
BEGIN
    PERFORM pg_notify('agent_outbox_changed', '');
    RETURN NEW;
END;
$fn$;
DROP TRIGGER IF EXISTS outbox_notify_trigger ON agent.outbox;
CREATE TRIGGER outbox_notify_trigger
    AFTER INSERT ON agent.outbox
    FOR EACH ROW EXECUTE FUNCTION agent.agent_notify_outbox();

-- ---------------------------------------------------------------------------
-- audit journal (canonical sentin8_audit DDL, schema "agent")
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS agent.audit_journal (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id          UUID NOT NULL,
    action          TEXT NOT NULL,
    target_resource_type TEXT,
    target_resource_id    TEXT,
    actor_user_id   TEXT,
    actor_subject_type TEXT,
    severity        TEXT NOT NULL DEFAULT 'info',
    correlation_id  TEXT,
    before_state    JSONB,
    after_state     JSONB,
    details         JSONB,
    pushed          BOOLEAN NOT NULL DEFAULT false,
    pushed_at       TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_agent_audit_journal_unpushed
    ON agent.audit_journal (created_at) WHERE pushed = false;
ALTER TABLE agent.audit_journal ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent.audit_journal FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS audit_journal_dml ON agent.audit_journal;
CREATE POLICY audit_journal_dml ON agent.audit_journal
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id())
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());

-- ---------------------------------------------------------------------------
-- Grants (last: a GRANT on a missing table aborts a fresh bootstrap run)
-- ---------------------------------------------------------------------------
GRANT USAGE ON SCHEMA agent TO serv8_agent_service;
GRANT SELECT, INSERT, UPDATE, DELETE ON
    agent.processes, agent.process_owners, agent.risk_classes, agent.agent_bindings
    TO serv8_agent_service;
-- Append-only tables carry no UPDATE/DELETE grant, matching their policies.
GRANT SELECT, INSERT ON agent.autonomy_history TO serv8_agent_service;
GRANT SELECT, INSERT, UPDATE ON agent.gate_decisions TO serv8_agent_service;
GRANT SELECT, INSERT, UPDATE, DELETE ON agent.outbox
    TO serv8_agent_service;

-- The audit journal is append-only to the service and updatable only for
-- the relay watermark. No DELETE: an audit trail that can be deleted is
-- not an audit trail, and the pusher is what marks a row delivered.
GRANT SELECT, INSERT, UPDATE (pushed, pushed_at) ON agent.audit_journal
    TO serv8_agent_service;


-- ---------------------------------------------------------------------------
-- Platform vocabulary fan-out (agent.processes, agent.risk_classes)
--
-- Both tables are the vertical's MODEL (fourteen FitSM processes, six risk
-- classes). A tenant environment must see them verbatim, so the seed is applied
-- to every environment in the platform, not only the system one. Idempotent by
-- the tables' own unique keys, so it is safe to re-run on every provisioning.
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION agent.seed_platform_vocabulary(p_env_id uuid)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
AS $$
BEGIN
    INSERT INTO agent.processes (env_id, code, name, description)
    SELECT p_env_id, code, name, description
      FROM agent.processes
     WHERE env_id = '00000000-0000-0000-0000-000000000002'
    ON CONFLICT (env_id, code) DO UPDATE
        SET name = EXCLUDED.name,
            description = EXCLUDED.description;

    INSERT INTO agent.risk_classes (env_id, code, severity, requires_approval, description)
    SELECT p_env_id, code, severity, requires_approval, description
      FROM agent.risk_classes
     WHERE env_id = '00000000-0000-0000-0000-000000000002'
    ON CONFLICT (env_id, code) DO UPDATE
        SET severity = EXCLUDED.severity,
            requires_approval = EXCLUDED.requires_approval,
            description = EXCLUDED.description;
END $$;

-- Back-fill every environment that already exists. `sys.environments` lives on
-- the platform, and this migration runs inside the vertical database where the
-- only environment rows are the ones this service can see; the enrollment path
-- calls the helper again for a tenant it provisions.
DO $$
DECLARE
    e uuid;
BEGIN
    FOR e IN
        SELECT DISTINCT env_id FROM agent.processes
        UNION
        SELECT DISTINCT env_id FROM agent.risk_classes
    LOOP
        PERFORM agent.seed_platform_vocabulary(e);
    END LOOP;
END $$;
