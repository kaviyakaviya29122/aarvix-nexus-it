-- AARVIX NEXUS v2 schema (roles, workers, ecommerce tasks, assignments, audit)

-- 1. USERS: everyone who can log in (super admin, 3 admins, 20 workers)
CREATE TABLE users (
    id                   UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    login_id             TEXT NOT NULL UNIQUE,           -- email for admins, WRK-001 for workers
    display_name         TEXT NOT NULL,
    role                 TEXT NOT NULL CHECK (role IN
                         ('super_admin','manager_admin','security_admin','task_admin','worker')),
    password_hash        TEXT NOT NULL,
    must_change_password BOOLEAN NOT NULL DEFAULT TRUE,
    is_active            BOOLEAN NOT NULL DEFAULT TRUE,
    failed_attempts      INT NOT NULL DEFAULT 0,
    locked_until         TIMESTAMPTZ,
    token_version        INT NOT NULL DEFAULT 0,         -- security admin bumps this to revoke sessions
    created_by           UUID REFERENCES users(id),
    created_at           TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 2. WORKERS: extra info for users with role = worker
CREATE TABLE workers (
    user_id      UUID PRIMARY KEY REFERENCES users(id),
    worker_code  TEXT NOT NULL UNIQUE CHECK (worker_code ~ '^WRK-[0-9]{3}$'),
    skills       TEXT[] NOT NULL DEFAULT '{}',
    capacity     INT NOT NULL DEFAULT 3 CHECK (capacity > 0),
    last_seen_at TIMESTAMPTZ
);

-- 3. TASKS: the ecommerce work
CREATE TABLE tasks (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    type        TEXT NOT NULL CHECK (type IN (
        'bug_fix','feature_development','code_review','qa_testing','deployment','devops_cicd',
        'server_maintenance','database_task','security_patch','incident_response','tech_support',
        'ui_ux_design','documentation','requirement_analysis','research','other')),
    title       TEXT NOT NULL,
    payload     JSONB NOT NULL DEFAULT '{}',
    dedupe_key  TEXT NOT NULL UNIQUE,                    -- same task cannot be created twice
    priority    INT NOT NULL DEFAULT 5 CHECK (priority BETWEEN 1 AND 10),
    deadline    TIMESTAMPTZ,
    status      TEXT NOT NULL DEFAULT 'pending' CHECK (status IN
                ('pending','assigned','in_progress','completed','failed','cancelled')),
    attempts    INT NOT NULL DEFAULT 0,
    created_by  UUID NOT NULL REFERENCES users(id),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 4. TASK ASSIGNMENTS: who has which task (history of every assignment)
CREATE TABLE task_assignments (
    id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    task_id          UUID NOT NULL REFERENCES tasks(id),
    worker_id        UUID NOT NULL REFERENCES workers(user_id),
    fence_token      INT NOT NULL,                       -- old worker's late result is rejected
    status           TEXT NOT NULL DEFAULT 'assigned' CHECK (status IN
                     ('assigned','accepted','completed','declined','revoked','expired','failed')),
    lease_expires_at TIMESTAMPTZ NOT NULL,
    assigned_by      UUID REFERENCES users(id),
    assigned_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    ended_at         TIMESTAMPTZ,
    end_reason       TEXT
);

-- THE KEY RULE: one task can have only ONE active assignment, enforced by the database itself
CREATE UNIQUE INDEX one_active_assignment_per_task
    ON task_assignments(task_id) WHERE status IN ('assigned','accepted');

CREATE INDEX idx_assign_worker ON task_assignments(worker_id, status);

-- 5. BUSINESS OPS: guarantees an effect (refund, stock change) happens only once
CREATE TABLE business_ops (
    op_key     TEXT PRIMARY KEY,                         -- e.g. order:1234:refund
    task_id    UUID NOT NULL REFERENCES tasks(id),
    worker_id  UUID NOT NULL REFERENCES workers(user_id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 6. AUDIT LOG: every important action
CREATE TABLE audit_log (
    id         BIGSERIAL PRIMARY KEY,
    actor_id   UUID REFERENCES users(id),
    action     TEXT NOT NULL,
    target     TEXT,
    detail     JSONB NOT NULL DEFAULT '{}',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_tasks_status ON tasks(status, priority DESC);
