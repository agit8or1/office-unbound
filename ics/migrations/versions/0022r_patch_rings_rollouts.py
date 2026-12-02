"""Patch rings and staged rollouts (roadmap P5.1). Every deployment has a patch ring (0 canary, 1 early, 2 broad = default, up to 9). A rollout
applies ONE deployment.change (the same ChangeSet) ring by ring: each target is a normal deployment.change plan -> approval -> job; the next ring
starts only after every target of the current ring succeeded, passed its health checks and the ring's soak time elapsed. A failed job or health
check halts the rollout. The rollout itself is created, paused, resumed and aborted only through typed actions (rollout.*)."""
from alembic import context, op

revision = "0022r"
down_revision = "0021c"
branch_labels = None
depends_on = None

DDL = """
ALTER TABLE deployments ADD COLUMN patch_ring smallint NOT NULL DEFAULT 2 CHECK (patch_ring BETWEEN 0 AND 9);
CREATE TABLE rollouts (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name text NOT NULL CHECK (length(name) BETWEEN 1 AND 80),
  plan_id uuid UNIQUE REFERENCES plans(id) ON DELETE SET NULL,
  status text NOT NULL CHECK (status IN ('running','paused','halted','completed','aborted')),
  changes jsonb NOT NULL,
  maintenance text CHECK (maintenance IN ('override')),
  risk text NOT NULL CHECK (risk IN ('low','normal','high')),
  soak_seconds integer NOT NULL CHECK (soak_seconds BETWEEN 0 AND 604800),
  health_timeout_seconds integer NOT NULL CHECK (health_timeout_seconds BETWEEN 60 AND 86400),
  max_parallel integer NOT NULL CHECK (max_parallel BETWEEN 1 AND 20),
  current_ring smallint NOT NULL,
  ring_soak_until timestamptz,
  halt_reason text,
  created_by uuid REFERENCES users(id),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  finished_at timestamptz
);
CREATE TABLE rollout_targets (
  id bigserial PRIMARY KEY,
  rollout_id uuid NOT NULL REFERENCES rollouts(id) ON DELETE CASCADE,
  deployment_id uuid REFERENCES deployments(id) ON DELETE SET NULL,
  slug text NOT NULL,
  ring smallint NOT NULL CHECK (ring BETWEEN 0 AND 9),
  diff_hash char(64) NOT NULL,
  status text NOT NULL CHECK (status IN ('pending','awaiting_approval','queued','running','verifying','succeeded','skipped','failed','cancelled')),
  plan_id uuid REFERENCES plans(id) ON DELETE SET NULL,
  job_id uuid,
  revision integer,
  attempts integer NOT NULL DEFAULT 0,
  message text,
  started_at timestamptz,
  finished_at timestamptz,
  verified_at timestamptz,
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (rollout_id, slug)
);
CREATE INDEX rollout_targets_open ON rollout_targets (rollout_id, ring, status);
CREATE INDEX rollouts_active ON rollouts (status) WHERE status IN ('running','paused','halted');
GRANT SELECT, INSERT, UPDATE, DELETE ON rollouts, rollout_targets TO {APP};
GRANT USAGE, SELECT ON SEQUENCE rollout_targets_id_seq TO {APP}
"""


def upgrade() -> None:
    app = context.config.attributes.get("app_role", "ics_app")
    for stmt in [s for s in DDL.replace("{APP}", app).split(";\n") if s.strip()]:
        op.execute(stmt)


def downgrade() -> None:
    op.execute("DROP TABLE rollout_targets")
    op.execute("DROP TABLE rollouts")
    op.execute("ALTER TABLE deployments DROP COLUMN patch_ring")
