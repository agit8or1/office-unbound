"""Incidents can be dismissed (owner 2026-12-10: "incidents that show up are kind of false positives, they also need a way to dismiss").

A dismissed incident is closed by a person with a reason (incident.dismiss), as opposed to 'recovered', which only the monitor sets when the check
passes again. The monitor only ever touches incidents that are 'open' or 'acked' (monitor._active_incident), so a dismissed incident is never
re-notified, escalated or remediated; the check opens a new incident only after it has recovered and fails again."""
from alembic import context, op

revision = "0022x"
down_revision = "0022v"
branch_labels = None
depends_on = None

DDL = """
ALTER TABLE incidents DROP CONSTRAINT IF EXISTS incidents_status_check;
ALTER TABLE incidents ADD CONSTRAINT incidents_status_check CHECK (status IN ('open', 'acked', 'recovered', 'dismissed'));
ALTER TABLE incidents ADD COLUMN dismissed_by uuid REFERENCES users(id) ON DELETE SET NULL;
ALTER TABLE incidents ADD COLUMN dismissed_at timestamptz;
ALTER TABLE incidents ADD COLUMN dismiss_reason text CHECK (dismiss_reason IS NULL OR length(dismiss_reason) <= 300);
ALTER TABLE incidents ADD CONSTRAINT incidents_dismissed_consistent CHECK ((status = 'dismissed') = (dismissed_at IS NOT NULL))
"""


def upgrade() -> None:
    for stmt in [s for s in DDL.split(";\n") if s.strip()]:
        op.execute(stmt)


def downgrade() -> None:
    raise RuntimeError("irreversible by design")
