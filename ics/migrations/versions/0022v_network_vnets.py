"""Per-customer network isolation (roadmap P2.10): the network model moves from the OU_NETWORK_MODEL file into the database.

network_endpoints  one row per endpoint that uses per-customer VNets: the SDN zone, the address pool the allocator draws /24s from, the bridge new
                   VMs boot on before they move to their VNet, the service flows the VNet firewall allows (ICS, repository, DNS, NTP, edge) and
                   whether customers WITHOUT an assignment may still be planned on the shared bridge (enforce = false: legacy behaviour).
network_assignments one row per (endpoint, customer): the VNet ouc<NN>, its subnet and gateway, and its state as last applied / verified on the
                   cluster (allocated -> ready; drift / failed after a verify or a failed ensure). The customer is the customer SLUG, the same
                   value deployments.customer_id carries. UNIQUE keys make a double allocation impossible even under concurrency."""
from alembic import context, op

revision = "0022v"
down_revision = "0021c"
branch_labels = None
depends_on = None

DDL = """
CREATE TABLE network_endpoints (
  endpoint_id uuid PRIMARY KEY REFERENCES endpoints(id) ON DELETE CASCADE,
  zone text NOT NULL DEFAULT 'oucust' CHECK (zone ~ '^[a-z][a-z0-9]{0,7}$'),
  supernet cidr NOT NULL DEFAULT '10.64.0.0/16',
  bootstrap_bridge text NOT NULL DEFAULT 'vmbr0' CHECK (bootstrap_bridge ~ '^[A-Za-z0-9_.-]{1,10}$'),
  flows jsonb NOT NULL,
  enforce boolean NOT NULL DEFAULT false,
  last_privileges jsonb,
  last_privileges_at timestamptz,
  updated_at timestamptz NOT NULL DEFAULT now(),
  updated_by text
);
CREATE TABLE network_assignments (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  endpoint_id uuid NOT NULL REFERENCES network_endpoints(endpoint_id) ON DELETE CASCADE,
  customer text NOT NULL CHECK (customer ~ '^[a-z0-9][a-z0-9-]{1,30}$'),
  zone text NOT NULL CHECK (zone ~ '^[a-z][a-z0-9]{0,7}$'),
  vnet text NOT NULL CHECK (vnet ~ '^ouc[0-9]{2,4}$'),
  subnet cidr NOT NULL,
  gateway inet NOT NULL,
  state text NOT NULL DEFAULT 'allocated' CHECK (state IN ('allocated', 'ready', 'drift', 'failed')),
  last_applied jsonb,
  last_drift jsonb,
  last_verified_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT network_assignments_customer_uq UNIQUE (endpoint_id, customer),
  CONSTRAINT network_assignments_vnet_uq UNIQUE (endpoint_id, vnet),
  CONSTRAINT network_assignments_subnet_uq UNIQUE (endpoint_id, subnet),
  CONSTRAINT network_assignments_gw_in_subnet CHECK (gateway << subnet)
);
CREATE INDEX network_assignments_customer_idx ON network_assignments (customer);
GRANT SELECT, INSERT, UPDATE, DELETE ON network_endpoints TO {APP};
GRANT SELECT, INSERT, UPDATE, DELETE ON network_assignments TO {APP}
"""


def upgrade() -> None:
    app = context.config.attributes.get("app_role", "ics_app")
    for stmt in [s for s in DDL.replace("{APP}", app).split(";\n") if s.strip()]:
        op.execute(stmt)


def downgrade() -> None:
    op.execute("DROP TABLE network_assignments")
    op.execute("DROP TABLE network_endpoints")
