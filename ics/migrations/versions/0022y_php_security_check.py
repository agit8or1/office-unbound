"""Check kind php_security (ics/security/php.py, roadmap P2.21): the daily PHP security compliance of a groupware node, evaluated from the node
agent's read-only pkg.security_status report against blueprints/catalog/security/php.yaml. Registered by the deployment step
security.verify; results, incidents and notifications are the ordinary check tables."""
from alembic import op

revision = "0022y"
down_revision = "0022x"
branch_labels = None
depends_on = None

KINDS = "'http','tcp_tls','imap_login','smtp_banner','ews_getfolder','backup','sip_options_tls','jitsi_jwt','infra','agent_probe'"


def upgrade() -> None:
    op.execute("ALTER TABLE checks DROP CONSTRAINT checks_kind_check")
    op.execute(f"ALTER TABLE checks ADD CONSTRAINT checks_kind_check CHECK (kind IN ({KINDS},'php_security'))")


def downgrade() -> None:
    op.execute("DELETE FROM checks WHERE kind = 'php_security'")
    op.execute("ALTER TABLE checks DROP CONSTRAINT checks_kind_check")
    op.execute(f"ALTER TABLE checks ADD CONSTRAINT checks_kind_check CHECK (kind IN ({KINDS}))")
