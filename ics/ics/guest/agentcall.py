"""Deployment-engine helper: send one guest runbook to an enrolled node through the signed agent protocol, with the same durable bookkeeping as
`runbook.execute` (the request row is written BEFORE the call, in its own transaction, so evidence survives a failed job) and an audit event.
The engine's executor steps call `execute()`; nothing here builds a command line - only a runbook name and typed params leave the ICS."""
from sqlalchemy import text

from .. import agentclient, audit
from ..deploy.configure import redact
from ..agentclient import AgentError

GUEST_RUNBOOKS = ("podman.pull_verified", "podman.deploy_unit", "podman.remove_unit", "podman.status", "guest.facts", "pkg.install_pinned",
                  "cfg.hosts", "cfg.tls", "cfg.ldap_init", "cfg.ldap_user", "cfg.ldap_list", "cfg.ldap_groups", "cfg.ldap_lock", "cfg.ldap_delete", "cfg.pg_db", "cfg.podman_secret", "cfg.volume_files", "cfg.nginx_site", "cfg.firewall", "cfg.gromox", "cfg.nginx_default", "cfg.portal", "cfg.acme", "cfg.keycloak_realm", "cfg.agent_allow", "guest.probe",
                  "guest.journal",   # read-only diagnostics (deploy/diagnostics.py); only to nodes whose enrollment reported it
                  "podman.restart_unit",   # restart a deployed container unit (agent >= 0.10.10; runbook.execute and remediation, P1.2)
                  "net.readdress", "net.readdress.confirm",   # move onto the customer VNet, confirm-or-revert (agent >= 0.10.11, P2.10)
                  # deprovisioning (agent >= 0.10.12, P1.8): end Keycloak sessions, revoke OpenCloud app tokens, close IMAP/ActiveSync sessions,
                  # list ActiveSync devices, request a remote wipe of named devices (deploy/accounts.py)
                  "cfg.kc_logout", "cfg.oc_revoke", "cfg.gw_sessions", "cfg.gw_devices", "cfg.gw_wipe",
                  "cfg.gw_mailboxes", "cfg.gw_retire",   # kept mailboxes of deleted people: list, retire (agent >= 0.10.15)
                  "cfg.ldap_group",   # organisation groups: create / update / delete (roadmap P4.2, deploy/groups.py; agent: accounts.GROUP_NEEDED)
                  # mailbox administration (P4.2, deploy/mailadmin.py): aliases, shared mailboxes and rights, mailbox and file storage size
                  "cfg.gw_mbx_state", "cfg.gw_aliases", "cfg.gw_shared_create", "cfg.gw_shared_delete", "cfg.gw_shared_access", "cfg.gw_quota",
                  "cfg.oc_quota",
                  "cfg.chat_users",   # chat accounts made in advance on the chat VM (deploy/accounts.py chat_accounts; agent >= 0.10.28)
                  "pkg.security_status",   # read-only PHP security report (security/php.py; agent >= 0.10.34, P2.21)
                  "pkg.repair",       # finish interrupted package installs (runbook.execute from the Diagnostics tab; agent >= 0.10.31, P5.4)
                  "cfg.chat_lock",    # lock a person's chat account and end their chat sessions (deploy/accounts.py _chat_lock; agent >= 0.10.30, PA-12)
                  "cfg.gw_lists", "cfg.gw_group_mail", "cfg.gw_group_senders")   # group mail addresses (P4.2, deploy/groups.py; agent: groups.LISTS_NEEDED, SENDERS_NEEDED)


def execute(rt, node_id: str, action: str, params: dict, job_id: str | None = None, deadline: float = 600.0, address: str | None = None) -> dict:
    """Returns the agent response dict {status: ok|rejected|error, code, result}. Raises AgentError on transport/signature problems."""
    if action not in GUEST_RUNBOOKS:
        raise ValueError("not a guest runbook")
    with rt.session() as db:
        node = db.execute(text("SELECT * FROM nodes WHERE id = :i"), {"i": node_id}).first()
    if node is None:
        raise ValueError("unknown node")
    if action not in node.capabilities:
        raise ValueError("node does not offer this runbook")
    if address is not None:
        # the SAME node at another address (P2.10 move: is the agent answering from its new VNet address yet?). The TLS fingerprint pin and
        # the node's signing key still authenticate the answer, so only the very agent that enrolled can pass; the address must be a literal
        # private IPv4 (agentclient re-checks every destination)
        import ipaddress
        a = ipaddress.IPv4Address(address)
        if not a.is_private or a.is_loopback or a.is_link_local:
            raise ValueError("override address must be a private unicast IPv4 address")
        node = _Override(node, str(a))
    jid = job_id or agentclient.new_job_id()
    priv = agentclient.load_signing_key(rt.settings.signing_key_file)
    body = agentclient.build_request(priv, action=action, params=params, node_id=str(node.id), job_id=jid, ttl=rt.settings.agent_request_ttl_seconds, epoch=rt.agent_epoch())
    req = body["req"]
    with rt.session() as d2:
        d2.execute(text("INSERT INTO agent_requests (node_id, job_id, nonce, action, issued_at, expires_at) "
                        "VALUES (:n, :j, :nc, :a, to_timestamp(:i), to_timestamp(:e))"),
                   {"n": str(node.id), "j": jid, "nc": req["nonce"], "a": action, "i": req["issued_at"], "e": req["expires_at"]})
        d2.commit()
    code, resp = "transport_or_signature_error", {}
    try:
        _, resp = agentclient.call(node, priv, action=action, params=params, job_id=jid, deadline=deadline,
                                   allow_loopback=rt.settings.allow_loopback_endpoints, req_override=body)
        code = str(resp.get("code"))[:60]
    finally:
        with rt.session() as d2:
            d2.execute(text("UPDATE agent_requests SET status = :s, response_code = :c, finished_at = now() WHERE job_id = :j"),
                       {"s": "done" if code == "ok" else "failed", "c": code, "j": jid})
            audit.append(d2, "guest.runbook", actor_name="worker", resource="node", resource_id=str(node.id),
                         details={"runbook": action, "params": redact(action, params), "agent_status": resp.get("status", "error"), "agent_code": code, "job_id": jid})
            d2.commit()
    return resp


class _Override:
    """A node row with another address; every other attribute (id, port, pins, keys, status) is the row's own."""

    def __init__(self, row, address: str):
        self._row, self.address = row, address

    def __getattr__(self, name):
        return getattr(self._row, name)


__all__ = ["execute", "AgentError", "GUEST_RUNBOOKS"]
