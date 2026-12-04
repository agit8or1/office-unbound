"""Proxmox node preparation for per-customer network isolation (roadmap P2.10), run BY THE ICS over the administrator's SSH session (ADR-0014).

Before this, the owner had to copy ics/deploy/pve-sdn-prereq.sh to the node and run it as root. The same script, byte for byte, now runs from the
console as two typed actions:

  provider.ssh.sdn_preview   low    streams the script to the node over the pinned admin SSH session and runs its DRY RUN (`bash -s -- --dry-run`,
                                    read-only: it prints every command it would run and STOPs on anything that needs a person, e.g. firewall rules
                                    elsewhere in the cluster that enabling the datacenter firewall would activate). The output, the script's
                                    sha256, the settings and the SSH binding are stored as a hash-bound preview.
  provider.ssh.sdn_prepare   high   re-runs the dry run and refuses unless its output is byte-identical to the approved preview (the node changed),
                                    then runs `--apply` (or `--undo`), reads the node's VNet guard attestation and the provision token's SDN
                                    privileges back through the Proxmox API, audits, and wipes the admin SSH credential.

Every setting comes from the ICS's own records, never from free text: the node is the SSH session's local cluster node (and must be in the
endpoint's node scope), the zone / address pool / ICS address from the endpoint's network settings (network.endpoint.configure), the Proxmox user and
token from the endpoint's provision credential. The ICS's own SSH identity (ou-pve-helper) is NOT widened: it still can only read and narrow;
preparing a node needs an administrator's credential each time, like onboarding.
"""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import text
from sqlalchemy.orm import Session

from .. import audit
from ..provisioning import actions as prov
from ..providers.base import require_job_execution
from ..proxmox import ProxmoxError
from ..runtime import Runtime
from . import session as S, templates as T

SCRIPT = Path(__file__).resolve().parents[2] / "deploy" / "pve-sdn-prereq.sh"
PURPOSE = "sdn_node_prepare"
DRY_TIMEOUT = 180.0
APPLY_TIMEOUT = 600.0
MAX_KEEP = 64 * 1024            # output kept in the preview / result (the full output is hashed)
_TOKEN = re.compile(r"^([A-Za-z0-9._-]{1,64}@[A-Za-z0-9._-]{1,32})!([A-Za-z0-9._-]{1,64})$")
_NODE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,62}$")


class SdnPreview(BaseModel):
    model_config = ConfigDict(extra="forbid")
    ssh_session_id: UUID
    endpoint_id: UUID
    mode: Literal["apply", "undo"] = "apply"


class SdnPrepare(BaseModel):
    model_config = ConfigDict(extra="forbid")
    ssh_session_id: UUID
    endpoint_id: UUID
    preview_id: UUID
    bind_hash: str = Field(pattern=r"^[0-9a-f]{64}$")


def script_bytes() -> bytes:
    """Read per call (the approvers saw this sha256 in the preview; the apply re-hashes and refuses on any difference)."""
    return SCRIPT.read_bytes()


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def settings_for(db: Session, endpoint_id) -> dict:
    """The script's environment, from the ICS's records only. Raises LookupError with a fix when something is missing."""
    from ..network import store
    ep = db.execute(text("SELECT id, name, provision_token_id, allowed_nodes FROM endpoints WHERE id = :i AND detached_at IS NULL"),
                    {"i": str(endpoint_id)}).first()
    if ep is None:
        raise LookupError("endpoint not found")
    net = store.settings(db, ep.id)
    if net is None:
        raise LookupError("the endpoint has no network settings: plan network.endpoint.configure first (zone, address pool, ICS address)")
    m = _TOKEN.match(ep.provision_token_id or "")
    if not m:
        raise LookupError("the endpoint has no usable provision token id (user@realm!name)")
    return {"endpoint": ep.name, "nodes": list(ep.allowed_nodes or ()), "ZONE": net.zone, "SUPERNET": net.supernet, "NOSNAT": net.flows.ics_ip,
            "PVE_USER": m.group(1), "PVE_TOKEN": ep.provision_token_id}


def _env(st: dict, node: str) -> dict:
    return {"NODE": node, "ZONE": st["ZONE"], "SUPERNET": st["SUPERNET"], "PVE_USER": st["PVE_USER"], "PVE_TOKEN": st["PVE_TOKEN"], "NOSNAT": st["NOSNAT"]}


def cmd(env: dict, flag: str, script: bytes) -> T.Cmd:
    """`env K=V ... bash -s -- <flag>` with the script on stdin: fixed argv (shlex-quoted), no shell string built from input."""
    assert flag in ("--dry-run", "--apply", "--undo")
    return T.Cmd(f"sdn.prereq{flag}", ("env", *[f"{k}={env[k]}" for k in sorted(env)], "bash", "-s", "--", flag), stdin=script)


def _run(adm, c: T.Cmd, timeout: float) -> dict:
    from .client import SshError
    if adm.discarded:
        raise ProxmoxError("SSH credential was already discarded")
    try:
        r = adm.s.run(c, timeout=timeout)
    except SshError as e:
        raise ProxmoxError(f"{c.name}: {e}") from None
    adm.executed.append(c.name)
    out = r.out.decode("utf-8", "replace") + (("\n" + r.err) if r.err else "")
    return {"rc": r.rc, "output": out[-MAX_KEEP:], "output_sha256": _sha(out.encode()), "stopped": r.rc != 0}


def _node(adm, st: dict) -> str:
    from .actions import _cluster
    node = _cluster(adm)["local"]
    if not node or not _NODE.match(node):
        raise ProxmoxError("the SSH session's node is not a Proxmox cluster member")
    if st["nodes"] and node not in st["nodes"]:
        raise ProxmoxError(f"the SSH session reaches node {node}, which is outside the endpoint's node scope ({', '.join(st['nodes'])})")
    return node


def _bind(r, st: dict, node: str, mode: str, script_sha: str, dry: dict) -> tuple[dict, str]:
    bind = {"ssh": {"host": r.host, "port": r.port, "username": r.username, "host_key": r.hk_pinned}, "endpoint": st["endpoint"], "node": node,
            "mode": mode, "env": _env(st, node), "script_sha256": script_sha, "dry_run_sha256": dry["output_sha256"], "dry_run_rc": dry["rc"]}
    return bind, _sha(json.dumps(bind, sort_keys=True).encode())


def precheck(db: Session, action: str, p) -> dict:
    from ..actions import PlanError
    try:
        st = settings_for(db, p.endpoint_id)
    except LookupError as e:
        raise PlanError(409, str(e)) from None
    if not SCRIPT.is_file():
        raise PlanError(500, "the node preparation script is not installed with this ICS")
    extra = {"sdn_node_prepare": {"endpoint": st["endpoint"], "settings": {k: st[k] for k in ("ZONE", "SUPERNET", "NOSNAT", "PVE_USER", "PVE_TOKEN")},
                                  "script_sha256": _sha(script_bytes())}}
    if action == "provider.ssh.sdn_prepare":
        art = db.execute(text("SELECT plan_hash, data FROM provision_artifacts WHERE id = :i"), {"i": str(p.preview_id)}).first()
        if art is None or art.data.get("purpose") != PURPOSE:
            raise PlanError(404, "preview not found: run provider.ssh.sdn_preview first")
        if art.plan_hash != p.bind_hash:
            raise PlanError(409, "bind_hash does not match the stored preview")
        if str(art.data["ssh_session_id"]) != str(p.ssh_session_id) or str(art.data["endpoint_id"]) != str(p.endpoint_id):
            raise PlanError(409, "the preview was made for another SSH session or endpoint")
        if art.data["dry_run"]["stopped"]:
            raise PlanError(409, "the previewed dry run stopped (see its output): fix that on the node, then preview again")
        extra["sdn_node_prepare"].update({"mode": art.data["bind"]["mode"], "node": art.data["bind"]["node"],
                                          "dry_run_sha256": art.data["bind"]["dry_run_sha256"]})
    return extra


def _session(db: Session, m, plan):
    r = S.live(db, m.ssh_session_id)
    if str(r.created_by) != str(plan.requested_by) or str(r.customer_id) != str(plan.customer_id):
        raise ProxmoxError("SSH session does not belong to this plan's requester/customer")
    return r


def exec_preview(rt: Runtime, db: Session, m: SdnPreview, plan, known: list[str]) -> dict:
    from .actions import _connect
    r = _session(db, m, plan)
    st = settings_for(db, m.endpoint_id)
    script = script_bytes()
    adm = _connect(rt, db, r, known, f"job:{plan.id}")
    try:
        node = _node(adm, st)
        env = _env(st, node)
        dry = _run(adm, cmd(env, "--dry-run", script), DRY_TIMEOUT)
    finally:
        adm.discard()
    bind, bind_hash = _bind(r, st, node, m.mode, _sha(script), dry)
    data = {"purpose": PURPOSE, "ssh_session_id": str(r.id), "endpoint_id": str(m.endpoint_id), "bind": bind, "dry_run": dry}
    aid = prov._save_artifact(db, "plan", m.endpoint_id, bind_hash, data, plan.requested_by, plan.customer_id)
    audit.append(db, "provider.ssh.sdn_previewed", actor_name="worker", resource="endpoint", resource_id=str(m.endpoint_id),
                 details={"preview_id": aid, "bind_hash": bind_hash, "node": node, "mode": m.mode, "script_sha256": bind["script_sha256"],
                          "dry_run_rc": dry["rc"], "dry_run_sha256": dry["output_sha256"]})
    return {"preview_id": aid, "bind_hash": bind_hash, "node": node, "mode": m.mode, "settings": env, "script_sha256": bind["script_sha256"],
            "dry_run": dry, "ready": not dry["stopped"],
            "next": ("approve provider.ssh.sdn_prepare with this preview_id and bind_hash" if not dry["stopped"]
                     else "the dry run stopped: read its last lines, fix that on the node (or ask the owner), then preview again")}


def _readback(rt: Runtime, db: Session, endpoint_id, known: list[str]) -> dict:
    """The node's VNet guard attestation and the provision token's SDN privileges, read through the Proxmox API (not over SSH)."""
    from ..network import actions as na, store
    from ..providers.proxmox.sdn import SdnReader
    ep = db.execute(text("SELECT * FROM endpoints WHERE id = :i"), {"i": str(endpoint_id)}).first()
    net = store.settings(db, ep.id)
    out: dict = {}
    try:
        get, c = na._read_get(rt, ep, known)
        try:
            out["privileges"] = na.check_privileges(get, net.zone, [])
            zinfo = SdnReader(get, net.zone).zone_info()
        finally:
            c.close()
    except Exception as e:  # noqa: BLE001 - reported, never guessed
        out["privileges"], zinfo = {"ok": False, "error": type(e).__name__}, None
    out["node_guard"] = na.node_guard(rt, ep, net, known, zinfo)
    out["ok"] = bool(out["privileges"].get("ok")) and bool(out["node_guard"].get("ok"))
    return out


def exec_prepare(rt: Runtime, db: Session, m: SdnPrepare, plan, known: list[str]) -> dict:
    from .actions import _connect
    r = _session(db, m, plan)
    art = db.execute(text("SELECT plan_hash, data FROM provision_artifacts WHERE id = :i"), {"i": str(m.preview_id)}).first()
    if art is None or art.plan_hash != m.bind_hash or art.data.get("purpose") != PURPOSE:
        raise ProxmoxError("the approved preview is missing or does not match the approved hash")
    old = art.data["bind"]
    st = settings_for(db, m.endpoint_id)
    script = script_bytes()
    adm = None
    try:
        adm = _connect(rt, db, r, known, f"job:{plan.id}")
        node = _node(adm, st)
        dry = _run(adm, cmd(_env(st, node), "--dry-run", script), DRY_TIMEOUT)
        bind, bind_hash = _bind(r, st, node, old["mode"], _sha(script), dry)
        if bind_hash != m.bind_hash:
            what = sorted(k for k in bind if bind[k] != old.get(k))
            raise ProxmoxError("the node, the script or the settings changed since the preview was approved (the dry run differs): nothing was applied; "
                               f"preview again [changed: {', '.join(what)}]")
        if dry["stopped"]:
            raise ProxmoxError("the dry run stopped: nothing was applied")
        require_job_execution()
        res = _run(adm, cmd(_env(st, node), "--" + old["mode"], script), APPLY_TIMEOUT)
    except BaseException:
        db.rollback()
        with rt.session() as d2:
            audit.append(d2, "provider.ssh.sdn_failed", actor_name="worker", resource="endpoint", resource_id=str(m.endpoint_id),
                         details={"bind_hash": m.bind_hash, "commands_run": adm.executed if adm else []})
            S.wipe(d2, r.id, "used", "worker", "node preparation job failed")
            d2.commit()
        raise
    finally:
        if adm is not None:
            adm.discard()
    check = _readback(rt, db, m.endpoint_id, known) if old["mode"] == "apply" else None
    ok = res["rc"] == 0 and (check is None or check["ok"])
    audit.append(db, "provider.ssh.sdn_prepared", actor_name="worker", resource="endpoint", resource_id=str(m.endpoint_id),
                 details={"bind_hash": m.bind_hash, "node": node, "mode": old["mode"], "script_sha256": bind["script_sha256"], "rc": res["rc"],
                          "output_sha256": res["output_sha256"], "verified": check["ok"] if check else None, "admin_ssh_credential": "wiped"})
    S.wipe(db, r.id, "used", "worker", "node preparation job ended")
    if not ok:
        db.commit()           # the audit and the wipe stand; the job fails with the reason
        why = (f"the script exited with {res['rc']}" if res["rc"] != 0 else "the read-back failed: " +
               "; ".join((check["node_guard"].get("problems") or [])[:3] + ([] if check["privileges"].get("ok") else ["SDN privileges missing"])))
        raise ProxmoxError(f"node preparation on {node} did not complete ({why}). Output tail: {res['output'][-600:]}")
    return {"node": node, "mode": old["mode"], "rc": res["rc"], "output": res["output"], "output_sha256": res["output_sha256"], "verification": check,
            "admin_ssh_credential": "wiped"}
