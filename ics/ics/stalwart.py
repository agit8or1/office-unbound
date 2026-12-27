"""Stalwart Community domain inventory and non-mutating deployment preview."""
import re

METHOD = "x:Domain/get"
LIMIT = 1024 * 1024


def domain(value: str) -> str:
    if not isinstance(value, str) or not value.isascii() or len(value) > 253:
        raise ValueError
    labels = value.lower().split(".")
    if len(labels) < 2 or labels[-1].isdigit() or any(
        not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
        for label in labels
    ):
        raise ValueError
    return value.lower()


def inventory(reply: dict) -> set[str]:
    ((method, data, tag),) = reply["methodResponses"]
    if method != METHOD or tag != "inventory" or data.get("notFound"):
        raise ValueError
    if not isinstance(data["list"], list):
        raise ValueError
    names = set()
    for row in data["list"]:
        aliases = row.get("aliases", [])
        if not isinstance(aliases, list):
            raise ValueError
        for value in [row["name"], *aliases]:
            name = domain(value)
            if name in names:
                raise ValueError
            names.add(name)
    if not names:
        raise ValueError
    return names


def request_body() -> dict:
    args = {"ids": None, "properties": ["id", "name", "aliases"]}
    return {"using": ["urn:ietf:params:jmap:core", "urn:stalwart:jmap"],
            "methodCalls": [[METHOD, args, "inventory"]]}


def preview(customer_id, deployment_id, primary: str) -> dict:
    name = domain(primary)
    return {"customer_id": str(customer_id), "deployment_id": str(deployment_id),
            "instance_key": f"stalwart-{customer_id}-{deployment_id}",
            "domains": [name], "mode": "preview", "cutover_allowed": False,
            "inventory_permissions": ["sysDomainGet"], "create_permissions": ["sysDomainCreate"],
            "domain_create": {"using": request_body()["using"], "methodCalls": [
                ["x:Domain/set", {"create": {"primary": {"name": name}}}, "provision"]
            ]}}
