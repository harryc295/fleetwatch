"""Pure logic: drift diffing and policy evaluation.

No I/O, no database, no network — everything here is testable with plain dicts.
"""

from fnmatch import fnmatch

# Fields of a tool definition that count as its approved contract.
# A silent change to any of these after approval is a rug-pull candidate.
CONTRACT_FIELDS = ("description", "input_schema")


def diff_tool_schemas(baseline: list[dict], current: list[dict]) -> list[dict]:
    """Diff two tool lists keyed by tool name.

    Each tool dict has at least "name", plus the CONTRACT_FIELDS.
    Returns a list of change records; an empty list means no drift.
    """
    base = {t["name"]: t for t in baseline}
    cur = {t["name"]: t for t in current}

    changes = []
    for name in sorted(base.keys() - cur.keys()):
        changes.append({"tool": name, "change": "removed", "before": base[name], "after": None})
    for name in sorted(cur.keys() - base.keys()):
        changes.append({"tool": name, "change": "added", "before": None, "after": cur[name]})
    for name in sorted(base.keys() & cur.keys()):
        fields = [f for f in CONTRACT_FIELDS if base[name].get(f) != cur[name].get(f)]
        if fields:
            changes.append({
                "tool": name,
                "change": "modified",
                "fields": fields,
                "before": {f: base[name].get(f) for f in fields},
                "after": {f: cur[name].get(f) for f in fields},
            })
    return changes


def evaluate_policy(policy: dict, servers: list[dict], agents: list[dict]) -> list[dict]:
    """Evaluate an org policy against a registry snapshot.

    policy: parsed policy document (see policies/policy.json).
    servers: [{"name", "status", "tools": [{"name", "capabilities": [...]}]}]
    agents:  [{"name", "tools": [{"name", "server", "capabilities": [...]}]}]

    Returns a list of violation records; empty means compliant.
    """
    violations = []
    allowed = policy.get("allowed_servers", ["*"])
    denied = policy.get("denied_servers", [])
    denied_tools = policy.get("denied_tools", [])

    for s in servers:
        if any(fnmatch(s["name"], p) for p in denied):
            violations.append({
                "rule": "denied_server",
                "subject": s["name"],
                "detail": f"server matches deny pattern in policy: {denied}",
            })
        elif not any(fnmatch(s["name"], p) for p in allowed):
            violations.append({
                "rule": "server_not_allowlisted",
                "subject": s["name"],
                "detail": f"server matches no allow pattern: {allowed}",
            })
        for t in s.get("tools", []):
            hit = next((p for p in denied_tools if fnmatch(t["name"], p)), None)
            if hit:
                violations.append({
                    "rule": "denied_tool",
                    "subject": f'{s["name"]}/{t["name"]}',
                    "detail": f"tool matches deny pattern {hit!r}",
                })

    # Lethal-trifecta style checks: an agent whose granted tools together
    # cover a forbidden capability combination is a standing exfil risk,
    # regardless of whether any single tool is dangerous on its own.
    for a in agents:
        caps = set()
        for t in a.get("tools", []):
            caps |= set(t.get("capabilities", []))
        for combo in policy.get("forbidden_capability_combos", []):
            need = set(combo["all_of"])
            if need <= caps:
                violations.append({
                    "rule": combo["name"],
                    "subject": a["name"],
                    "detail": f"agent's granted tools jointly hold {sorted(need)}",
                })
    return violations
