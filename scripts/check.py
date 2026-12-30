#!/usr/bin/env python3
import ipaddress
import json
import re
import sys
from pathlib import Path

TEXT_KEYS = {"name", "description", "denied-remote-notes"}
DENIED_KEYS = {
    "denied-remote-domains": "name",
    "denied-remote-hosts": "name",
    "denied-remote-addresses": "address",
}
REMOTE_KEYS = {"remote", "remote-addresses", "remote-hosts", "remote-domains"}
REMOTE_VALUES = {"any", "local-net", "multicast", "broadcast", "bonjour", "bpf"}
CHOICES = {
    "action": {"allow", "deny", "ask"},
    "direction": {"incoming", "outgoing"},
    "priority": {"regular", "high"},
}
RULE_KEYS = (
    {"process", "via", "disabled", "ports", "protocol", "notes"}
    | set(CHOICES)
    | REMOTE_KEYS
)
LABEL = r"[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?"
NAME = re.compile(rf"{LABEL}(\.{LABEL})+")
PRIVATE_NAME = re.compile(
    r"\.(ts\.net|local|lan|internal|intranet|corp|home|home\.arpa)$"
)
PRIVATE_NAME_IN_TEXT = re.compile(
    r"[\w-]\.(ts\.net|local|lan|internal|intranet|corp|home|home\.arpa)(?![\w-]|\.\w)",
    re.IGNORECASE,
)
ADDRESS_IN_TEXT = re.compile(
    r"(?<![\w.:])(\d{1,3}(?:\.\d{1,3}){3}(?!\.?\d)|[0-9a-f]*:[0-9a-f:]*:[0-9a-f]*)",
    re.IGNORECASE,
)
PRIVATE_NETWORKS = [
    ipaddress.ip_network(network)
    for network in (
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "::1/128",
        "2001:db8::/32",
        "fc00::/7",
        "fe80::/10",
    )
]
PRIVATE_TEXT = re.compile(
    r"/Users/|/home/|\.ts\.net\b|[\w.+-]+@[\w-]+\.[a-z]{2,}", re.IGNORECASE
)
SHARED_PLATFORMS = {
    "amazonaws.com",
    "app.lhr.life",
    "azurewebsites.net",
    "blob.core.windows.net",
    "bonto.page",
    "cloudfront.net",
    "ddns.net",
    "duckdns.org",
    "firebaseapp.com",
    "github.io",
    "herokuapp.com",
    "icp0.io",
    "lhr.life",
    "netlify.app",
    "ngrok-free.app",
    "ngrok.io",
    "nip.io",
    "onrender.com",
    "pages.dev",
    "r2.dev",
    "raw.icp0.io",
    "s3.amazonaws.com",
    "sslip.io",
    "surge.sh",
    "theworkpc.com",
    "trycloudflare.com",
    "vercel.app",
    "web.app",
    "workers.dev",
}
DEFAULTS = {
    "via": "any",
    "ports": "any",
    "protocol": "any",
    "direction": "outgoing",
    "priority": "regular",
    "disabled": False,
}
PORTS = re.compile(r"\d+(-\d+)?(\s*,\s*\d+(-\d+)?)*")


def check_name(value):
    if not isinstance(value, str) or not NAME.fullmatch(value):
        return [f"{value!r} is not a lower-case host or domain name"]
    if PRIVATE_NAME.search(value):
        return [f"{value!r} is a private name, and this repository is public"]
    return []


def check_address(value):
    if not isinstance(value, str):
        return [f"{value!r} is not an address"]
    try:
        if "-" in value:
            first, last = (ipaddress.ip_address(p.strip()) for p in value.split("-"))
            if first.version != last.version or first > last:
                return [f"{value!r} is not a valid range"]
        else:
            network = ipaddress.ip_network(value.strip())
            first, last = network[0], network[-1]
    except ValueError:
        return [f"{value!r} is not an address or range"]
    if not (first.is_global and last.is_global) or any(
        first <= network[-1] and network[0] <= last
        for network in PRIVATE_NETWORKS
        if network.version == first.version
    ):
        return [f"{value!r} includes addresses that are not public"]
    return []


def check_text(value):
    errors = []
    if PRIVATE_NAME_IN_TEXT.search(value):
        errors.append(f"{value!r} contains a private name")
    for match in ADDRESS_IN_TEXT.finditer(value):
        try:
            address = ipaddress.ip_address(match.group())
        except ValueError:
            continue
        if not address.is_global:
            errors.append(f"{value!r} contains a private address")
    return errors


def check_list(values, check):
    if not isinstance(values, list) or not values:
        return ["expected a list with at least one entry"]
    errors = [error for value in values for error in check(value)]
    seen = set()
    for value in map(str, values):
        if value in seen:
            errors.append(f"{value!r} is listed twice")
        seen.add(value)
    return errors


def rule_scope(rule):
    return json.dumps(
        {
            key: value
            for key, value in rule.items()
            if key != "notes" and key not in REMOTE_KEYS and value != DEFAULTS.get(key)
        },
        sort_keys=True,
    )


BLOCK_ALL = rule_scope({"action": "deny", "process": "any"})


def named_remotes(group):
    sources = [("", BLOCK_ALL, "denied-remote-", group)]
    rules = group.get("rules")
    for number, rule in enumerate(rules if isinstance(rules, list) else [], 1):
        if isinstance(rule, dict):
            sources.append((f"rule {number}", rule_scope(rule), "remote-", rule))
    for place, scope, prefix, source in sources:
        for kind in ("domains", "hosts"):
            values = source.get(prefix + kind, [])
            for name in values if isinstance(values, list) else [values]:
                if isinstance(name, str):
                    yield place or prefix + kind, scope, kind, name


def check_overlaps(entries):
    entries = list(entries)
    first = {}
    for place, scope, kind, name in entries:
        first.setdefault((scope, kind, name), place)
    errors = []
    for place, scope, kind, name in entries:
        if kind == "domains" and scope == BLOCK_ALL and name in SHARED_PLATFORMS:
            errors.append(
                f"{place}: {name!r} is a shared platform, so list the exact host"
            )
        same = first[scope, kind, name]
        if same != place:
            errors.append(f"{place}: {name!r} is already in {same}")
            continue
        labels = name.split(".")
        start = 1 if kind == "domains" else 0
        for parent in (".".join(labels[i:]) for i in range(start, len(labels))):
            wider = first.get((scope, "domains", parent))
            if wider:
                errors.append(
                    f"{place}: {name!r} is already covered by {parent!r} in {wider}"
                )
                break
    return errors


def check_ports(value):
    if value == "any":
        return []
    if not isinstance(value, str) or not PORTS.fullmatch(value):
        return [f"ports {value!r} is not a port, range or list"]
    for part in value.split(","):
        ends = [int(end) for end in part.split("-")]
        if ends != sorted(ends) or ends[0] < 1 or ends[-1] > 65535:
            return [f"ports {value!r} is out of range"]
    return []


def check_rule(rule):
    if not isinstance(rule, dict):
        return ["expected a dictionary"]
    errors = [f"unknown key {key!r}" for key in sorted(set(rule) - RULE_KEYS)]
    if "action" not in rule:
        errors.append("action is missing")
    for key, allowed in CHOICES.items():
        if key in rule and rule[key] not in sorted(allowed):
            errors.append(f"{key} {rule[key]!r} is not one of {sorted(allowed)}")
    for key in ("process", "via"):
        value = rule.get(key, "any" if key == "via" else None)
        if not isinstance(value, str) or not (
            value == "any" or value.startswith(("/", "identifier."))
        ):
            errors.append(f"{key} must be 'any', a full path or identifier.TEAM/ID")
    if "disabled" in rule and not isinstance(rule["disabled"], bool):
        errors.append("disabled must be true or false")
    for key in ("protocol", "notes"):
        if key in rule and not isinstance(rule[key], str):
            errors.append(f"{key} must be a string")
    if isinstance(rule.get("notes"), str):
        errors += check_text(rule["notes"])
    if "ports" in rule:
        errors += check_ports(rule["ports"])

    remotes = sorted(REMOTE_KEYS & set(rule))
    if len(remotes) != 1:
        return errors + [f"expected exactly one remote key, found {len(remotes)}"]
    key, value = remotes[0], rule[remotes[0]]
    if key == "remote":
        if value not in sorted(REMOTE_VALUES):
            errors.append(f"remote {value!r} is not one of {sorted(REMOTE_VALUES)}")
    elif key == "remote-addresses":
        if isinstance(value, str):
            errors += check_list(
                [part.strip() for part in value.split(",")], check_address
            )
        else:
            errors.append("remote-addresses must be a string")
    else:
        errors += check_list([value] if isinstance(value, str) else value, check_name)

    if rule.get("process") == "any" and value == "any":
        if rule.get("action") == "allow":
            errors.append("allows every process to reach every server")
        elif (
            rule.get("action") == "deny"
            and rule.get("direction") != "incoming"
            and rule.get("ports", "any") == "any"
            and rule.get("protocol", "any") == "any"
        ):
            errors.append("cuts every process off from every server")
    return errors


def unique_keys(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("a key appears twice in one dictionary")
    return result


def check_lsrules(text):
    try:
        group = json.loads(text, object_pairs_hook=unique_keys)
    except ValueError as error:
        return [f"invalid JSON: {error}"]
    if not isinstance(group, dict):
        return ["expected a dictionary"]
    known = TEXT_KEYS | set(DENIED_KEYS) | {"rules"}
    errors = [f"unknown key {key!r}" for key in sorted(set(group) - known)]
    for key in ("name", "description"):
        if not isinstance(group.get(key), str) or not group[key].strip():
            errors.append(f"{key} is missing")
    for key in sorted(TEXT_KEYS & set(group)):
        if isinstance(group[key], str):
            errors += check_text(group[key])
    if not ({"rules"} | set(DENIED_KEYS)) & set(group):
        errors.append("contains no rules")
    for key, kind in DENIED_KEYS.items():
        if key in group:
            check = check_name if kind == "name" else check_address
            errors += [f"{key}: {e}" for e in check_list(group[key], check)]
    rules = group.get("rules", [])
    if not isinstance(rules, list):
        return errors + ["rules must be a list"]
    for number, rule in enumerate(rules, 1):
        errors += [f"rule {number}: {error}" for error in check_rule(rule)]
        if rule in rules[: number - 1]:
            errors.append(f"rule {number}: repeats an earlier rule")
    return errors + check_overlaps(named_remotes(group))


def check_blocklist(text):
    names = text.split()
    return check_list(names, check_name) + check_overlaps(
        ("blocklist", BLOCK_ALL, "domains", name) for name in names
    )


def check_content(suffix, text):
    if suffix == ".lsrules":
        errors = check_lsrules(text)
    elif suffix == ".txt":
        errors = check_blocklist(text)
    else:
        return ["expected a .lsrules or .txt file"]
    match = PRIVATE_TEXT.search(text)
    if match:
        errors.append(f"contains private text {match.group()!r}")
    return errors


def main():
    root = Path(__file__).resolve().parent.parent
    paths = [
        path
        for folder in ("rules", "blocklists")
        for path in sorted((root / folder).rglob("*"))
        if path.is_file()
    ]
    if not paths:
        print("no rule files found", file=sys.stderr)
        return 1
    failed = False
    for path in paths:
        errors = check_content(path.suffix, path.read_text(encoding="utf-8"))
        failed = failed or bool(errors)
        print(f"{'FAIL' if errors else 'ok'} {path.relative_to(root)}")
        for error in errors:
            print(f"  {error}")
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
