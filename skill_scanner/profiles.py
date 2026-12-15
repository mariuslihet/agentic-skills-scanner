"""Strict operator profiles for capabilities, destinations, paths and dependencies."""
import ast
import fnmatch
import hashlib
import ipaddress
import json
import re
from pathlib import Path
from urllib.parse import urlsplit

import yaml
from .inventory import ManifestLoader, canonical, json_pairs

LIST_FIELDS = {"deny_capabilities", "allow_domains", "deny_domains", "deny_paths", "deny_rules", "deny_dependencies", "trusted_signers"}
BOOL_FIELDS = {"require_gpu_review", "deny_dynamic_egress", "require_signature", "require_advisory_check", "require_local_artifacts", "require_npm_artifacts", "deny_nonpublic_destinations", "require_go_artifacts"}


def load_profile(path):
    raw = Path(path).read_text(encoding="utf-8")
    value = json.loads(raw, object_pairs_hook=json_pairs) if Path(path).suffix == ".json" else yaml.load(raw, Loader=ManifestLoader)
    if not isinstance(value, dict) or set(value) - (LIST_FIELDS | BOOL_FIELDS | {"name", "version"}):
        raise ValueError("Profile contains unsupported fields or is not an object")
    if value.get("version") != 1 or not isinstance(value.get("name"), str) or not value["name"].strip():
        raise ValueError("Profile requires version 1 and a non-empty name")
    for key in LIST_FIELDS & value.keys():
        if not isinstance(value[key], list) or not all(isinstance(s, str) and s.strip() and len(s) <= 300 for s in value[key]):
            raise ValueError("Profile field must contain non-empty strings: " + key)
    for key in BOOL_FIELDS & value.keys():
        if not isinstance(value[key], bool): raise ValueError("Profile field must be boolean: " + key)
    for pattern in value.get("allow_domains", []) + value.get("deny_domains", []):
        host = pattern.removeprefix("*.")
        if not re.fullmatch(r"[A-Za-z0-9._-]+", host) or "*" in host or host.startswith("."):
            raise ValueError("Domain patterns must be exact hosts or *.subdomain patterns")
    if "trusted_signers" in value:
        if not value.get("require_signature") or not value["trusted_signers"] or any(not re.fullmatch(r"[0-9a-f]{64}", k) for k in value["trusted_signers"]):
            raise ValueError("Trusted signers require mandatory signatures and explicit SHA-256 public-key pins")
    return {"configuration": value, "sha256": hashlib.sha256(canonical(value)).hexdigest()}


def domain_matches(host, pattern):
    host, pattern = host.rstrip(".").lower(), pattern.rstrip(".").lower()
    return (host.endswith(pattern[1:]) and host != pattern[2:]) if pattern.startswith("*.") else host == pattern


def address_scope(host):
    """Classify literal destinations only; never resolve hostnames or send traffic."""
    host = host.casefold().rstrip(".")
    if host == "localhost" or host.endswith(".localhost"):
        return "loopback"
    if host.endswith((".local", ".internal")):
        return "local-name"
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        # URL clients can accept inet-style abbreviated, decimal, octal and hex IPv4.
        parts = host.split(".")
        if not 1 <= len(parts) <= 4 or not all(re.fullmatch(r"(?:0x[0-9a-f]+|[0-9]+)", p) for p in parts):
            return "hostname"
        try:
            values = [int(p[2:], 16) if p.startswith("0x") else int(p, 8) if len(p) > 1 and p.startswith("0") else int(p)
                      for p in parts]
            if any(value > 255 for value in values[:-1]) or values[-1] >= 1 << (8 * (5 - len(values))):
                return "invalid-literal"
            number = values[-1] + sum(value << (8 * (3 - i)) for i, value in enumerate(values[:-1]))
            address = ipaddress.IPv4Address(number)
        except ValueError:
            return "invalid-literal"
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    for field in ("loopback", "link_local", "unspecified", "multicast", "reserved", "private"):
        if getattr(address, "is_" + field):
            return field.replace("_", "-")
    return "public" if address.is_global else "nonpublic"


def endpoints(bundle):
    records = []
    for path, body in sorted(bundle["bodies"].items()):
        for match in re.finditer(r"\bhttps?://[^\s<>\"'`]+", body, re.I):
            try:
                parsed = urlsplit(match.group())
                host = parsed.hostname
            except ValueError: host = None
            if host:
                host = host.lower().rstrip(".")
                records.append({"host": host, "path": path, "line": body.count("\n", 0, match.start()) + 1,
                                "address_scope": address_scope(host), "credentials": parsed.username is not None or parsed.password is not None})
    return records


def profile_findings(bundle, assessment, profile):
    config = profile["configuration"]
    result, seen = [], set()

    def add(rule, path, detail, line=1):
        identity = (rule, path, line, detail)
        if identity in seen: return
        seen.add(identity)
        result.append({"rule": rule, "path": path, "line": line, "column": 1, "severity": "HIGH", "category": "policy", "detail": detail, "mandatory": True, "trace": [], "snippet": "", "node": "profile", "remediation": "Remove the prohibited behavior or use an explicitly reviewed operator profile."})

    for capability in assessment["permissions"]["observed"]:
        if any(fnmatch.fnmatchcase(capability, p) for p in config.get("deny_capabilities", [])):
            add("profile-capability-denied", "(bundle)", "Operator profile denies observed capability: " + capability)
    for finding in assessment["findings"]:
        if any(fnmatch.fnmatchcase(finding["rule"], p) for p in config.get("deny_rules", [])):
            add("profile-rule-denied", finding["path"], "Operator profile denies rule: " + finding["rule"], finding["line"])
    for endpoint in endpoints(bundle):
        host = endpoint["host"]
        if config.get("deny_nonpublic_destinations") and endpoint["address_scope"] not in {"hostname", "public"}:
            add("profile-nonpublic-egress", endpoint["path"], "Endpoint is a nonpublic literal or local destination: " + host, endpoint["line"])
        denied = any(domain_matches(host, p) for p in config.get("deny_domains", []))
        outside = "allow_domains" in config and not any(domain_matches(host, p) for p in config["allow_domains"])
        if denied or outside:
            add("profile-egress-denied", endpoint["path"], "Endpoint host is outside the operator's egress policy: " + host, endpoint["line"])
    for component in assessment.get("dependencies", {}).get("components", []):
        identity = component["ecosystem"] + ":" + component["name"] + "@" + (component["version"] or "unresolved")
        if any(fnmatch.fnmatchcase(identity, p) for p in config.get("deny_dependencies", [])):
            add("profile-dependency-denied", component["sources"][0], "Operator profile denies dependency identity: " + identity)
    for path, body in sorted(bundle["bodies"].items()):
        for i, line in enumerate(body.splitlines(), 1):
            literals = [m.group(1).replace("\\\\", "/").replace("\\", "/") for m in re.finditer(r"['\"]([^'\"\r\n]+)['\"]", line)]
            for literal in literals:
                if any(fnmatch.fnmatchcase(literal.casefold(), p.replace("\\", "/").casefold()) for p in config.get("deny_paths", [])):
                    add("profile-path-denied", path, "A literal path matches a denied path pattern", i)
        if config.get("deny_dynamic_egress") and path.endswith(".py"):
            try: tree = ast.parse(body)
            except SyntaxError: continue
            aliases, constants = {}, {}
            for n in tree.body:
                if isinstance(n, ast.Import):
                    for alias in n.names: aliases[alias.asname or alias.name.split(".")[0]] = alias.name if alias.asname else alias.name.split(".")[0]
                elif isinstance(n, ast.ImportFrom):
                    for alias in n.names: aliases[alias.asname or alias.name] = (n.module or "") + "." + alias.name
                elif isinstance(n, ast.Assign) and isinstance(n.value, ast.Constant) and isinstance(n.value.value, str):
                    for t in n.targets:
                        if isinstance(t, ast.Name): constants[t.id] = n.value.value
            def dotted(n):
                if isinstance(n, ast.Name): return aliases.get(n.id, n.id)
                if isinstance(n, ast.Attribute): return dotted(n.value) + "." + n.attr
                return ""
            for n in ast.walk(tree):
                if not isinstance(n, ast.Call): continue
                name = dotted(n.func)
                if not (name.startswith(("requests.", "httpx.")) and name.rsplit(".", 1)[-1] in {"get", "post", "put", "delete", "patch", "head", "request"} or name in {"urllib.request.urlopen", "urllib.request.Request"}): continue
                position = 1 if name.endswith(".request") else 0
                target = n.args[position] if len(n.args) > position else next((k.value for k in n.keywords if k.arg in {"url", "fullurl"}), None)
                value = target.value if isinstance(target, ast.Constant) else constants.get(target.id) if isinstance(target, ast.Name) else None
                if not isinstance(value, str) or not value.startswith(("http://", "https://")):
                    add("profile-dynamic-egress", path, "Network call target is not a statically resolved HTTP(S) literal: " + name, n.lineno)
    return result
