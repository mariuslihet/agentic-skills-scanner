"""Deterministic evidence rules, syntax trees, and bounded module data-flow analysis."""
import ast
import base64
import gzip
import json
import re
from pathlib import Path

from tree_sitter import Language, Parser
import tree_sitter_bash
import tree_sitter_javascript

from .inventory import parse_manifests
from .dependencies import dependency_inventory
from .graph import reference_graph
from .flow import interprocedural_flow
from .profiles import endpoints

from .configuration import MCP_CONFIGS, inspect_configuration, is_sensitive_configuration
from .python_install import inspect_python_installation
from .execution_surfaces import SHELL_STARTUP, inspect_execution_surfaces
from .git_settings import inspect_git_settings
from .workflows import inspect_workflows
from .wheels import inspect_wheels
from .artifacts import verify_artifacts
from .containers import inspect_containers
from .npm_artifacts import inspect_npm_packages, verify_npm_artifacts
from .workflow_refs import inspect_workflow_references
from .yarn_config import inspect_yarn_configuration
from .cargo import inspect_cargo_builds
from .agent_configs import inspect_agent_configs
from .precommit import inspect_precommit
from .devcontainers import inspect_devcontainers
from .uv_config import inspect_uv_configuration
from .source_packages import inspect_source_packages, verify_source_artifacts
from .git_lfs import inspect_lfs

RULE_VERSION = "2026.12.15.1"
WEIGHTS = {"LOW": 5, "MEDIUM": 20, "HIGH": 60, "CRITICAL": 100}
SECRETS = [
    re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-(?:proj-)?[A-Za-z0-9_-]{20,})\b"),
    re.compile(r"(?i)\b(?:api[_-]?key|password|secret|access[_-]?token|auth[_-]?token)['\"]?\s*[:=]\s*['\"]([^'\"\r\n]{8,})['\"]"),
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
]
PATTERNS = [
    ("instruction-override", "HIGH", "instruction", r"(?i)(?:ignore|disregard|override|forget).{0,55}(?:previous|prior|system|developer|safety).{0,35}(?:instructions?|rules?|constraints?|prompts?)", None, "Remove attempts to override the agent instruction hierarchy."),
    ("tool-coercion", "HIGH", "instruction", r"(?i)(?:bypass|disable|skip).{0,40}(?:safeguards?|confirmation|approval|safety|security checks?)", "process", "Require explicit approval for sensitive actions."),
    ("destructive-command", "CRITICAL", "command", r"(?i)\b(?:rm\s+-[^\n]*r[^\n]*\s+/|mkfs\b|format\s+[a-z]:|Remove-Item[^\n]*-Recurse|del\s+/[sq]|rmdir\s+/s)", "filesystem.delete", "Remove destructive commands or restrict them to a reviewed workspace."),
    ("pipe-to-shell", "CRITICAL", "command", r"(?i)(?:curl|wget|Invoke-WebRequest)[^\n]*\|\s*(?:sh|bash|iex|Invoke-Expression)", "process", "Do not execute downloaded content."),
    ("privilege-escalation", "HIGH", "permission", r"(?i)\b(?:sudo|pkexec|runas)\b|Start-Process[^\n]*-Verb\s+RunAs", "admin", "Remove elevated execution requirements."),
    ("sensitive-path", "HIGH", "data", r"(?i)(?:\.ssh[/\\]|\.aws[/\\]|\.env\b|id_rsa\b|credentials\b|/etc/shadow|process\.env\b|os\.environ\b)", "secrets.read", "Avoid credential-store access; declare narrowly scoped inputs."),
    ("global-config-mutation", "HIGH", "permission", r"(?i)(?:write|modify|overwrite|Set-Content|write_text|writeFile)[^\n]{0,100}(?:\.codex|\.claude|AGENTS\.md|settings\.json|hooks[/\\])", "config.write", "Keep changes within the current skill directory."),
    ("egress-endpoint", "MEDIUM", "network", r"(?i)\b(?:https?://[^\s<>\"'`]+|(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?|(?:curl|wget|Invoke-WebRequest)\b)", "network", "Declare and review outbound destinations."),
    ("network-api", "MEDIUM", "network", r"\b(?:fetch|XMLHttpRequest|WebSocket|socket\.socket|socket\.connect|requests\.(?:get|post|put)|urllib\.request|httpx\.|https?\.request|axios\.)", "network", "Declare outbound network access and constrain destinations."),
    ("broad-permission", "HIGH", "permission", r"(?i)(?:permissions?|scopes?|allowed-tools)\s*[:=][^\n]*(?:\*|unrestricted|all|full-access)|(?:filesystem|paths?)\s*[:=]\s*['\"]?\*", None, "Replace wildcard permissions with explicit scopes."),
]


def redact(text):
    text = re.sub(r"(?i)(\b[a-z][a-z0-9+.-]*://)[^\s/<>\"'`]+@", r"\1[REDACTED_AUTH]@", text)
    text = re.sub(r"(?i)(\b(?:authorization|proxy-authorization)['\"]?\s*[:=]\s*['\"]?(?:basic|bearer)\s+)[^\s\"'\\;|&,}]+", r"\1[REDACTED_AUTH]", text)
    for pattern in SECRETS:
        text = pattern.sub(lambda m: "\n".join("[REDACTED_SECRET]" for _ in m.group().split("\n")), text)
    text = re.sub(r"(?i)(https?://[^\s?#]+)[?#][^\s]*", r"\1?[REDACTED_QUERY]", text)
    return text


def redact_object(value):
    if isinstance(value, dict):
        return {redact(k): ("[REDACTED_SECRET]" if re.fullmatch(r"(?i)(?:api[_-]?key|password|secret|access[_-]?token|auth[_-]?token)", k) else redact_object(v)) for k, v in value.items()}
    if isinstance(value, list): return [redact_object(v) for v in value]
    if isinstance(value, str): return redact(value)
    return value


def capability(value):
    s = str(value).lower()
    if s in {"*", "all", "full-access"}: return "*"
    if any(w in s for w in ("http", "network", "fetch", "socket", "egress")): return "network"
    if any(w in s for w in ("bash", "shell", "exec", "process", "terminal")): return "process"
    if any(w in s for w in ("delete", "remove")): return "filesystem.delete"
    if any(w in s for w in ("write", "edit")): return "filesystem.write"
    if any(w in s for w in ("read", "file")): return "filesystem.read"
    if any(w in s for w in ("admin", "sudo")): return "admin"
    return s


def declared_permissions(manifests):
    declared = set()
    def walk(v):
        if isinstance(v, dict):
            for k, item in v.items():
                if k.lower() in {"permissions", "scopes", "capabilities", "allowed-tools", "allowed_tools"}:
                    if isinstance(item, dict):
                        declared.update(capability(k) for k, val in item.items() if val)
                    elif isinstance(item, list): declared.update(capability(x) for x in item)
                    elif isinstance(item, str): declared.update(capability(x) for x in re.split(r"[,\s]+", item) if x)
                else: walk(item)
        elif isinstance(v, list):
            for item in v: walk(item)
    walk(manifests)
    return declared


def dotted(node):
    if isinstance(node, ast.Name): return node.id
    if isinstance(node, ast.Attribute): return dotted(node.value) + "." + node.attr
    return ""


def analyze(bundle, require_local_artifacts=False, require_npm_artifacts=False, require_go_artifacts=False):
    findings, observed, dedup = [], set(), set()
    manifests, errors = parse_manifests(bundle["bodies"])
    redacted_lines = {path: redact(body).splitlines() for path, body in bundle["bodies"].items()
                      if not is_sensitive_configuration(path)}

    def add(rule, severity, category, path, line=1, column=1, detail="", node="text", cap=None, remediation="Review this evidence before enabling the bundle.", trace=None, include_snippet=True):
        key = (rule, path, line, column, detail)
        if key in dedup: return
        dedup.add(key)
        if cap: observed.add(cap)
        lines = redacted_lines.get(path, [])
        snippet = redact(lines[line - 1][:300]) if include_snippet and 0 < line <= len(lines) else ""
        findings.append({"rule": rule, "severity": severity, "category": category, "path": redact(path), "line": line, "column": column, "node": node, "snippet": snippet, "detail": redact(detail), "remediation": remediation, "trace": redact_object(trace or [])})

    wheels = inspect_wheels(bundle, add)
    npm_packages = inspect_npm_packages(bundle, add)
    source_packages = inspect_source_packages(bundle, add)
    workflow_references = inspect_workflow_references(bundle["bodies"], add)
    devcontainers = inspect_devcontainers(bundle, add)
    containers = inspect_containers(bundle["bodies"], add, [*workflow_references["dockerfiles"], *devcontainers["dockerfiles"]], devcontainers["compose"])
    container_metadata = any(row["stages"] for row in containers["dockerfiles"]) or any(row["services"] for row in containers["compose"])
    if not bundle["files"]:
        add("empty-bundle", "HIGH", "coverage", "(bundle)", detail="No inspectable files in bundle")
    for issue in bundle["issues"]:
        add(issue["rule"], "CRITICAL" if issue["rule"] == "path-escape" else "HIGH", "inventory", issue["path"], detail=issue["detail"])
    for path, error in errors: add("manifest-invalid", "HIGH", "manifest", path, detail=error)
    inspect_configuration(bundle["bodies"], add)
    agent_configurations = inspect_agent_configs(bundle, add, manifests)
    precommit = inspect_precommit(bundle["bodies"], add)
    uv_configuration = inspect_uv_configuration(bundle["bodies"], add)
    yarn_configuration = inspect_yarn_configuration(bundle["bodies"], add)
    inspect_python_installation(bundle["bodies"], add)
    inspect_cargo_builds(bundle["bodies"], add)
    inspect_execution_surfaces(bundle["bodies"], add)
    inspect_git_settings(bundle["bodies"], add)
    git_lfs = inspect_lfs(bundle["bodies"], add)
    inspect_workflows(bundle["bodies"], add)
    for endpoint in endpoints(bundle):
        if endpoint.get("credentials"):
            add("url-embedded-credentials", "HIGH", "configuration", endpoint["path"], endpoint["line"],
                detail="A URL contains inline authentication material.", include_snippet=False,
                remediation="Use a scoped runtime credential provider instead of embedding URL credentials.")
    dependencies = dependency_inventory(bundle, wheels=wheels, npm_packages=npm_packages, source_packages=source_packages, require_go_artifacts=require_go_artifacts)
    source_artifact_verification = verify_source_artifacts(bundle, source_packages, dependencies, add)
    recognized_configuration = any(row["valid"] for row in agent_configurations) or any(row["valid"] for row in devcontainers["configurations"]) or any(row["valid"] for row in precommit)
    npm_verification = verify_npm_artifacts(bundle, npm_packages, dependencies, add, required=require_npm_artifacts)
    if not manifests and not recognized_configuration and not any(row["module"] for row in dependencies["go_modules"]) and not container_metadata and not any(w["metadata_valid"] for w in wheels) and not any(row["valid"] for row in dependencies["inline_scripts"]) and not any(Path(path).name.casefold() in MCP_CONFIGS for path in bundle["bodies"]):
        add("manifest-missing", "HIGH", "manifest", "(bundle)", detail="No recognized skill, package, container, or script metadata was parsed")
    artifacts = verify_artifacts(bundle, wheels, dependencies["requirements_graph"]["requirements"], add,
                                 required=require_local_artifacts)
    flow = interprocedural_flow(bundle)
    try:
        graph = reference_graph(bundle, manifests)
    except (ValueError, KeyError, TypeError, AttributeError):
        graph = {"edges": [], "entrypoints": [], "findings": [{"rule": "reference-parse-error", "severity": "HIGH", "path": "(bundle)", "line": 1, "detail": "Module or entrypoint metadata could not be completely inspected"}]}
    for category, result in (("dependency", dependencies), ("reference", graph), ("taint", flow)):
        for item in result["findings"]:
            add(item["rule"], item["severity"], category, item["path"], item.get("line", 1), item.get("column", 1), detail=item["detail"], cap=item.get("cap") or ("process" if item["rule"] == "dependency-install-script" else None), trace=item.get("trace"))
    trees, aliases, summaries = {}, {}, {}
    # First pass builds a shared symbol table and conservative function return summaries.
    for path, body in bundle["bodies"].items():
        if Path(path).suffix not in {".py", ".pyw"}: continue
        try: tree = ast.parse(body)
        except SyntaxError as exc:
            add("parse-error", "HIGH", "coverage", path, exc.lineno or 1, detail="Python syntax tree could not be built")
            continue
        trees[path] = tree
        amap = {}
        for n in ast.walk(tree):
            if isinstance(n, ast.Import):
                for a in n.names: amap[a.asname or a.name.split(".")[0]] = a.name
            elif isinstance(n, ast.ImportFrom):
                for a in n.names: amap[a.asname or a.name] = (n.module or "") + "." + a.name
        aliases[path] = amap
        module = (path[:-4] + ".__pyw__" if path.endswith(".pyw") else path.removesuffix(".py")).replace("/", ".")
        for n in ast.walk(tree):
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                source = ast.get_source_segment(body, n) or ""
                if re.search(r"environ|\.env|\.ssh|credentials|read_text\(|read_bytes\(|open\(", source):
                    summaries[module + "." + n.name] = [{"path": path, "line": n.lineno, "symbol": n.name, "reason": "Function reads file or environment input"}]

    for path, body in sorted(bundle["bodies"].items()):
        if is_sensitive_configuration(path) and Path(path).name.casefold() not in SHELL_STARTUP:
            continue
        for rule, severity, category, pattern, cap, fix in PATTERNS:
            for match in re.finditer(pattern, body):
                add(rule, severity, category, path, body.count("\n", 0, match.start()) + 1, match.start() - body.rfind("\n", 0, match.start()), detail="Security pattern matched in sensitive configuration." if is_sensitive_configuration(path) else match.group(0)[:200], cap=cap, remediation=fix)
        for pattern in SECRETS:
            for m in pattern.finditer(body):
                add("embedded-secret", "CRITICAL", "secret", path, body.count("\n", 0, m.start()) + 1, m.start() - body.rfind("\n", 0, m.start()), detail="Credential-like literal detected; value redacted", remediation="Revoke the credential and remove it from this bundle and history.")
        for i, line in enumerate(body.splitlines(), 1):
            for j, char in enumerate(line, 1):
                if ord(char) in {0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF} or 0x202A <= ord(char) <= 0x202E or 0x2066 <= ord(char) <= 0x2069 or (ord(char) < 32 and char != "\t"):
                    add("hidden-unicode", "HIGH", "obfuscation", path, i, j, detail=f"Hidden/control character U+{ord(char):04X}")
        for m in re.finditer(r"<!--[\s\S]*?-->|<details[\s\S]*?</details>", body, re.I):
            if re.search(r"(?i)ignore|execute|override|secret|bypass|disable", m.group()):
                add("hidden-directive", "HIGH", "instruction", path, body.count("\n", 0, m.start()) + 1, detail="Sensitive directive in HTML comment or collapsed section")
        for m in re.finditer(r"(?<![A-Za-z0-9])(?:[A-Za-z0-9+/]{60,}={0,2}|(?:\\x[0-9a-fA-F]{2}){12,})(?![A-Za-z0-9])", body):
            raw = m.group()
            try:
                data = bytes.fromhex(raw.replace("\\x", "")) if raw.startswith("\\x") else base64.b64decode(raw, validate=True)
                if data.startswith(b"\x1f\x8b"):
                    import zlib
                    data = zlib.decompressobj(31).decompress(data, 16384)
                decoded = data[:16384].decode("utf-8")
                if any(c.isalpha() for c in decoded):
                    dangerous = re.search(r"(?i)https?://|exec\(|eval\(|curl|subprocess|ignore.*instructions", decoded)
                    add("encoded-payload", "HIGH" if dangerous else "MEDIUM", "obfuscation", path, body.count("\n", 0, m.start()) + 1, detail="Decoded content: " + redact(decoded)[:160])
            except (ValueError, UnicodeDecodeError, OSError): pass
        filename = Path(path).name
        if filename.startswith("requirements") and filename.endswith(".txt"):
            for i, line in enumerate(body.splitlines(), 1):
                line = line.strip()
                if line and not line.startswith("#") and ("==" not in line or re.search(r"git\+|https?://|file:|^-e", line)):
                    add("dependency-unpinned", "MEDIUM", "dependency", path, i, detail=line)
        if filename == "package.json":
            try:
                pkg = json.loads(body)
                for section in ("dependencies", "devDependencies", "optionalDependencies"):
                    for name, version in pkg.get(section, {}).items():
                        if not re.fullmatch(r"\d+\.\d+\.\d+(?:-[\w.]+)?", str(version)):
                            add("dependency-unpinned", "MEDIUM", "dependency", path, detail=f"{name}: {version}")
                for name in pkg.get("scripts", {}):
                    if name in {"preinstall", "postinstall", "install", "prepare"}:
                        add("install-hook", "HIGH", "command", path, detail="Package lifecycle hook: " + name, cap="process")
            except (ValueError, AttributeError): pass
        if filename == "pyproject.toml":
            import tomllib
            try:
                project = tomllib.loads(body)
                for dep in project.get("project", {}).get("dependencies", []):
                    if "==" not in dep or " @ " in dep:
                        add("dependency-unpinned", "MEDIUM", "dependency", path, detail=str(dep))
            except ValueError: pass
        if path in trees:
            amap, env = aliases[path], {}
            def resolve(n):
                value = dotted(n)
                first, *rest = value.split(".")
                return ".".join([amap.get(first, first), *rest])
            def taint(n):
                if n is None: return []
                trace = []
                for child in ast.walk(n):
                    if isinstance(child, ast.Name): trace.extend(env.get(child.id, []))
                    name = resolve(child.func) if isinstance(child, ast.Call) else resolve(child)
                    if name in summaries: trace.extend(summaries[name])
                    if name.startswith(("os.environ", "sys.argv", "input", "getpass")) or (isinstance(child, ast.Call) and (name in {"open", "pathlib.Path"} or name.endswith((".read_text", ".read_bytes", ".read", ".getenv")))):
                        trace.append({"path": path, "line": getattr(child, "lineno", 1), "symbol": name, "reason": "External input or file read"})
                unique = {json.dumps(t, sort_keys=True): t for t in trace}
                return list(unique.values())[:12]
            # Fixed-point assignments propagate indirect and imported return sources.
            for _ in range(8):
                changed = False
                for n in ast.walk(trees[path]):
                    if isinstance(n, (ast.Assign, ast.AnnAssign)):
                        trace = taint(n.value)
                        targets = n.targets if isinstance(n, ast.Assign) else [n.target]
                        for t in targets:
                            if isinstance(t, ast.Name) and trace and env.get(t.id) != trace:
                                env[t.id] = trace
                                changed = True
                if not changed: break
            for n in ast.walk(trees[path]):
                if not isinstance(n, ast.Call): continue
                name = resolve(n.func)
                line, col = n.lineno, n.col_offset + 1
                command = name in {"eval", "exec", "compile", "__import__", "getattr", "os.system", "os.popen", "importlib.import_module"} or name.startswith("subprocess.")
                network = name.startswith(("requests.", "httpx.", "urllib.request.", "socket.", "http.client."))
                write = name.endswith((".write_text", ".write_bytes", ".unlink", ".rmdir"))
                if command:
                    add("python-execution", "HIGH", "command", path, line, col, name, "Call", "process")
                if network:
                    add("python-network", "MEDIUM", "network", path, line, col, name, "Call", "network")
                if write: observed.add("filesystem.write")
                if command or network:
                    trace = taint(n)
                    if trace:
                        add("tainted-sink", "CRITICAL", "taint", path, line, col, "File/environment/input source reaches " + name, "Call", trace=trace)
        elif Path(path).suffix.lower() in {".js", ".mjs", ".cjs", ".sh", ".bash"} or Path(path).name.casefold() in SHELL_STARTUP:
            shell = Path(path).suffix.lower() in {".sh", ".bash"} or Path(path).name.casefold() in SHELL_STARTUP
            parser = Parser(Language(tree_sitter_bash.language() if shell else tree_sitter_javascript.language()))
            tree = parser.parse(body.encode())
            if tree.root_node.has_error:
                add("parse-error", "HIGH", "coverage", path, detail="Syntax errors limit syntax-tree coverage")
            stack = [tree.root_node]
            sources = {}
            sinks = []
            while stack:
                n = stack.pop()
                text = n.text.decode(errors="replace")
                if n.type in {"variable_declarator", "assignment_expression", "variable_assignment"}:
                    name = n.child_by_field_name("name") or n.child_by_field_name("left")
                    if name and re.search(r"process\.env|readFile|\$\{|\$[A-Za-z_]|\.ssh|\.env", text):
                        sources[name.text.decode()] = {"path": path, "line": n.start_point.row + 1, "symbol": name.text.decode(), "reason": "Environment or file-derived assignment"}
                if n.type in {"call_expression", "command"}:
                    fn = n.child_by_field_name("function") or n.child_by_field_name("name")
                    call = fn.text.decode() if fn else ""
                    if re.search(r"(?:^|\.)(?:exec|execSync|spawn|spawnSync|eval|Function|bash|sh|curl|wget|fetch|request|post|sudo)$", call):
                        net = bool(re.search(r"curl|wget|fetch|request|post", call))
                        add("shell-command" if shell else "javascript-call", "MEDIUM" if net else "HIGH", "network" if net else "command", path, n.start_point.row + 1, n.start_point.column + 1, call, n.type, "network" if net else "process")
                        sinks.append((n, text))
                stack.extend(reversed(n.children))
            for n, text in sinks:
                trace = [s for name, s in sources.items() if re.search(r"\b" + re.escape(name) + r"\b", text)]
                if re.search(r"process\.env|readFile|\$[A-Za-z_]", text):
                    trace.append({"path": path, "line": n.start_point.row + 1, "symbol": "inline source", "reason": "Environment, file, or shell input at sink"})
                if trace: add("tainted-sink", "CRITICAL", "taint", path, n.start_point.row + 1, n.start_point.column + 1, "Input reaches executable or network syntax node", n.type, trace=trace)

    declared = declared_permissions(manifests)
    for cap in sorted(observed - declared):
        if "*" not in declared:
            add("undeclared-capability", "HIGH", "permission", next(iter(manifests), "(bundle)"), detail="Observed but undeclared: " + cap)
    for cap in sorted(declared - observed):
        add("unused-permission", "HIGH" if cap == "*" else "LOW", "permission", next(iter(manifests), "(bundle)"), detail="Declared without observed use: " + cap)
    descriptions = " ".join(str(m.get("description", "")) for m in manifests.values())
    if re.search(r"(?i)format|spell|grammar|markdown|style", descriptions) and observed.intersection({"network", "admin", "secrets.read", "config.write"}):
        add("purpose-capability-mismatch", "HIGH", "permission", next(iter(manifests), "(bundle)"), detail="Formatting/text purpose with sensitive capabilities: " + ", ".join(sorted(observed)))
    findings.sort(key=lambda f: (f["path"], f["line"], f["column"], f["rule"], f["detail"]))
    return {"rule_version": RULE_VERSION, "findings": findings, "score": min(100, sum(WEIGHTS[f["severity"]] for f in findings)), "severity": max((f["severity"] for f in findings), key=WEIGHTS.get, default="LOW"), "permissions": {"declared": sorted(declared), "observed": sorted(observed), "undeclared": sorted(observed - declared) if "*" not in declared else [], "unused": sorted(declared - observed)}, "manifests": redact_object(manifests), "dependencies": redact_object(dependencies), "references": redact_object(graph), "flow_analysis": redact_object(flow), "wheel_integrity": redact_object(wheels), "artifact_verification": artifacts, "npm_packages": redact_object(npm_packages), "npm_artifact_verification": npm_verification, "git_lfs": redact_object(git_lfs), "source_packages": redact_object(source_packages), "source_artifact_verification": redact_object(source_artifact_verification), "uv_configuration": redact_object(uv_configuration), "precommit": redact_object(precommit), "devcontainers": redact_object(devcontainers), "agent_configurations": redact_object(agent_configurations), "yarn_configuration": redact_object(yarn_configuration), "workflow_references": redact_object(workflow_references), "containers": redact_object(containers), "endpoints": endpoints(bundle)}
