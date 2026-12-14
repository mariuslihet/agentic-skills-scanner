"""Offline dependency inventory and lock integrity checks; never resolves packages."""
import json
import re
import tomllib
from email.parser import Parser
from pathlib import PurePosixPath
from urllib.parse import quote

from .inventory import json_pairs
from .pnpm import inspect_pnpm
from .requirements import BLOCKING_REQUIREMENTS_RULES, inspect_requirements, record_requirement, requirement_root
from .inline_scripts import INLINE_BLOCKS, inspect_inline_script
from .pipenv import PIPENV_BLOCKS, inspect_pipenv
from .pylock import PYLOCK_BLOCKS, inspect_pylock, pylock_name
from .yarn_lock import YARN_BLOCKS, inspect_yarn
from .cargo import CARGO_BLOCKS, inspect_cargo_lock


def dependency_inventory(bundle, wheels=(), npm_packages=()):
    components, findings, errors = {}, [], []
    scripts, pipenv, pylocks, yarn = [], [], [], []
    npm_pins = {}
    cargo = []
    script_count = 0

    def finding(rule, path, detail, severity="HIGH", line=1, cap=None):
        findings.append({"rule": rule, "path": path, "line": line, "severity": severity, "detail": detail, "cap": cap})

    def add(ecosystem, name, version, path, resolved=False, constraint=None, integrity=None, origin=None):
        if not isinstance(name, str) or not name or version is not None and not isinstance(version, str) or integrity is not None and not isinstance(integrity, str):
            raise ValueError("Malformed dependency identity or integrity")
        normal = re.sub(r"[-_.]+", "-", name).lower() if ecosystem == "pypi" else name
        key = (ecosystem, normal, version, resolved)
        if key not in components:
            purl = f"pkg:{ecosystem}/{quote(normal, safe='/')}" + ("@" + quote(version, safe="") if version else "")
            components[key] = {"ecosystem": ecosystem, "name": normal, "version": version, "purl": purl, "resolved": resolved, "sources": [], "constraints": [], "integrity": [], "origins": []}
        item = components[key]
        if path not in item["sources"]: item["sources"].append(path)
        if constraint and constraint not in item["constraints"]: item["constraints"].append(constraint)
        if integrity and integrity not in item["integrity"]: item["integrity"].append(integrity)
        if origin and origin not in item["origins"]: item["origins"].append(origin)
        if ecosystem == "npm" and resolved and origin != "yarn-lock":
            npm_pins[(name, version, path, integrity)] = {"ecosystem": "npm", "name": name, "version": version,
                                              "sources": [path], "integrity": [integrity] if integrity else []}

    def python_requirement(text, path, line=1):
        record_requirement(text, path, line, add, finding)

    requirements_graph = inspect_requirements(bundle, add, finding)
    errors.extend({"path": f["path"], "error": "InvalidRequirementsFile"}
                  for f in findings if f["rule"] == "dependency-parse-error")
    for wheel in wheels:
        if wheel["record_status"] != "verified" or not wheel["metadata_valid"]:
            continue
        add("pypi", wheel["name"], wheel["version"], wheel["metadata_path"], origin="wheel-metadata")
        headers = Parser().parsestr(bundle["bodies"][wheel["metadata_path"]], headersonly=True)
        def wheel_add(*args, **kwargs):
            add(*args, **kwargs, origin="wheel-declaration")
        for requirement in headers.get_all("Requires-Dist", []):
            record_requirement(str(requirement), wheel["metadata_path"], 1, wheel_add, finding)
    for package in npm_packages:
        if package["metadata_valid"]:
            add("npm", package["name"], package["version"], package["metadata_path"], origin="npm-packed-metadata")
    for path, body in sorted(bundle["bodies"].items()):
        filename = PurePosixPath(path).name
        try:
            if requirement_root(path):
                continue
            elif filename == "Cargo.lock":
                cargo.append(inspect_cargo_lock(bundle, path, add, finding))
            elif filename == "Pipfile":
                pipenv.append(inspect_pipenv(bundle, path, add, finding))
            elif pylock_name(filename):
                pylocks.append(inspect_pylock(bundle, path, add, finding))
            elif filename.endswith((".py", ".pyw")) and "# /// script" in body:
                script_count += 1
                if script_count > 256:
                    finding("inline-script-limit", path, "Inline script metadata exceeds the 256-file inspection budget.")
                    continue
                script = inspect_inline_script(path, body, add, finding)
                if script:
                    scripts.append(script)
            elif filename == "pyproject.toml":
                project = tomllib.loads(body).get("project", {})
                for requirement in project.get("dependencies", []): python_requirement(requirement, path)
                for group in project.get("optional-dependencies", {}).values():
                    for requirement in group: python_requirement(requirement, path)
            elif filename in {"uv.lock", "poetry.lock"}:
                lock = tomllib.loads(body)
                for pkg in lock.get("package", []):
                    name, version = pkg.get("name"), pkg.get("version")
                    if not name or not version: raise ValueError("Lock package lacks identity")
                    source = pkg.get("source", {})
                    files = pkg.get("files", []) + pkg.get("wheels", [])
                    if pkg.get("sdist"): files.append(pkg["sdist"])
                    hashes = [f.get("hash", "") for f in files]
                    add("pypi", name, version, path, resolved=True, integrity=", ".join(hashes))
                    if source.get("git") or source.get("url") or source.get("path") or source.get("directory"):
                        finding("dependency-direct-source", path, "Locked direct/local source: " + name)
                    if source.get("registry") or source.get("type") == "legacy" or not source:
                        if not any(re.fullmatch(r"sha256:[0-9a-fA-F]{64}", h) for h in hashes):
                            finding("lock-integrity-missing", path, "No SHA-256 artifact hash for " + name)
            elif filename == "package.json":
                pkg = json.loads(body, object_pairs_hook=json_pairs)
                for section in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
                    for name, constraint in pkg.get(section, {}).items():
                        exact = re.fullmatch(r"\d+\.\d+\.\d+(?:-[\w.-]+)?", str(constraint))
                        add("npm", name, str(constraint) if exact else None, path, constraint=str(constraint))
                        if str(constraint).startswith(("git", "http", "file:", "link:")):
                            finding("dependency-direct-source", path, "Dependency uses a direct source: " + name)
                parent = path.rsplit("/", 1)[0] + "/" if "/" in path else ""
                if any(pkg.get(s) for s in ("dependencies", "devDependencies", "optionalDependencies")) and not any(parent + name in bundle["bodies"] for name in ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml")):
                    finding("dependency-lock-missing", path, "npm dependencies have no adjacent lockfile", "MEDIUM")
            elif filename in {"package-lock.json", "npm-shrinkwrap.json"}:
                lock = json.loads(body, object_pairs_hook=json_pairs)
                if not isinstance(lock.get("packages"), dict):
                    finding("lock-format-unsupported", path, "Only npm lockfile packages format (v2/v3) is inspected")
                    continue
                for location, pkg in lock["packages"].items():
                    if not location: continue
                    name = pkg.get("name") or location.rsplit("node_modules/", 1)[-1]
                    if pkg.get("link"):
                        finding("dependency-direct-source", path, "Linked dependency: " + name)
                        continue
                    version, url, integrity = pkg.get("version"), pkg.get("resolved", ""), pkg.get("integrity", "")
                    add("npm", name, version, path, resolved=True, integrity=integrity)
                    if not version or not re.fullmatch(r"\d+\.\d+\.\d+(?:[-+][\w.-]+)?", str(version)):
                        finding("lock-version-invalid", path, "Non-exact locked version: " + name)
                    if url.startswith("https://"):
                        if not re.fullmatch(r"sha(?:256|384|512)-[A-Za-z0-9+/]+={0,2}", integrity):
                            finding("lock-integrity-missing", path, "Missing/invalid SRI artifact hash: " + name)
                    else: finding("dependency-direct-source", path, "Non-HTTPS or absent locked source: " + name)
                    if pkg.get("hasInstallScript"):
                        finding("dependency-install-script", path, "Transitive package declares an install script: " + name)
                manifest_path = path.rsplit("/", 1)[0] + "/package.json" if "/" in path else "package.json"
                if manifest_path in bundle["bodies"]:
                    manifest = json.loads(bundle["bodies"][manifest_path], object_pairs_hook=json_pairs)
                    locked_root = lock["packages"].get("", {})
                    for section in ("dependencies", "devDependencies", "optionalDependencies"):
                        if manifest.get(section, {}) != locked_root.get(section, {}):
                            finding("lock-manifest-drift", path, "Manifest and lock root differ in " + section)
                        for name in manifest.get(section, {}):
                            if "node_modules/" + name not in lock["packages"]:
                                finding("lock-package-missing", path, "Root dependency has no locked package entry: " + name)
            elif filename == "pnpm-lock.yaml":
                if not inspect_pnpm(bundle, path, add, finding):
                    errors.append({"path": path, "error": "InvalidPnpmLockfile"})
            elif filename == "yarn.lock":
                yarn.append(inspect_yarn(bundle, path, add, finding))
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            errors.append({"path": path, "error": type(exc).__name__})
            finding("dependency-parse-error", path, "Dependency metadata cannot be completely inspected: " + type(exc).__name__)
    for environment in pipenv:
        if "runtime_lock" in environment:
            runtime = next((item for item in pylocks if item["path"] == environment["runtime_lock"]), None)
            if runtime is None or not runtime["complete"]:
                environment["complete"] = False
                finding("pipenv-runtime-lock-uninspected", environment["path"], "Selected pylock runtime lock is missing or incomplete.")
    incomplete_rules = {"lock-format-unsupported", "dependency-unresolved", "lock-package-missing", "dependency-parse-error", "pnpm-feature-uninspected", "pnpm-importer-path-escape"} | BLOCKING_REQUIREMENTS_RULES | INLINE_BLOCKS | PIPENV_BLOCKS | PYLOCK_BLOCKS | YARN_BLOCKS | CARGO_BLOCKS
    return {"components": sorted(components.values(), key=lambda c: (c["ecosystem"], c["name"], c["version"] or "", c["resolved"])), "findings": findings, "errors": errors, "requirements_graph": requirements_graph, "inline_scripts": scripts, "pipenv": pipenv, "pylocks": pylocks, "cargo": cargo, "yarn": yarn, "npm_artifact_pins": list(npm_pins.values()), "complete": not errors and not any(f["rule"] in incomplete_rules for f in findings)}


def cyclone_dx(report):
    components = []
    for index, c in enumerate(report.get("dependencies", {}).get("components", [])):
        item = {"type": "library", "bom-ref": f"dependency-{index}", "name": c["name"], "purl": c["purl"], "properties": [{"name": "sentinel:resolved-in-lockfile", "value": str(c["resolved"]).lower()}, {"name": "sentinel:source-files", "value": ", ".join(c["sources"])}, {"name": "sentinel:constraints", "value": ", ".join(c["constraints"])}, {"name": "sentinel:origins", "value": ", ".join(c.get("origins", []))}]}
        if c["version"]: item["version"] = c["version"]
        components.append(item)
    return {"bomFormat": "CycloneDX", "specVersion": "1.5", "serialNumber": "urn:uuid:" + report["id"], "version": 1, "metadata": {"timestamp": report["created"], "component": {"type": "application", "name": PurePosixPath(report["root"].replace("\\", "/")).name, "hashes": [{"alg": "SHA-256", "content": report["digest"]}]}}, "components": components}
