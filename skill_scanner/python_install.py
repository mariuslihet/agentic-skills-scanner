"""Inspect Python startup hooks, build backends and installer configuration."""

import configparser
import re
import tomllib
from pathlib import PurePosixPath


def inspect_python_installation(bodies, add):
    def finding(rule, severity, path, detail, line=1, cap=None):
        add(rule, severity, "python-installation", path, line, detail=detail,
            node="configuration", cap=cap, include_snippet=False,
            remediation="Review the startup or installation behavior before placing this bundle in a Python environment.")

    for path, body in sorted(bodies.items()):
        filename = PurePosixPath(path).name.casefold()
        if filename.endswith(".pth"):
            for line, text in enumerate(body.splitlines(), 1):
                if not text.strip() or text.startswith("#"):
                    continue
                if text.startswith(("import ", "import\t")):
                    finding("python-pth-execution", "HIGH", path,
                            "A .pth entry executes Python code when site initialization processes this file.",
                            line, "process")
                else:
                    finding("python-pth-search-path", "MEDIUM", path,
                            "A .pth entry adds a location to the interpreter import search path.", line)
        elif filename in {"sitecustomize.py", "usercustomize.py"}:
            finding("python-startup-customization", "HIGH", path,
                    "This module name can execute automatically during Python site initialization.",
                    cap="process")
        elif filename == "pyproject.toml":
            try:
                root = tomllib.loads(body)
                build = root.get("build-system", {})
                if not isinstance(build, dict):
                    raise ValueError("Invalid build system")
                backend = build.get("build-backend")
                if backend is not None:
                    if not isinstance(backend, str) or not backend.strip():
                        raise ValueError("Invalid build backend")
                    finding("python-build-backend", "MEDIUM", path,
                            "The project declares executable build-backend hooks.", cap="process")
                if "backend-path" in build:
                    paths = build["backend-path"]
                    if not isinstance(paths, list) or not paths or not all(isinstance(p, str) for p in paths):
                        raise ValueError("Invalid backend paths")
                    finding("python-local-build-backend", "HIGH", path,
                            "The project loads build-backend code from local directories.", cap="process")
                    for location in paths:
                        normalized = location.replace("\\", "/")
                        if normalized.startswith("/") or ":" in normalized or ".." in PurePosixPath(normalized).parts:
                            finding("python-build-path-escape", "CRITICAL", path,
                                    "A build-backend search path escapes the project boundary.")
                requirements = build.get("requires", [])
                if not isinstance(requirements, list) or not all(isinstance(r, str) for r in requirements):
                    raise ValueError("Invalid build requirements")
                for requirement in requirements:
                    if not re.fullmatch(r"[A-Za-z0-9_.-]+(?:\[[A-Za-z0-9_,.-]+\])?\s*==\s*[A-Za-z0-9.+!-]+", requirement):
                        finding("python-build-dependency-unpinned", "MEDIUM", path,
                                "A build dependency is not pinned to one exact version.")
                        break
            except (ValueError, TypeError, AttributeError):
                finding("python-install-config-invalid", "HIGH", path,
                        "Python build configuration could not be fully inspected.")
        elif filename in {"pip.conf", "pip.ini"}:
            parser = configparser.ConfigParser(interpolation=None)
            try:
                parser.read_string(body)
                for section in parser.sections():
                    # The finding collector deduplicates inherited settings.
                    inspect_pip_section(path, dict(parser.items(section)), finding)
                inspect_pip_section(path, dict(parser.defaults()), finding)
            except configparser.Error:
                finding("python-install-config-invalid", "HIGH", path,
                        "pip configuration could not be fully inspected.")


def inspect_pip_section(path, options, finding):
    for key, value in options.items():
        key = key.replace("_", "-").lower()
        if key == "trusted-host" and value.strip():
            finding("pip-trusted-host", "HIGH", path,
                    "pip configuration relaxes transport verification for configured hosts.", cap="network")
        elif key in {"index-url", "extra-index-url"} and value.strip():
            finding("pip-extra-index" if key == "extra-index-url" else "pip-index-override",
                    "HIGH" if key == "extra-index-url" else "MEDIUM", path,
                    "pip configuration changes package resolution sources.", cap="network")
            if any(url.lower().startswith("http://") for url in value.split()):
                finding("pip-cleartext-index", "HIGH", path,
                        "pip configuration uses a cleartext package index.", cap="network")
        elif key == "require-hashes" and value.strip().lower() in {"false", "no", "off", "0"}:
            finding("pip-hash-enforcement-disabled", "HIGH", path,
                    "pip configuration explicitly disables hash enforcement.")
