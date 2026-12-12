"""Static inspection of package lifecycle hooks and environment activation files."""

import json
import re
from pathlib import PurePosixPath

from .inventory import json_pairs


SHELL_STARTUP = {".bashrc", ".bash_profile", ".bash_login", ".profile", ".zshrc", ".zprofile", ".envrc"}
PACKAGE_HOOKS = {"preprepare", "postprepare", "prepublish", "prepublishOnly", "prepack", "postpack"}
ENV_ASSIGNMENT = re.compile(
    r"^\s*(?:export\s+)?(NODE_OPTIONS|NODE_TLS_REJECT_UNAUTHORIZED|PYTHONHTTPSVERIFY)\s*=\s*(.*)$"
)


def environment_file(path):
    name = PurePosixPath(path).name.casefold()
    return name == ".env" or name.startswith(".env.") or name in SHELL_STARTUP


def inspect_execution_surfaces(bodies, add):
    def finding(rule, severity, path, detail, line=1, cap=None):
        add(rule, severity, "execution-surface", path, line, detail=detail,
            cap=cap, node="configuration", include_snippet=False,
            remediation="Review this activation mechanism and restrict execution to the intended runtime.")

    def options(value, path, line):
        if re.search(r"(?:^|\s)(?:--require|--import|--loader|--experimental-loader|-r)(?:=|\s|$)", value):
            finding("node-preload-option", "HIGH", path,
                    "NODE_OPTIONS requests module loading before the application starts.", line, "process")
        if re.search(r"(?:^|\s)--inspect(?:-brk|-wait)?(?:=|\s|$)", value):
            finding("node-debugger-option", "HIGH", path,
                    "NODE_OPTIONS enables a Node.js debugging endpoint.", line, "network")

    for path, body in sorted(bodies.items()):
        filename = PurePosixPath(path).name.casefold()
        if filename in SHELL_STARTUP:
            detail = ("This file can execute when direnv authorizes and activates its directory."
                      if filename == ".envrc" else
                      "This file name is a shell startup entry point when loaded by the configured shell.")
            finding("shell-activation-file", "HIGH", path, detail, cap="process")
        if environment_file(path):
            for line, text in enumerate(body.splitlines(), 1):
                match = ENV_ASSIGNMENT.match(text)
                if match is None:
                    continue
                key, value = match.groups()
                value = value.strip().strip("'\"")
                if key == "NODE_OPTIONS":
                    options(value, path, line)
                elif value == "0":
                    finding("environment-tls-bypass", "HIGH", path,
                            "An environment assignment disables TLS certificate verification for its runtime.",
                            line, "network")
        if filename == "package.json":
            try:
                root = json.loads(body, object_pairs_hook=json_pairs)
                scripts = root.get("scripts", {})
                if not isinstance(scripts, dict) or not all(isinstance(v, str) for v in scripts.values()):
                    raise ValueError("Invalid package scripts")
                for hook in sorted(PACKAGE_HOOKS & scripts.keys()):
                    finding("npm-additional-lifecycle-hook", "MEDIUM", path,
                            "Package script runs at the npm lifecycle stage " + hook + ".", cap="process")
                for script in scripts.values():
                    # Literal inline NODE_OPTIONS assignments. Computed shell values require further review.
                    for match in re.finditer(r"""\bNODE_OPTIONS=(?:"([^"]*)"|'([^']*)'|([^\s]+))""", script):
                        options(next(value for value in match.groups() if value is not None), path, 1)
            except (ValueError, TypeError, AttributeError):
                finding("package-execution-config-invalid", "HIGH", path,
                        "Package script declarations could not be fully inspected.")
