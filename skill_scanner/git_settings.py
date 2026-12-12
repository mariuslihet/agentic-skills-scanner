"""Read Git settings with Git's parser, with includes and paging disabled."""

import os
import shutil
import subprocess
import unicodedata
from pathlib import Path, PurePosixPath


def git_settings_file(path):
    normalized = path.replace("\\", "/").casefold()
    return (PurePosixPath(normalized).name in {".gitconfig", ".gitmodules"}
            or normalized.endswith((".git/config", ".git/config.worktree")))


def parse_settings(body, executable):
    environment = {key: value for key, value in os.environ.items()
                   if not key.upper().startswith("GIT_")}
    environment.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
                       GIT_CONFIG_SYSTEM=os.devnull, GIT_TERMINAL_PROMPT="0")
    result = subprocess.run(
        [executable, "--no-pager", "config", "--file", "-", "--no-includes", "--null", "--list"],
        input=body.encode("utf-8"), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        cwd=Path.cwd().anchor, env=environment, timeout=3,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    if result.returncode or len(result.stdout) > 16 * 1024 * 1024:
        raise ValueError("Git configuration could not be completely parsed")
    entries = []
    for record in result.stdout.decode("utf-8", errors="strict").split("\0"):
        if record:
            key, _, value = record.partition("\n")
            entries.append((key, value))
    return entries


def inspect_git_settings(bodies, add):
    executable = shutil.which("git")
    inspected = 0

    def finding(rule, severity, path, detail, cap=None):
        add(rule, severity, "git-configuration", path, detail=detail, cap=cap,
            include_snippet=False, node="git-config",
            remediation="Review this Git configuration before using the bundle in a repository.")

    for path, body in sorted(bodies.items()):
        if not git_settings_file(path):
            continue
        inspected += 1
        if executable is None or inspected > 32:
            finding("git-config-uninspected", "HIGH", path,
                    "Git parsing is unavailable or the 32-file configuration budget was exceeded.")
            continue
        try:
            entries = parse_settings(body, executable)
        except (OSError, ValueError, UnicodeError, subprocess.TimeoutExpired):
            finding("git-config-uninspected", "HIGH", path,
                    "Git configuration could not be parsed within the inspection bounds.")
            continue
        submodule_paths = set()
        for key, value in entries:
            lowered = key.casefold()
            section, _, option = lowered.rpartition(".")
            if (section in {"include"} or section.startswith("includeif.")) and option == "path":
                finding("git-config-include", "HIGH", path,
                        "Git configuration references another configuration file. Its contents were not followed.")
            elif lowered in {"core.hookspath", "core.sshcommand"} or (
                section.startswith("filter.") and option in {"clean", "smudge", "process"}
            ) or (section.startswith("diff.") and option in {"command", "textconv"}):
                if value:
                    finding("git-execution-setting", "HIGH", path,
                            "Git configuration selects an external command or hooks directory.", "process")
            elif section.startswith("alias") and option and value.lstrip().startswith("!"):
                finding("git-shell-alias", "HIGH", path,
                        "A Git alias invokes a shell command.", "process")
            elif section.startswith("credential") and option == "helper" and value:
                finding("git-credential-helper", "HIGH", path,
                        "Git configuration selects a credential helper.", "process")
            elif section.startswith("http") and option == "sslverify" and value.casefold() in {"false", "no", "off", "0"}:
                finding("git-tls-verification-disabled", "HIGH", path,
                        "Git configuration disables TLS certificate verification.", "network")
            elif lowered == "protocol.file.allow" and value.casefold() == "always":
                finding("git-local-transport-enabled", "HIGH", path,
                        "Git configuration enables unrestricted local-file transport.", "filesystem.read")
            if section.startswith("submodule."):
                if option == "path":
                    normalized = value.replace("\\", "/")
                    parts = PurePosixPath(normalized).parts
                    unsafe = (not parts or normalized.startswith("/") or ":" in normalized
                              or ".." in parts or any(part.casefold() == ".git" for part in parts)
                              or any(ord(char) < 32 for char in normalized))
                    identity = unicodedata.normalize("NFC", str(PurePosixPath(normalized)).casefold())
                    collides = any(identity == other or identity.startswith(other + "/")
                                   or other.startswith(identity + "/") for other in submodule_paths)
                    if unsafe or collides:
                        finding("git-submodule-path-escape", "CRITICAL", path,
                                "A submodule path escapes the bundle, targets Git metadata, or collides with another path.")
                    submodule_paths.add(identity)
                elif option == "url":
                    if value.startswith("ext::"):
                        finding("git-submodule-external-helper", "CRITICAL", path,
                                "A submodule URL requests an external transport helper.", "process")
                    elif (value.casefold().startswith(("http://", "git://", "file://"))
                          or value.startswith(("./", "../", "/", "\\"))
                          or (len(value) > 2 and value[0].isalpha() and value[1] == ":" and value[2] in "/\\")):
                        finding("git-submodule-transport", "HIGH", path,
                                "A submodule uses a cleartext, local, or relative transport destination.", "network")
                elif option == "update" and value.lstrip().startswith("!"):
                    finding("git-submodule-update-command", "HIGH", path,
                            "A submodule setting declares a custom update command.", "process")
                elif option == "branch" and value:
                    finding("git-submodule-tracking-branch", "MEDIUM", path,
                            "A submodule declares a branch used for remote-update operations.", "network")
