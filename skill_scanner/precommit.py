"""Inspect developer Git hook installation declarations without installing hooks."""
import re
import shlex
from pathlib import PurePosixPath
from urllib.parse import urlsplit

import yaml
from packaging.requirements import Requirement

from .requirements import include_path
from .yaml_data import parse_yaml_mapping

PRECOMMIT_BLOCKS = {"precommit-config-invalid", "precommit-target-missing", "precommit-path-escape", "precommit-dependency-uninspected"}


def inspect_precommit(bodies, add):
    summaries = []
    for path, body in sorted(bodies.items()):
        if PurePosixPath(path).name not in {".pre-commit-config.yaml", ".pre-commit-config.yml"}:
            continue
        row = {"path": path, "valid": True, "repositories": 0, "hooks": [], "references": [], "remote_sources_inspected": False}
        summaries.append(row)
        locations = {}
        def report(rule, detail, address=(), severity="HIGH", cap=None):
            if rule in PRECOMMIT_BLOCKS:
                row["valid"] = False
            add(rule, severity, "developer-hooks", path, locations.get(address, 1), detail=detail,
                include_snippet=False, cap=cap, node="pre-commit")
        try:
            document, locations = parse_yaml_mapping(body)
            repos = document.get("repos")
            if not isinstance(repos, list) or len(repos) > 256:
                raise ValueError
            for index, repo in enumerate(repos):
                if not isinstance(repo, dict) or not isinstance(repo.get("repo"), str):
                    raise ValueError
                address = ("repos", index)
                source = repo["repo"]
                local, meta = source == "local", source == "meta"
                if not local and not meta:
                    endpoint = urlsplit(source)
                    if not (endpoint.scheme in {"https", "http", "ssh"} and endpoint.hostname or re.fullmatch(r"[\w.-]+@[\w.-]+:[\w./-]+", source)):
                        raise ValueError
                    revision = repo.get("rev")
                    if not isinstance(revision, str) or not revision:
                        raise ValueError
                    if not re.fullmatch(r"[0-9a-fA-F]{40}", revision):
                        report("precommit-mutable-revision", "Git hook source is not pinned to a full commit SHA.", address + ("rev",), cap="network")
                    if endpoint.scheme == "http":
                        report("precommit-cleartext-source", "Git hook source uses cleartext HTTP.", address + ("repo",), cap="network")
                row["repositories"] += 1
                hooks = repo.get("hooks")
                if not isinstance(hooks, list):
                    raise ValueError
                seen = set()
                for position, hook in enumerate(hooks):
                    if not isinstance(hook, dict) or not isinstance(hook.get("id"), str) or not hook["id"] or hook["id"] in seen or len(row["hooks"]) >= 2048:
                        raise ValueError
                    seen.add(hook["id"])
                    where = address + ("hooks", position)
                    language = hook.get("language")
                    if local and (not isinstance(language, str) or not isinstance(hook.get("entry"), str) or not hook["entry"].strip()):
                        raise ValueError
                    row["hooks"].append({"id": hook["id"], "local": local, "language": language})
                    if "args" in hook and (not isinstance(hook["args"], list) or not all(isinstance(v, str) for v in hook["args"])):
                        raise ValueError
                    if not meta:
                        report("precommit-hook-execution", "Git hook configuration installs or invokes executable hook code.", where, "MEDIUM", "process")
                    if "entry" in hook:
                        if not isinstance(hook["entry"], str):
                            raise ValueError
                        if not local:
                            report("precommit-entry-override", "Configuration overrides a remote hook's executable entry.", where, cap="process")
                        else:
                            tokens = shlex.split(hook["entry"])
                            if not tokens:
                                raise ValueError
                            program = PurePosixPath(tokens[0]).name
                            selected = tokens[0] if tokens[0].startswith(("./", "../")) else None
                            if language == "script":
                                selected = tokens[0]
                            if program in {"python", "python3", "node", "bash", "sh", "pwsh"} and len(tokens) > 1 and not tokens[1].startswith("-"):
                                selected = tokens[1]
                            if selected is not None:
                                try:
                                    target = include_path(path, selected)
                                    parent = path.rsplit("/", 1)[0] + "/" if "/" in path else ""
                                    if not target.startswith(parent):
                                        raise ValueError
                                    row["references"].append(target)
                                    if target not in bodies:
                                        report("precommit-target-missing", "Local Git hook script is absent or not inspectable.", where)
                                except ValueError:
                                    report("precommit-path-escape", "Local hook entry leaves the supplied project boundary.", where)
                    dependencies = hook.get("additional_dependencies", [])
                    if not isinstance(dependencies, list) or len(dependencies) > 1000 or not all(isinstance(v, str) for v in dependencies):
                        raise ValueError
                    for dependency in dependencies:
                        if language == "python":
                            requirement = Requirement(dependency)
                            exact = [s for s in requirement.specifier if s.operator == "==" and "*" not in s.version]
                            if len(exact) == 1 and not requirement.specifier.contains(exact[0].version, prereleases=True):
                                raise ValueError("Contradictory hook dependency pin")
                            if requirement.url or len(exact) != 1:
                                report("precommit-dependency-unpinned", "Additional hook dependency is not pinned to one registry release.", where)
                        elif language == "node":
                            if not re.fullmatch(r"(?:@[^/\s]+/)?[^@\s]+@\d+\.\d+\.\d+(?:-[\w.-]+)?", dependency):
                                report("precommit-dependency-unpinned", "Additional Node hook dependency lacks an exact release pin.", where)
                        else:
                            report("precommit-dependency-uninspected", "Additional dependencies require a language-specific installer inspection.", where)
        except (ValueError, TypeError, KeyError, AttributeError, yaml.YAMLError):
            report("precommit-config-invalid", "Git hook repositories, revisions, entries or dependency settings could not be fully inspected.")
    return summaries
