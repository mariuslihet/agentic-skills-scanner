"""Bounded, offline inspection of Actions workflows and composite actions."""

import re
from pathlib import PurePosixPath

import yaml


from .yaml_data import DataLoader as WorkflowLoader, parse_yaml_mapping as parse_workflow


def workflow_file(path):
    return bool(re.search(r"(?:^|/)\.github/workflows/[^/]+\.ya?ml$", path))


def action_file(path):
    return PurePosixPath(path).name in {"action.yml", "action.yaml"}


CONTEXT_REFERENCE = re.compile(r"\b(?:github|inputs)(?:\.[\w-]+|\[['\"][\w-]+['\"]\])+")
UNTRUSTED_FIELDS = {"title", "body", "message", "email", "label", "name", "ref", "default_branch"}
UNTRUSTED_CHECKOUT = re.compile(
    r"github\.event\.(?:pull_request|workflow_run)|github\.head_ref|refs/pull/", re.I)


def script_injection(script):
    # Split once rather than repeatedly scanning unterminated expressions in hostile input.
    for segment in script.split("${{")[1:]:
        expression, terminator, _ = segment.partition("}}")
        if terminator:
            for match in CONTEXT_REFERENCE.finditer(expression):
                names = re.findall(r"[\w-]+", match.group())
                if (names[0] == "inputs" or names[:2] == ["github", "head_ref"]
                        or (names[:2] == ["github", "event"] and UNTRUSTED_FIELDS.intersection(names[2:]))):
                    return True
    return False


def inspect_workflows(bodies, add):
    for path, body in sorted(bodies.items()):
        workflow = workflow_file(path)
        if not workflow and not action_file(path):
            continue
        locations = {}

        def report(rule, severity, address, detail, cap=None, fix="Review this workflow before allowing it to run."):
            add(rule, severity, "ci-supply-chain", path, locations.get(address, 1),
                detail=detail, include_snippet=False, node="workflow", cap=cap, remediation=fix)

        def mapping(value):
            if not isinstance(value, dict):
                raise ValueError("Expected workflow mapping")
            return value

        def permissions(value, address):
            if isinstance(value, str):
                if value not in {"read-all", "write-all"}:
                    raise ValueError("Invalid permissions declaration")
                writes = value == "write-all"
            else:
                mapping(value)
                if any(level not in {"read", "write", "none"} for level in value.values()
                       if isinstance(level, str)) or any(not isinstance(level, str) for level in value.values()):
                    raise ValueError("Invalid permissions level")
                writes = "write" in value.values()
            if writes:
                report("workflow-write-permissions", "HIGH", address,
                       "Workflow or job grants write permissions, including possible token-minting access.",
                       fix="Grant only the token scopes needed by each job.")

        def image(value, address):
            if not isinstance(value, str):
                raise ValueError("Invalid container image")
            if not re.fullmatch(r"[^\s]+@sha256:[0-9a-fA-F]{64}", value):
                report("workflow-container-unpinned", "HIGH", address,
                       "Container image is not pinned to a SHA-256 digest.", "network",
                       "Pin the container to a reviewed image digest.")

        def uses(value, address):
            if not isinstance(value, str) or not value:
                raise ValueError("Invalid action reference")
            if value.startswith(("./", "$/")):
                return
            if value.startswith("docker://"):
                image(value[9:], address)
            elif not re.fullmatch(r"[\w.-]+/[\w./-]+@[0-9a-fA-F]{40}", value):
                report("workflow-action-unpinned", "HIGH", address,
                       "Remote action or reusable workflow is not pinned to a full commit SHA.", "network",
                       "Pin external actions and reusable workflows to reviewed full commit SHAs.")

        def steps(value, address, privileged):
            if not isinstance(value, list):
                raise ValueError("Invalid steps list")
            for index, step in enumerate(value):
                mapping(step)
                step_address = address + (index,)
                if "uses" in step:
                    uses(step["uses"], step_address + ("uses",))
                    if isinstance(step["uses"], str) and step["uses"].casefold().startswith("actions/github-script@"):
                        options = mapping(step.get("with", {}))
                        script = options.get("script", "")
                        if not isinstance(script, str):
                            raise ValueError("Invalid github-script source")
                        if script_injection(script):
                            report("workflow-script-injection", "HIGH", step_address + ("with", "script"),
                                   "Untrusted event or input expressions are substituted directly into JavaScript.", "process",
                                   "Read event data through the action context instead of inserting expressions into source code.")
                    if privileged and step["uses"].casefold().startswith("actions/checkout@"):
                        options = mapping(step.get("with", {}))
                        if any(isinstance(options.get(key), str) and UNTRUSTED_CHECKOUT.search(options[key])
                               for key in ("ref", "repository")):
                            report("workflow-privileged-checkout", "HIGH", step_address + ("uses",),
                                   "A privileged event checks out pull-request or upstream-run code; later execution could expose repository credentials.",
                                   "process", "Keep untrusted code out of privileged jobs and inspect it only as data.")
                if "run" in step:
                    script = step["run"]
                    if not isinstance(script, str):
                        raise ValueError("Invalid workflow script")
                    if script_injection(script):
                        report("workflow-script-injection", "HIGH", step_address + ("run",),
                               "Untrusted event or input expressions are substituted directly into a script.", "process",
                               "Pass input through environment variables and quote variables in the script.")

        try:
            document, locations = parse_workflow(body)
            if not workflow:
                runs = mapping(document.get("runs"))
                if runs.get("using") == "composite":
                    steps(runs.get("steps"), ("runs", "steps"), False)
                elif runs.get("using") == "docker" and isinstance(runs.get("image"), str) and runs["image"].startswith("docker://"):
                    image(runs["image"][9:], ("runs", "image"))
                continue
            events = document.get("on")
            if not isinstance(events, (str, list, dict)) or not events:
                raise ValueError("Missing workflow events")
            if isinstance(events, list) and any(not isinstance(event, str) for event in events):
                raise ValueError("Invalid event list")
            names = {events} if isinstance(events, str) else set(events)
            privileged = bool(names & {"pull_request_target", "workflow_run", "issue_comment"})
            untrusted = privileged or bool(names & {"pull_request", "pull_request_review", "pull_request_review_comment"})
            jobs = mapping(document.get("jobs"))
            if not jobs:
                raise ValueError("No workflow jobs")
            if "permissions" in document:
                permissions(document["permissions"], ("permissions",))
            elif any("permissions" not in mapping(job) for job in jobs.values()):
                report("workflow-default-permissions", "MEDIUM", (),
                       "Token permissions depend on repository or organization defaults that are unavailable offline.",
                       fix="Declare explicit workflow and job token permissions.")
            for job_id, job in jobs.items():
                mapping(job)
                address = ("jobs", job_id)
                if "permissions" in job:
                    permissions(job["permissions"], address + ("permissions",))
                if "uses" in job:
                    uses(job["uses"], address + ("uses",))
                    if job.get("secrets") == "inherit":
                        report("workflow-secrets-inherit", "HIGH", address + ("secrets",),
                               "Reusable workflow receives all caller-available secrets.", "secrets.read",
                               "Forward only the individual secrets required by the called workflow.")
                runners = job.get("runs-on", [])
                if isinstance(runners, dict):
                    runners = runners.get("labels", [])
                if isinstance(runners, str):
                    runners = [runners]
                if isinstance(runners, list) and "self-hosted" in runners and untrusted:
                    report("workflow-untrusted-self-hosted", "HIGH", address + ("runs-on",),
                           "An untrusted event can reach a self-hosted runner; persistence and internal access require review.", "process")
                containers = [(job["container"], address + ("container",))] if "container" in job else []
                for service_id, service in mapping(job.get("services", {})).items():
                    containers.append((service, address + ("services", service_id)))
                for container, container_address in containers:
                    if isinstance(container, str):
                        image(container, container_address)
                    else:
                        mapping(container)
                        image(container.get("image"), container_address + ("image",))
                        options = container.get("options", "")
                        if not isinstance(options, str):
                            raise ValueError("Invalid container options")
                        if re.search(r"(?:^|\s)--privileged(?:\s|=true\b|$)", options):
                            report("workflow-privileged-container", "HIGH", container_address + ("options",),
                                   "Workflow container requests privileged host access.", "admin")
                if "steps" in job:
                    steps(job["steps"], address + ("steps",), privileged)
                elif "uses" not in job:
                    raise ValueError("Job has no steps or reusable workflow")
        except (ValueError, TypeError, yaml.YAMLError, RecursionError):
            report("workflow-config-invalid", "HIGH", (),
                   "Workflow could not be completely inspected: malformed structure, duplicate keys, aliases, or parsing bounds.",
                   fix="Use an unambiguous supported workflow structure and scan again.")
