"""Resolve local Actions execution references without running checkout code."""

import re
import yaml

from .requirements import include_path
from .workflows import workflow_file, action_file, parse_workflow


WORKFLOW_REFERENCE_BLOCKS = {"workflow-reference-missing", "workflow-reference-escape",
    "workflow-reference-invalid", "workflow-reference-cycle", "workflow-reference-limit"}


def inspect_workflow_references(bodies, add):
    edges, dockerfiles, parsed, active, done = [], set(), {}, set(), set()

    def report(rule, path, detail):
        add(rule, "HIGH", "ci-supply-chain", path, detail=detail,
            include_snippet=False, node="workflow-reference")

    def workspace(path):
        scope, sep, relative = path.rpartition("!/")
        if not sep:
            relative = path
        prefix = (scope + "!/" if sep else "")
        marker = relative.find(".github/")
        return prefix + (relative[:marker] if marker >= 0 else "")

    def resolve(base, reference):
        if not isinstance(reference, str) or not reference or re.search(r"[\\:@$\x00-\x1f]", reference):
            raise ValueError("Invalid local execution reference")
        target = include_path(base + "__workspace__", reference)
        if not target.startswith(base):
            raise ValueError("Local execution reference escapes its workspace")
        return target

    def document(path):
        if path not in parsed:
            if len(parsed) >= 256:
                raise OverflowError
            parsed[path] = parse_workflow(bodies[path])[0]
        return parsed[path]

    def link(source, value, kind, base, depth):
        if not isinstance(value, str) or not value.startswith(("./", "$/")):
            return
        try:
            if value.startswith("$/") and kind != "workflow":
                raise ValueError("Workflow-relative syntax is not an action reference")
            target = base.rstrip("/") if value == "./" else resolve(base, "./" + value[2:])
            if kind == "workflow":
                if not target.startswith(base + ".github/workflows/") or not workflow_file(target):
                    raise ValueError("Local reusable workflow must be a top-level workflow YAML file")
                candidates = [target] if target in bodies else []
            else:
                directory = target.rstrip("/") + "/" if target else ""
                candidates = [directory + name for name in ("action.yml", "action.yaml")
                              if directory + name in bodies]
            if len(candidates) != 1:
                report("workflow-reference-missing" if not candidates else "workflow-reference-invalid", source,
                       "Local execution target is absent or has ambiguous action metadata.")
                return
            target = candidates[0]
            if len(edges) >= 2048:
                raise OverflowError
            edges.append({"source": source, "target": target, "kind": kind})
            if kind == "workflow":
                events = document(target).get("on", {})
                if not (events == "workflow_call" or isinstance(events, (list, dict)) and "workflow_call" in events):
                    report("workflow-reference-invalid", target, "Reusable workflow does not declare workflow_call.")
            visit(target, base, depth + 1)
        except (ValueError, yaml.YAMLError):
            report("workflow-reference-escape", source, "Local execution reference is unsafe or cannot be resolved within its workspace.")

    def visit(path, base, depth=0):
        key = (path, base)
        if key in active:
            report("workflow-reference-cycle", path, "Local execution references contain a cycle.")
            return
        if key in done:
            return
        if depth >= 10:
            report("workflow-reference-limit", path, "Local execution nesting inspection budget exceeded.")
            return
        active.add(key)
        try:
            doc = document(path)
            if workflow_file(path):
                jobs = doc.get("jobs", {})
                if not isinstance(jobs, dict):
                    raise ValueError
                groups = []
                for job in jobs.values():
                    if not isinstance(job, dict):
                        raise ValueError
                    if "uses" in job:
                        link(path, job["uses"], "workflow", base, depth)
                    groups.append(job.get("steps", []))
            else:
                runs = doc.get("runs")
                if not isinstance(runs, dict):
                    raise ValueError
                using = runs.get("using")
                groups = [runs.get("steps", [])] if using == "composite" else []
                if isinstance(using, str) and re.fullmatch(r"node\d+", using):
                    if "main" not in runs:
                        raise ValueError
                    for field in ("main", "pre", "post"):
                        if field in runs:
                            entry = resolve(path.rsplit("/", 1)[0] + "/" if "/" in path else "", runs[field])
                            if entry not in bodies:
                                report("workflow-reference-missing", path, "Node action execution entry file is absent or not inspectable.")
                            else:
                                edges.append({"source": path, "target": entry, "kind": "node-" + field})
                elif using == "docker":
                    image = runs.get("image")
                    if not isinstance(image, str):
                        raise ValueError
                    if not image.startswith("docker://"):
                        entry = resolve(path.rsplit("/", 1)[0] + "/" if "/" in path else "", image)
                        if entry not in bodies:
                            report("workflow-reference-missing", path, "Docker action build file is absent or not inspectable.")
                        else:
                            dockerfiles.add(entry)
                            edges.append({"source": path, "target": entry, "kind": "docker-build"})
                elif using != "composite":
                    raise ValueError
            for steps in groups:
                if not isinstance(steps, list):
                    raise ValueError
                for step in steps:
                    if not isinstance(step, dict):
                        raise ValueError
                    if "uses" in step:
                        link(path, step["uses"], "action", base, depth)
        except OverflowError:
            report("workflow-reference-limit", path, "Local execution graph inspection budget exceeded.")
        except (ValueError, TypeError, KeyError, yaml.YAMLError):
            report("workflow-reference-invalid", path, "Local execution metadata could not be completely resolved.")
        finally:
            active.discard(key)
            done.add(key)

    for path in sorted(bodies):
        if workflow_file(path) or action_file(path):
            visit(path, workspace(path))
    return {"nodes": sorted(parsed), "edges": edges, "dockerfiles": sorted(dockerfiles)}
