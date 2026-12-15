"""Coordinate Compose declarations with local and inline Dockerfiles."""

from .compose import compose_name, inspect_compose
from .dockerfiles import dockerfile_name, inspect_dockerfile


def inspect_containers(bodies, add, extra_dockerfiles=(), extra_compose=()):
    dockerfiles = {path for path in bodies if dockerfile_name(path)} | set(extra_dockerfiles)
    builds, launches, inline = [], [], []
    selected = 0
    for path, body in sorted(bodies.items()):
        if not compose_name(path) and path not in extra_compose:
            continue
        selected += 1
        if selected > 128:
            add("compose-inspection-limit", "HIGH", "container-launch", path, detail="Compose file budget exceeded.", include_snippet=False)
            continue
        summary, references, embedded = inspect_compose(path, body, bodies, add)
        launches.append(summary)
        dockerfiles.update(references)
        inline.extend((path, source, line, exact) for source, line, exact in embedded)
    for path in sorted(dockerfiles):
        selected += 1
        if selected > 256:
            add("docker-inspection-limit", "HIGH", "container-build", path, detail="Dockerfile inspection file budget exceeded.", include_snippet=False)
            continue
        builds.append(inspect_dockerfile(path, bodies[path], add))
    for path, source, offset, exact in inline:
        selected += 1
        if selected > 256:
            add("docker-inspection-limit", "HIGH", "container-build", path, detail="Inline Dockerfile inspection budget exceeded.", include_snippet=False)
            continue
        def inline_add(rule, severity, category, source_path, line=1, **options):
            add(rule, severity, category, source_path, line + offset if exact else offset, **options)
        summary = inspect_dockerfile(path, source, inline_add)
        summary["inline_at"] = offset
        summary["source_lines_exact"] = exact
        builds.append(summary)
    return {"dockerfiles": builds, "compose": launches}
