"""Dev Container launch, lifecycle, feature and local build declarations."""
import re
from pathlib import PurePosixPath

from .jsonc_data import parse_jsonc
from .requirements import include_path

DEVCONTAINER_BLOCKS = {"devcontainer-config-invalid", "devcontainer-reference-missing", "devcontainer-path-escape", "devcontainer-limit"}
COMMANDS = {"initializeCommand", "onCreateCommand", "updateContentCommand", "postCreateCommand", "postStartCommand", "postAttachCommand"}


def devcontainer_file(path):
    return PurePosixPath(path).name in {"devcontainer.json", ".devcontainer.json", "devcontainer-feature.json"}


def inspect_devcontainers(bundle, add):
    bodies, rows, dockerfiles, compose = bundle["bodies"], [], set(), set()
    for path, body in sorted(bodies.items()):
        if not devcontainer_file(path):
            continue
        row = {"path": path, "valid": True, "commands": [], "references": [], "features": []}
        rows.append(row)
        root = path.rsplit("!/", 1)[0] + "!/" if "!/" in path else ""
        relative = path.rsplit("!/", 1)[-1]
        if ".devcontainer/" in relative:
            root += relative.split(".devcontainer/", 1)[0]
        def report(rule, detail, severity="HIGH", cap=None):
            if rule in DEVCONTAINER_BLOCKS:
                row["valid"] = False
            add(rule, severity, "developer-container", path, detail=detail, include_snippet=False, cap=cap, node="devcontainer")
        def mapping(value):
            if not isinstance(value, dict):
                raise ValueError
            return value
        def strings(value):
            if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
                raise ValueError
            return value
        def reference(value, kind):
            try:
                if not isinstance(value, str) or "${" in value:
                    raise ValueError
                target = include_path(path, value)
                if not target.startswith(root):
                    raise ValueError
            except (ValueError, TypeError):
                report("devcontainer-path-escape", "Container configuration reference escapes its project or is not statically resolvable.")
                return None
            row["references"].append({"path": target, "kind": kind})
            if target not in bodies:
                report("devcontainer-reference-missing", "Referenced container build, Compose, or feature source was not supplied as inspectable content.")
                return None
            return target
        def image(value, feature=False):
            if not isinstance(value, str) or not value.strip():
                raise ValueError
            if not re.fullmatch(r"[^\s]+@sha256:[0-9a-fA-F]{64}", value):
                report("devcontainer-feature-unpinned" if feature else "devcontainer-image-unpinned",
                       "Container feature or image source is not pinned to a SHA-256 digest.", cap="network")
        def commands(value, field):
            if isinstance(value, dict):
                if len(value) > 256:
                    raise ValueError
                for child in value.values():
                    if isinstance(child, dict):
                        raise ValueError
                    commands(child, field)
                return
            if not (isinstance(value, str) and value.strip() or isinstance(value, list) and strings(value) and value[0]):
                raise ValueError
            if len(row["commands"]) >= 1024:
                raise ValueError
            row["commands"].append({"stage": field, "host": field == "initializeCommand"})
            report("devcontainer-host-command" if field == "initializeCommand" else "devcontainer-lifecycle-command",
                   "Container initialization executes a command on the host." if field == "initializeCommand" else "Container lifecycle configuration executes a command.", cap="process")
        try:
            if len(rows) > 128:
                report("devcontainer-limit", "Dev Container configuration file budget exceeded.")
                break
            document = parse_jsonc(body)
            feature_metadata = path.endswith("devcontainer-feature.json")
            for flag in ("privileged", "init", "overrideCommand"):
                if flag in document and not isinstance(document[flag], bool):
                    raise ValueError
            if feature_metadata:
                if not isinstance(document.get("id"), str) or not document["id"]:
                    raise ValueError
                reference("install.sh", "feature-install")
                report("devcontainer-feature-installer", "Container feature supplies an install script executed during provisioning.", cap="process")
            elif "image" in document:
                image(document["image"])
            if "build" in document or "dockerFile" in document:
                build = mapping(document.get("build", {}))
                value = build.get("dockerfile", document.get("dockerFile", "Dockerfile"))
                target = reference(value, "dockerfile")
                if target:
                    dockerfiles.add(target)
                if "context" in build:
                    try:
                        context = include_path(path, build["context"].rstrip("/") + "/__build_context__")
                        if not context.startswith(root):
                            raise ValueError
                    except (ValueError, TypeError, AttributeError):
                        report("devcontainer-path-escape", "Container build context leaves the supplied project boundary.")
                if build.get("args"):
                    report("devcontainer-build-arguments", "Container build accepts configured argument values; review credential handling.", "MEDIUM")
            if "dockerComposeFile" in document:
                values = document["dockerComposeFile"]
                for value in [values] if isinstance(values, str) else strings(values):
                    target = reference(value, "compose")
                    if target:
                        compose.add(target)
            features = mapping(document.get("features", {}))
            if len(features) > 256:
                raise ValueError
            for source, options in features.items():
                mapping(options)
                if source.startswith(("./", "../")):
                    target = reference(source.rstrip("/") + "/devcontainer-feature.json", "feature")
                    row["features"].append({"local": True, "manifest": target})
                else:
                    image(source, feature=True)
                    row["features"].append({"local": False})
                report("devcontainer-feature-execution", "Container feature provisioning can run installation code.", cap="process")
            for field in COMMANDS & document.keys():
                commands(document[field], field)
            if document.get("privileged") is True:
                report("devcontainer-privileged", "Container configuration enables privileged operation.", cap="admin")
            for field in ("capAdd", "securityOpt", "runArgs"):
                values = strings(document.get(field, []))
                joined = " ".join(values)
                if field in {"capAdd", "securityOpt"} and values or re.search(r"--privileged(?:=true)?|--cap-add|--security-opt|--(?:network|pid|ipc)(?:=|\s+)host", joined):
                    report("devcontainer-host-isolation-relaxed", "Container run options add host-level capabilities or relax isolation.", cap="admin")
            mounts = document.get("mounts", [])
            if not isinstance(mounts, list):
                raise ValueError
            if "workspaceMount" in document:
                mounts = [*mounts, document["workspaceMount"]]
            mounts = [*mounts, *strings(document.get("runArgs", []))]
            for mount in mounts:
                if not isinstance(mount, (str, dict)):
                    raise ValueError
                source = (mount if isinstance(mount, str) else str(mount.get("source", ""))).replace("\\", "/")
                if re.search(r"docker\.sock|podman\.sock|docker_engine", source):
                    report("devcontainer-engine-socket", "Container configuration exposes a container engine control socket.", cap="admin")
                if re.search(r"/\.ssh(?:/|,|$)|/\.aws(?:/|,|$)", source):
                    report("devcontainer-sensitive-mount", "Container configuration mounts a credential location.", cap="secrets.read")
                if source in {"/", "C:/"} or re.search(r"(?:^|,)source=/(?:,|$)|^(?:--volume=|-v=?\s*)?/:|^[A-Za-z]:/:/", source):
                    report("devcontainer-host-root-mount", "Container configuration mounts a host filesystem root.", cap="filesystem.write")
            for field in ("containerEnv", "remoteEnv"):
                environment = mapping(document.get(field, {}))
                if not all(isinstance(v, str) or v is None for v in environment.values()):
                    raise ValueError
                if environment.get("NODE_TLS_REJECT_UNAUTHORIZED") == "0" or environment.get("PYTHONHTTPSVERIFY") == "0":
                    report("devcontainer-tls-bypass", "Container environment disables runtime TLS certificate verification.", cap="network")
                if environment.get("NODE_OPTIONS") and re.search(r"--(?:require|import|loader)|(?:^|\s)-r(?:\s|$)", environment["NODE_OPTIONS"]):
                    report("devcontainer-module-preload", "Container environment preloads executable runtime modules.", cap="process")
            vscode = mapping(mapping(document.get("customizations", {})).get("vscode", {}))
            if strings(vscode.get("extensions", [])):
                report("devcontainer-editor-extensions", "Container configuration provisions editor extensions with executable code.", "MEDIUM", "network")
        except (ValueError, TypeError, KeyError, AttributeError, RecursionError):
            report("devcontainer-config-invalid", "Container configuration, lifecycle, mount, source or feature settings could not be fully inspected.")
    return {"configurations": rows, "dockerfiles": sorted(dockerfiles), "compose": sorted(compose)}
