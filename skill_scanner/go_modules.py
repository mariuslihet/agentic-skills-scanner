"""Offline Go module directives, h1 checksums and actual module ZIP content."""
import base64
import hashlib
import io
import json
import re
import stat
import tarfile
import zipfile
from pathlib import PurePosixPath

from .artifact_bytes import read_artifact
from .artifacts import archive_scope
from .inventory import MAX_FILE, MAX_FILES, MAX_TOTAL, unsafe_member
from .requirements import include_path
from .advisories import version_key

GO_BLOCKS = {"go-mod-invalid", "go-sum-invalid", "go-checksum-missing", "go-replacement-unresolved",
             "go-path-escape", "go-artifact-mismatch", "go-mod-uninspected", "go-workspace-unresolved",
             "go-artifact-required-missing", "go-artifact-pin-required", "go-module-required"}


def module_path(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9._~+/-]+", value) or value.startswith(("/", ".")) or any(p in {"", ".", ".."} for p in value.split("/")):
        raise ValueError("Invalid module path")
    return value


def go_version(value):
    if not isinstance(value, str) or not value.startswith("v"):
        raise ValueError("Non-canonical Go version")
    version_key("npm", value[1:])
    return value


def go_directives(body):
    """Strict data lexer for single-line and parenthesized module directives."""
    block, records = None, []
    for line, text in enumerate(body.splitlines(), 1):
        tokens, position = [], 0
        while position < len(text):
            if text[position].isspace():
                position += 1
                continue
            if text[position:position + 2] == "//":
                break
            match = re.match(r'"(?:[^"\\]|\\.)*"|=>|[()]|[^\s()"]+', text[position:])
            if not match:
                raise ValueError("Invalid Go directive token")
            value = match[0]
            tokens.append(json.loads(value) if value.startswith('"') else value)
            position += len(value)
        if not tokens:
            continue
        if len(records) > 10000:
            raise ValueError("Go directive budget exceeded")
        if block:
            if tokens == [")"]:
                block = None
                continue
            if "(" in tokens or ")" in tokens:
                raise ValueError("Invalid nested Go directive")
            records.append((block, tokens, line))
        elif len(tokens) == 2 and tokens[1] == "(":
            block = tokens[0]
        elif "(" in tokens or ")" in tokens:
            raise ValueError("Invalid Go directive block")
        else:
            records.append((tokens[0], tokens[1:], line))
    if block:
        raise ValueError("Unclosed Go directive block")
    return records


def h1_zip(data, module, version):
    """Go dirhash.HashZip/Hash1; compressed bytes are deliberately not the h1 input."""
    escaped = lambda value: re.sub(r"[A-Z]", lambda m: "!" + m[0].lower(), value)
    prefix = escaped(module) + "@" + escaped(version) + "/"
    summary, total = [], 0
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        entries = archive.infolist()
        if len(entries) > MAX_FILES or len({e.filename for e in entries}) != len(entries):
            raise ValueError("Module ZIP member budget or duplicate path")
        for entry in sorted(entries, key=lambda e: e.filename):
            if not entry.filename.startswith(prefix) or any(ord(c) < 32 for c in entry.filename) or unsafe_member(entry.filename) or stat.S_ISLNK(entry.external_attr >> 16) or entry.flag_bits & 1:
                raise ValueError("Unsafe module ZIP member")
            total += entry.file_size
            if entry.file_size > MAX_FILE or total > MAX_TOTAL:
                raise ValueError("Module ZIP content budget exceeded")
            body = archive.read(entry)
            summary.append(hashlib.sha256(body).hexdigest() + "  " + entry.filename + "\n")
    if not summary:
        raise ValueError("Empty module ZIP")
    return "h1:" + base64.b64encode(hashlib.sha256("".join(summary).encode()).digest()).decode()


def inspect_go_module(bundle, path, add, finding, required=False):
    parent = path.rsplit("/", 1)[0] + "/" if "/" in path else ""
    result = {"path": path, "module": None, "complete": True, "requires": [], "replacements": [],
              "checksums": [], "artifacts": [], "build_list_verified": False, "require_artifacts": required}

    def report(rule, detail, line=1, severity="HIGH", cap=None):
        if rule in GO_BLOCKS:
            result["complete"] = False
        finding(rule, path, detail, severity, line, cap=cap)

    try:
        sums = {}
        source = bundle["bodies"].get(parent + "go.sum", "")
        for line, text in enumerate(source.splitlines(), 1):
            if not text.strip():
                continue
            values = text.split()
            if len(values) != 3 or len(sums) >= 10000:
                raise ValueError("Invalid go.sum record")
            name, version, pin = values
            module_path(name)
            go_version(version.removesuffix("/go.mod"))
            if not pin.startswith("h1:"):
                raise ValueError("Unsupported go.sum algorithm")
            digest = base64.b64decode(pin[3:], validate=True)
            if len(digest) != 32 or base64.b64encode(digest).decode() != pin[3:] or (name, version) in sums:
                raise ValueError("Malformed or duplicate go.sum pin")
            sums[(name, version)] = pin
            result["checksums"].append({"module": name, "version": version, "integrity": pin})
    except (ValueError, TypeError):
        report("go-sum-invalid", "Go checksum records are malformed, duplicated or unsupported.")
        sums = {}
    try:
        requirements, replacements, exclusions = {}, {}, set()
        for directive, values, line in go_directives(bundle["bodies"][path]):
            if directive == "module":
                if len(values) != 1 or result["module"] is not None:
                    raise ValueError
                result["module"] = module_path(values[0])
            elif directive in {"go", "toolchain"}:
                pattern = r"\d+\.\d+(?:\.\d+)?" if directive == "go" else r"go\d+\.\d+(?:\.\d+)?|default"
                if len(values) != 1 or not re.fullmatch(pattern, values[0]):
                    raise ValueError
                if directive == "toolchain":
                    report("go-toolchain-selection", "Go configuration selects a toolchain; automatic downloading depends on the runtime environment.", line, "MEDIUM", "network")
            elif directive in {"require", "exclude"}:
                if len(values) != 2:
                    raise ValueError
                name, version = module_path(values[0]), go_version(values[1])
                if directive == "exclude":
                    exclusions.add((name, version))
                else:
                    if name in requirements:
                        raise ValueError
                    requirements[name] = (version, line)
            elif directive == "replace":
                if values.count("=>") != 1:
                    raise ValueError
                middle = values.index("=>")
                left, right = values[:middle], values[middle + 1:]
                if len(left) not in {1, 2} or len(right) not in {1, 2}:
                    raise ValueError
                name = module_path(left[0])
                version = go_version(left[1]) if len(left) == 2 else None
                if (name, version) in replacements:
                    raise ValueError
                replacements[(name, version)] = (right, line)
                result["replacements"].append({"module": name, "version": version, "local": len(right) == 1})
                if len(right) == 1:
                    if required:
                        report("go-artifact-pin-required", "Strict Go artifact policy cannot bind a local replacement to remote ZIP/go.mod pins.", line)
                    try:
                        if right[0] not in {".", ".."} and not right[0].startswith(("./", "../")):
                            raise ValueError
                        target = include_path(path, right[0].rstrip("/") + "/go.mod")
                        if not target.startswith(parent):
                            raise ValueError
                        if target not in bundle["bodies"]:
                            report("go-replacement-unresolved", "Local replacement module manifest was not supplied.", line)
                    except (ValueError, TypeError):
                        report("go-path-escape", "Local Go replacement leaves the supplied project boundary.", line)
                else:
                    module_path(right[0])
                    go_version(right[1])
            elif directive in {"retract", "godebug", "ignore", "tool"}:
                if not values:
                    raise ValueError
                report("go-" + directive + "-declaration", "Go manifest includes a " + directive + " declaration requiring contextual review.", line, "MEDIUM", "process" if directive == "tool" else None)
            else:
                report("go-mod-uninspected", "Go manifest contains a directive outside the supported grammar.", line)
        if result["module"] is None:
            raise ValueError
        for name, (version, line) in requirements.items():
            replacement = replacements.get((name, version), replacements.get((name, None)))
            effective_name, effective_version = name, version
            if replacement:
                right, source_line = replacement
                if len(right) == 1:
                    try:
                        target = include_path(path, right[0].rstrip("/") + "/go.mod")
                        if not target.startswith(parent):
                            raise ValueError
                        if target not in bundle["bodies"]:
                            report("go-replacement-unresolved", "Local replacement module manifest was not supplied.", source_line)
                        else:
                            report("go-local-replacement", "Go replaces a dependency with supplied local source; transitive build selection is not resolved.", source_line, "MEDIUM")
                    except (ValueError, TypeError):
                        report("go-path-escape", "Local Go replacement leaves the supplied project boundary.", source_line)
                    add("golang", name, version, path, origin="go-local-replacement")
                    result["requires"].append({"module": name, "version": version, "local": True})
                    continue
                effective_name, effective_version = module_path(right[0]), go_version(right[1])
                report("go-module-replacement", "Go replaces a required module identity or version.", source_line, "MEDIUM")
            if (effective_name, effective_version) in exclusions:
                report("go-replacement-unresolved", "A required module version is excluded, so its effective selection cannot be established offline.", line)
            pins = [sums[(effective_name, key)] for key in (effective_version, effective_version + "/go.mod") if (effective_name, key) in sums]
            if len(pins) != 2:
                report("go-checksum-missing", "A required module lacks a ZIP or go.mod h1 checksum.", line)
            add("golang", effective_name, effective_version, path, integrity=", ".join(pins) or None, origin="go-minimum-requirement")
            result["requires"].append({"module": effective_name, "version": effective_version, "local": False})
        project_roots = {(archive_scope(f["path"]), str(PurePosixPath(f["path"].rsplit("!/", 1)[-1]).parent))
                         for f in bundle["files"] if PurePosixPath(f["path"]).name == "go.mod"}
        def belongs(target):
            relative = target.rsplit("!/", 1)[-1]
            owners = [directory for scope, directory in project_roots if scope == archive_scope(target) and directory != "." and relative.startswith(directory + "/")]
            owner = max(owners, key=len) if owners else None
            module_directory = str(PurePosixPath(path.rsplit("!/", 1)[-1]).parent)
            return owner is None or owner == module_directory
        candidates = [(f["path"], False) for f in bundle["files"] if f["kind"] == "archive" and f["path"].endswith(".zip")
                      and archive_scope(f["path"]) == archive_scope(path) and f["path"].startswith(parent) and belongs(f["path"])]
        if bundle.get("container") and bundle["container"]["path"].endswith(".zip") and not archive_scope(path):
            candidates.append((bundle["container"]["path"], True))
        for artifact, container in candidates[:128]:
            data = read_artifact(bundle, artifact, container=container)
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                entries = archive.infolist()
                first = next((e.filename for e in entries if "@v" in e.filename), "")
            if not first:
                continue
            prefix = first.split("@", 1)
            module = re.sub(r"!([a-z])", lambda m: m[1].upper(), prefix[0])
            version = prefix[1].split("/", 1)[0]
            pin = sums.get((module, version))
            if pin is None:
                continue
            actual = h1_zip(data, module, version)
            status = "matched" if actual == pin else "mismatch"
            result["artifacts"].append({"path": artifact, "module": module, "version": version, "kind": "zip", "status": status, "actual_h1": actual})
            if status != "matched":
                report("go-artifact-mismatch", "Supplied Go module ZIP content disagrees with its go.sum h1 pin.")
        if len(candidates) > 128:
            report("go-mod-uninspected", "Go module archive comparison budget exceeded.")
        for file in bundle["files"]:
            if not file["path"].endswith(".mod") or archive_scope(file["path"]) != archive_scope(path) or not file["path"].startswith(parent) or not belongs(file["path"]):
                continue
            for record in result["requires"]:
                if record["local"]:
                    continue
                escaped = re.sub(r"[A-Z]", lambda m: "!" + m[0].lower(), record["module"])
                suffix = escaped + "/@v/" + record["version"] + ".mod"
                if not (file["path"] == suffix or file["path"].endswith("/" + suffix)):
                    continue
                pin = sums.get((record["module"], record["version"] + "/go.mod"))
                if pin:
                    actual = "h1:" + base64.b64encode(hashlib.sha256((file["sha256"] + "  go.mod\n").encode()).digest()).decode()
                    status = "matched" if actual == pin else "mismatch"
                    result["artifacts"].append({"path": file["path"], "module": record["module"], "version": record["version"], "kind": "go.mod", "status": status, "actual_h1": actual})
                    if status != "matched":
                        report("go-artifact-mismatch", "Supplied proxy go.mod content disagrees with its go.sum h1 pin.")
        if required:
            verified = {(item["module"], item["version"], item["kind"]) for item in result["artifacts"] if item["status"] == "matched"}
            for record in result["requires"]:
                if record["local"]:
                    continue
                for kind in ("zip", "go.mod"):
                    if (record["module"], record["version"], kind) not in verified:
                        report("go-artifact-required-missing", "Strict Go policy requires a supplied, h1-matching " + kind + " artifact for " + record["module"] + " " + record["version"] + ".")
    except (ValueError, KeyError, TypeError, AttributeError, OSError, zipfile.BadZipFile, tarfile.TarError, RuntimeError, EOFError):
        report("go-mod-invalid", "Go module directives or supplied artifacts could not be completely inspected.")
    return result


def inspect_go_workspace(bundle, path, finding):
    result = {"path": path, "complete": True, "modules": []}
    parent = path.rsplit("/", 1)[0] + "/" if "/" in path else ""
    def report(rule, detail, line=1):
        result["complete"] = False
        finding(rule, path, detail, "HIGH", line)
    try:
        identities = set()
        for directive, values, line in go_directives(bundle["bodies"][path]):
            if directive == "use":
                if len(values) != 1:
                    raise ValueError
                try:
                    target = include_path(path, values[0].rstrip("/") + "/go.mod")
                    if not target.startswith(parent):
                        raise ValueError
                except ValueError:
                    report("go-path-escape", "Go workspace module leaves its supplied workspace boundary.", line)
                    continue
                if target not in bundle["bodies"]:
                    report("go-workspace-unresolved", "Go workspace member manifest was not supplied.", line)
                    continue
                names = [args[0] for key, args, _ in go_directives(bundle["bodies"][target]) if key == "module" and len(args) == 1]
                if len(names) != 1 or names[0] in identities:
                    raise ValueError
                module_path(names[0])
                identities.add(names[0])
                result["modules"].append({"manifest": target, "module": names[0]})
            elif directive in {"go", "toolchain"}:
                pattern = r"\d+\.\d+(?:\.\d+)?" if directive == "go" else r"go\d+\.\d+(?:\.\d+)?|default"
                if len(values) != 1 or not re.fullmatch(pattern, values[0]):
                    raise ValueError
            elif directive == "replace":
                report("go-workspace-unresolved", "Workspace replacements can change module selection and need separate resolution.", line)
            elif directive == "godebug":
                finding("go-godebug-declaration", path, "Go workspace sets runtime debug options.", "MEDIUM", line)
            else:
                report("go-mod-uninspected", "Workspace directive is outside the supported grammar.", line)
        if not result["modules"]:
            report("go-workspace-unresolved", "No supplied workspace module could be established.")
    except (ValueError, KeyError, TypeError, AttributeError):
        report("go-mod-invalid", "Go workspace metadata could not be completely inspected.")
    return result
