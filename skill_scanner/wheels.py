"""Verify packed wheel metadata and RECORD against the bounded byte inventory."""

import base64
import csv
import configparser
import io
import re
from email import policy
from email.parser import Parser
from pathlib import Path, PurePosixPath

from packaging.tags import parse_tag
from packaging.utils import canonicalize_name, parse_wheel_filename
from packaging.version import Version
from packaging.requirements import Requirement
from packaging.specifiers import SpecifierSet

from .inventory import unsafe_member


def inspect_wheels(bundle, add):
    root = Path(bundle["root"])
    scopes = {"": root.name} if root.suffix.lower() == ".whl" else {}
    for item in bundle["files"]:
        path = item["path"]
        if path.lower().endswith(".whl"):
            scopes[path + "!/"] = PurePosixPath(path).name
        prefix, separator, member = path.rpartition("!/")
        if not separator:
            member = path
        parts = member.split("/")
        # Also recognize wheel contents carried in an archive with a different suffix.
        if len(parts) == 2 and parts[0].endswith(".dist-info") and parts[1] == "WHEEL":
            if separator:
                scopes.setdefault(prefix + "!/", PurePosixPath(prefix).name)
            elif root.is_file():
                scopes.setdefault("", root.name)
    results = []
    for prefix, filename in sorted(scopes.items()):
        files = {f["path"][len(prefix):]: f for f in bundle["files"]
                 if f["path"].startswith(prefix) and "!/" not in f["path"][len(prefix):]}
        result = {"path": prefix[:-2] if prefix else filename, "name": None, "version": None,
                  "metadata_valid": False, "record_status": "failed", "checked_files": 0, "entrypoints": []}
        results.append(result)
        failed = False

        def finding(rule, detail, member="", severity="HIGH", line=1):
            nonlocal failed
            failed = True
            add(rule, severity, "wheel-integrity", prefix + member if member else result["path"],
                line, detail=detail, include_snippet=False, node="wheel-record",
                remediation="Obtain an intact wheel from a trusted source and verify its external digest or signature.")

        def header_file(member):
            body = bundle["bodies"].get(prefix + member)
            if body is None:
                raise ValueError("Missing or unreadable wheel metadata")
            headers = Parser(policy=policy.default).parsestr(body, headersonly=True)
            if headers.defects:
                raise ValueError("Malformed metadata headers")
            return headers

        def single(headers, key):
            values = headers.get_all(key, [])
            if len(values) != 1 or not str(values[0]).strip():
                raise ValueError("Missing or duplicate required metadata header")
            return str(values[0]).strip()

        info_dirs = {name.split("/")[0] for name in files
                     if name.split("/")[0].endswith(".dist-info")}
        if len(info_dirs) != 1:
            finding("wheel-metadata-invalid", "Wheel must contain exactly one top-level distribution metadata directory.")
            continue
        info = next(iter(info_dirs))
        record = info + "/RECORD"
        try:
            metadata = header_file(info + "/METADATA")
            name = canonicalize_name(single(metadata, "Name"), validate=True)
            version = Version(single(metadata, "Version"))
            declared_requirements = metadata.get_all("Requires-Dist", [])
            if len(declared_requirements) > 1000:
                raise ValueError("Wheel dependency metadata exceeds its entry budget")
            for requirement in declared_requirements:
                Requirement(str(requirement))
            python_headers = metadata.get_all("Requires-Python", [])
            if len(python_headers) > 1:
                raise ValueError("Duplicate Python compatibility header")
            python_requirement = str(SpecifierSet(str(python_headers[0]))) if python_headers else ""
            if not re.fullmatch(r"[12]\.\d+", single(metadata, "Metadata-Version")):
                raise ValueError("Unsupported core metadata version")
            directory_name, directory_version = info[:-10].rsplit("-", 1)
            if canonicalize_name(directory_name, validate=True) != name or Version(directory_version) != version:
                raise ValueError("Distribution directory disagrees with metadata")
            wheel = header_file(info + "/WHEEL")
            if single(wheel, "Wheel-Version") != "1.0":
                raise ValueError("Unsupported wheel format version")
            if single(wheel, "Root-Is-Purelib") not in {"true", "false"}:
                raise ValueError("Invalid install scheme")
            tags = wheel.get_all("Tag", [])
            if not tags:
                raise ValueError("Missing wheel compatibility tags")
            expanded_tags = set().union(*(parse_tag(str(tag)) for tag in tags))
            if filename.lower().endswith(".whl"):
                file_name, file_version, file_build, file_tags = parse_wheel_filename(filename)
                if (file_name != name or file_version != version or file_tags != expanded_tags):
                    raise ValueError("Wheel filename disagrees with metadata or tags")
                build_headers = wheel.get_all("Build", [])
                expected_build = f"{file_build[0]}{file_build[1]}" if file_build else None
                if ([str(value).strip() for value in build_headers]
                        != ([expected_build] if expected_build is not None else [])):
                    raise ValueError("Wheel build tag disagrees with metadata")
            result.update(name=name, version=str(version), metadata_valid=True,
                          metadata_path=prefix + info + "/METADATA", requires_python=python_requirement)
        except (ValueError, TypeError, IndexError):
            finding("wheel-metadata-invalid", "Wheel name, version, compatibility tags, or required metadata could not be verified.")

        entrypoint_path = info + "/entry_points.txt"
        if entrypoint_path in files:
            try:
                parser = configparser.ConfigParser(interpolation=None, strict=True)
                parser.optionxform = str
                parser.read_string(bundle["bodies"][prefix + entrypoint_path])
                if parser.defaults():
                    raise ValueError("Entry-point defaults are unsupported")
                for group in parser.sections():
                    if not re.fullmatch(r"\w+(?:\.\w+)*", group):
                        raise ValueError("Invalid entry-point group")
                    for name, target in parser.items(group):
                        if len(result["entrypoints"]) >= 1000:
                            raise ValueError("Wheel entry-point budget exceeded")
                        match = re.fullmatch(r"([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)(?::([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*))?(?:\s*\[[\w., -]+\])?", target.strip())
                        if not re.fullmatch(r"[\w.-]{1,300}", name) or not match:
                            raise ValueError("Unsupported entry point")
                        script = group in {"console_scripts", "gui_scripts"}
                        if script and not match[2]:
                            raise ValueError("Script entry point lacks a callable")
                        result["entrypoints"].append({"group": group, "name": name, "module": match[1],
                                                      "attribute": match[2], "path": prefix + entrypoint_path})
                        add("wheel-command-entrypoint" if script else "wheel-plugin-entrypoint", "MEDIUM",
                            "python-installation", prefix + entrypoint_path,
                            detail="Wheel declares an executable command wrapper." if script else "Wheel declares a plugin entry point for host discovery.",
                            include_snippet=False, cap="process", node="entry-point",
                            remediation="Review the declared module and callable before invoking the command or loading the plugin.")
            except (ValueError, KeyError, configparser.Error):
                finding("wheel-entrypoint-invalid", "Wheel entry-point declarations could not be completely inspected.", entrypoint_path)

        body = bundle["bodies"].get(prefix + record)
        if body is None:
            finding("wheel-record-invalid", "Wheel RECORD is missing or unreadable.", record)
            continue
        seen = set()
        signatures = {record + ".jws", record + ".p7s"}
        try:
            reader = csv.reader(io.StringIO(body, newline=""), strict=True)
            for row in reader:
                line = reader.line_num
                if len(row) != 3:
                    finding("wheel-record-invalid", "RECORD row must have exactly three columns.", record, line=line)
                    continue
                member, digest, size = row
                if (not member or "\\" in member or unsafe_member(member)
                        or str(PurePosixPath(member)) != member or member == "."):
                    finding("wheel-record-path-escape", "RECORD contains an unsafe or ambiguous member path.", record,
                            severity="CRITICAL", line=line)
                    continue
                if member in seen or member in signatures:
                    finding("wheel-record-invalid", "RECORD contains a duplicate or prohibited signature-file entry.", record, line=line)
                    continue
                seen.add(member)
                if member not in files:
                    finding("wheel-record-missing-file", "RECORD references a file absent from the inspected wheel.", record, line=line)
                    continue
                if member == record:
                    if digest or size:
                        finding("wheel-record-invalid", "RECORD must leave its own hash and size empty.", record, line=line)
                    continue
                algorithm, separator, encoded = digest.partition("=")
                if not separator or algorithm not in {"sha256", "sha384", "sha512"}:
                    finding("wheel-record-unsupported-hash", "RECORD hash is missing, weak, or outside supported SHA-2 algorithms.", record, line=line)
                    continue
                expected_length = {"sha256": 32, "sha384": 48, "sha512": 64}[algorithm]
                if not re.fullmatch(r"[A-Za-z0-9_-]{43,86}", encoded):
                    finding("wheel-record-invalid", "RECORD hash is not an unpadded URL-safe digest.", record, line=line)
                    continue
                raw_digest = base64.b64decode(encoded + "=" * (-len(encoded) % 4), altchars=b"-_", validate=True)
                if (len(raw_digest) != expected_length
                        or base64.urlsafe_b64encode(raw_digest).decode().rstrip("=") != encoded):
                    finding("wheel-record-invalid", "RECORD digest length disagrees with its algorithm.", record, line=line)
                    continue
                if not re.fullmatch(r"[0-9]{1,20}", size):
                    finding("wheel-record-invalid", "RECORD file size is missing or invalid.", record, line=line)
                    continue
                actual = files[member]
                if actual.get(algorithm) != raw_digest.hex() or actual["size"] != int(size):
                    finding("wheel-record-mismatch", "Wheel file bytes or size disagree with RECORD.", member,
                            severity="CRITICAL")
                else:
                    result["checked_files"] += 1
            if record not in seen:
                finding("wheel-record-invalid", "RECORD does not list itself.", record)
            for member in sorted(files.keys() - seen - signatures):
                finding("wheel-record-unlisted", "Wheel contains a file not listed in RECORD.", member)
        except (csv.Error, ValueError):
            finding("wheel-record-invalid", "RECORD could not be completely parsed.", record)
        if not failed:
            result["record_status"] = "verified"
    return results
