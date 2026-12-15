"""Detect pointer-only Git LFS content; never hydrate or fetch missing objects."""
import configparser
import re
from pathlib import PurePosixPath
from urllib.parse import urlsplit

LFS_BLOCKS = {"lfs-pointer-invalid", "lfs-content-unavailable", "lfs-config-uninspected", "lfs-inspection-limit"}
VERSIONS = {"https://git-lfs.github.com/spec/v1", "https://hawser.github.com/spec/v1"}


def inspect_lfs(bodies, add):
    result = {"pointers": [], "configurations": []}
    for path, body in sorted(bodies.items()):
        def report(rule, detail, severity="HIGH", cap=None):
            add(rule, severity, "git-lfs", path, detail=detail, include_snippet=False, cap=cap, node="lfs")
        if PurePosixPath(path).name == ".lfsconfig":
            row = {"path": path, "valid": True, "endpoints": 0}
            result["configurations"].append(row)
            try:
                parser = configparser.ConfigParser(interpolation=None, strict=True)
                parser.read_string(body)
                for section in parser.sections():
                    if section.casefold() != "lfs":
                        report("lfs-config-uninspected", "LFS configuration includes external sections outside the inspected subset.")
                        row["valid"] = False
                        continue
                    for key, value in parser.items(section):
                        if key in {"url", "pushurl"}:
                            endpoint = urlsplit(value.strip().strip('"'))
                            if endpoint.scheme not in {"http", "https", "ssh"} or not endpoint.hostname:
                                raise ValueError
                            row["endpoints"] += 1
                            report("lfs-endpoint-override", "LFS configuration redirects object transfer to a configured endpoint.", cap="network")
                            if endpoint.scheme == "http":
                                report("lfs-cleartext-endpoint", "LFS object transfer uses cleartext HTTP.")
                        elif key not in {"access", "locksverify", "fetchinclude", "fetchexclude"}:
                            report("lfs-config-uninspected", "LFS configuration option requires additional inspection.")
                            row["valid"] = False
            except (ValueError, configparser.Error):
                row["valid"] = False
                report("lfs-config-uninspected", "LFS transfer configuration could not be fully inspected.")
        if not body.startswith(("version https://git-lfs.github.com/spec/", "version https://hawser.github.com/spec/")):
            continue
        row = {"path": path, "pointer_valid": False, "payload_inspected": False}
        result["pointers"].append(row)
        if len(result["pointers"]) > 1024:
            report("lfs-inspection-limit", "Git LFS pointer inspection exceeds its 1,024-pointer budget.")
            break
        try:
            if len(body.encode("utf-8")) >= 1024 or not body.endswith("\n") or "\r" in body:
                raise ValueError
            values, keys = {}, []
            for line in body.splitlines():
                key, separator, value = line.partition(" ")
                if not separator or not re.fullmatch(r"[a-z0-9.-]+", key) or not value or value.startswith(" ") or key in values:
                    raise ValueError
                values[key] = value
                keys.append(key)
            if not keys or keys[0] != "version" or keys[1:] != sorted(keys[1:]) or values["version"] not in VERSIONS:
                raise ValueError
            if not re.fullmatch(r"sha256:[0-9a-f]{64}", values["oid"]) or not re.fullmatch(r"0|[1-9][0-9]*", values["size"]):
                raise ValueError
            size = int(values["size"])
            if size > 2**63 - 1:
                raise ValueError
            row.update(pointer_valid=True, oid=values["oid"], size=size,
                       extension_keys=sorted(set(values) - {"version", "oid", "size"}))
            report("lfs-content-unavailable", "This file is a Git LFS pointer; its referenced payload was not supplied at this path and has not been inspected.")
        except (ValueError, KeyError, TypeError):
            report("lfs-pointer-invalid", "Git LFS pointer identity, size, version or canonical encoding is malformed or unsupported.")
    return result
