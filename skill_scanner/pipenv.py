"""Pipenv v6 inventory, source policy, and canonical manifest-hash checks."""

import hashlib
import json
import re
import tomllib
from urllib.parse import urlsplit

from packaging.markers import Marker
from packaging.specifiers import SpecifierSet
from packaging.utils import canonicalize_name
from packaging.version import Version

from .inventory import json_pairs
from .requirements import record_requirement


PIPENV_BLOCKS = {"pipenv-lock-invalid", "pipenv-lock-drift", "pipenv-source-unresolved", "pipenv-runtime-lock-uninspected"}
SECTIONS = {"source", "packages", "dev-packages", "requires", "scripts", "pipenv", "pipfile"}
ENV_MARKERS = {"python_version", "python_full_version", "sys_platform", "os_name", "platform_machine", "platform_system", "platform_release", "platform_version", "implementation_name", "implementation_version"}
DEFAULT_SOURCES = [{"name": "pypi", "url": "https://pypi.org/simple", "verify_ssl": True}]


def manifest_hash(manifest):
    data = {"_meta": {"sources": manifest.get("source", DEFAULT_SOURCES), "requires": manifest.get("requires", {})},
            "default": manifest.get("packages", {}), "develop": manifest.get("dev-packages", {})}
    data.update({key: value for key, value in manifest.items() if key not in SECTIONS | {"default", "develop"}})
    return hashlib.sha256(json.dumps(data, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def mapping(value):
    if not isinstance(value, dict):
        raise ValueError("Invalid Pipenv object")
    return value


def specifier(value):
    if not isinstance(value, str):
        raise ValueError("Invalid Pipenv version constraint")
    value = "" if value == "*" else value
    return str(SpecifierSet(value if not value or value[0] in "<>=!~" else "==" + value))


def inspect_pipenv(bundle, path, add, finding):
    parent = path.rsplit("/", 1)[0] + "/" if "/" in path else ""
    result = {"path": path, "lock": parent + "Pipfile.lock", "complete": True, "hash_matches": None, "locked_packages": 0}

    def report(rule, detail, source=path, severity="HIGH", cap=None):
        if rule in PIPENV_BLOCKS or rule in {"lock-package-missing", "dependency-parse-error", "dependency-unresolved"}:
            result["complete"] = False
        finding(rule, source, detail, severity, cap=cap)

    def sources(values, source):
        if not isinstance(values, list) or not values:
            raise ValueError("Pipenv sources are absent or malformed")
        names = set()
        for value in values:
            mapping(value)
            if not isinstance(value.get("name"), str) or value["name"] in names or not isinstance(value.get("url"), str) or not isinstance(value.get("verify_ssl"), bool):
                raise ValueError("Invalid Pipenv source identity or TLS setting")
            names.add(value["name"])
            endpoint = urlsplit(value["url"])
            if endpoint.scheme not in {"https", "http"} or not endpoint.hostname:
                report("pipenv-source-unresolved", "Pipenv source uses an unsupported or unresolved registry URL.", source)
            if "${" in value["url"]:
                report("pipenv-source-unresolved", "Package source uses environment substitution that was not expanded.", source)
            if value["verify_ssl"] is False:
                report("pipenv-tls-verification-disabled", "Pipenv source disables TLS certificate verification.", source, cap="network")
            if value["url"].lower().startswith("http://"):
                report("pipenv-cleartext-source", "Pipenv source uses cleartext HTTP.", source, cap="network")
        return names

    try:
        manifest = tomllib.loads(bundle["bodies"][path])
        source_names = sources(manifest.get("source", DEFAULT_SOURCES), path)
        categories = {"default": mapping(manifest.get("packages", {})), "develop": mapping(manifest.get("dev-packages", {}))}
        categories.update({key: mapping(value) for key, value in manifest.items() if key not in SECTIONS | {"default", "develop"}})
        requested = {}
        for group, packages in categories.items():
            requested[group] = {}
            for name, value in packages.items():
                if sum(len(packages) for packages in categories.values()) > 5000:
                    raise ValueError("Pipenv package budget exceeded")
                options = {"version": value} if isinstance(value, str) else mapping(value)
                if any(key in options for key in ("git", "path", "file")):
                    report("dependency-direct-source", "Pipfile declares a local, VCS, or direct package source.")
                    report("dependency-unresolved", "Direct Pipenv package sources are outside registry dependency coverage.")
                    continue
                constraint = specifier(options.get("version", "*"))
                extras = options.get("extras", [])
                if not isinstance(extras, list) or not all(isinstance(extra, str) for extra in extras):
                    raise ValueError("Invalid extras")
                markers = [options["markers"]] if "markers" in options else []
                markers += [key + " " + options[key] for key in ENV_MARKERS if key in options]
                marker = " and ".join("(" + str(value) + ")" for value in markers)
                if marker:
                    Marker(marker)
                declaration = name + ("[" + ",".join(extras) + "]" if extras else "") + constraint + ("; " + marker if marker else "")
                record_requirement(declaration, path, 1, add, finding)
                requested[group][canonicalize_name(name)] = constraint
                if "index" in options and options["index"] not in source_names:
                    raise ValueError("Unknown Pipenv source name")
                if options.get("editable"):
                    report("dependency-install-script", "Pipfile declares an editable installation.", cap="process")
        scripts = mapping(manifest.get("scripts", {}))
        if scripts:
            report("pipenv-script", "Pipfile declares runnable task commands; these commands were not invoked.", severity="MEDIUM", cap="process")
        pipenv_settings = mapping(manifest.get("pipenv", {}))
        if "use_pylock" in pipenv_settings and not isinstance(pipenv_settings["use_pylock"], bool):
            raise ValueError("Invalid Pipenv runtime-lock setting")
        if pipenv_settings.get("use_pylock"):
            result["runtime_lock"] = parent + "pylock.toml"
            if result["runtime_lock"] not in bundle["bodies"]:
                report("pipenv-runtime-lock-uninspected", "Pipenv selects pylock runtime behavior but its separate lock was not supplied.")
        if result["lock"] not in bundle["bodies"]:
            report("pipenv-lock-unavailable", "Pipfile.lock was not supplied; exact dependency resolution is unavailable.", severity="MEDIUM")
            return result
        lock = mapping(json.loads(bundle["bodies"][result["lock"]], object_pairs_hook=json_pairs))
        metadata = mapping(lock.get("_meta"))
        if metadata.get("pipfile-spec") != 6:
            raise ValueError("Unsupported Pipfile.lock schema")
        expected = mapping(metadata.get("hash")).get("sha256")
        if not isinstance(expected, str) or not re.fullmatch(r"[0-9a-f]{64}", expected):
            raise ValueError("Invalid Pipfile manifest hash")
        result["hash_matches"] = manifest_hash(manifest) == expected
        if not result["hash_matches"]:
            report("pipenv-lock-drift", "Pipfile's canonical dependency metadata hash differs from Pipfile.lock.", result["lock"])
        locked_sources = sources(metadata.get("sources"), result["lock"])
        for group, packages in requested.items():
            if packages and group not in lock:
                report("lock-package-missing", "Pipfile dependency category is absent from the lock.", result["lock"])
        for group, packages in lock.items():
            if group == "_meta":
                continue
            mapping(packages)
            for name, package in packages.items():
                result["locked_packages"] += 1
                if result["locked_packages"] > 5000:
                    raise ValueError("Pipenv lock budget exceeded")
                mapping(package)
                if "index" in package and package["index"] not in locked_sources:
                    raise ValueError("Unknown locked Pipenv source name")
                if any(key in package for key in ("git", "path", "file")):
                    report("dependency-unresolved", "Locked direct Pipenv sources require additional inspection.", result["lock"])
                    continue
                version = package.get("version", "")
                if not isinstance(version, str) or not version.startswith("==") or "*" in version:
                    raise ValueError("Non-exact Pipenv lock version")
                version = str(Version(version[2:]))
                if package.get("markers"):
                    Marker(package["markers"])
                hashes = package.get("hashes", [])
                if not isinstance(hashes, list) or not hashes or not all(isinstance(value, str) and re.fullmatch(r"(?:sha256:[0-9a-fA-F]{64}|sha384:[0-9a-fA-F]{96}|sha512:[0-9a-fA-F]{128})", value) for value in hashes):
                    report("lock-integrity-missing", "Pipenv package lacks valid SHA-2 artifact pins.", result["lock"])
                    hashes = []
                add("pypi", name, version, result["lock"], resolved=True, integrity=", ".join(hashes), origin="pipenv-lock")
                normalized = canonicalize_name(name)
                if normalized in requested.get(group, {}) and not SpecifierSet(requested[group][normalized]).contains(version, prereleases=True):
                    report("pipenv-lock-drift", "Locked package version does not satisfy its Pipfile declaration.", result["lock"])
            locked_names = {canonicalize_name(name) for name in packages}
            for name in requested.get(group, {}):
                if name not in locked_names:
                    report("lock-package-missing", "Pipfile dependency has no entry in its lock category.", result["lock"])
        return result
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        report("pipenv-lock-invalid", "Pipenv metadata, marker, source, or lock structure could not be completely inspected.")
        return result
