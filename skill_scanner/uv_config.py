"""uv installer source, build and credential-provider settings as static data."""
import tomllib
from pathlib import PurePosixPath
from urllib.parse import urlsplit

UV_CONFIG_BLOCKS = {"uv-config-invalid", "uv-source-uninspected"}


def inspect_uv_configuration(bodies, add):
    rows = []
    for path, body in sorted(bodies.items()):
        name = PurePosixPath(path).name
        if name not in {"uv.toml", "pyproject.toml"}:
            continue
        row = {"path": path, "valid": True, "indexes": 0, "source_overrides": 0}
        def report(rule, detail, cap=None, severity="HIGH"):
            if rule in UV_CONFIG_BLOCKS:
                row["valid"] = False
            add(rule, severity, "python-installation", path, detail=detail, include_snippet=False, cap=cap, node="uv-configuration")
        try:
            document = tomllib.loads(body)
            settings = document if name == "uv.toml" else document.get("tool", {}).get("uv", {})
            if not isinstance(settings, dict):
                raise ValueError
            if not settings:
                continue
            rows.append(row)
            for flag in ("no-build", "no-build-isolation", "require-hashes", "require-build-hashes", "no-deps"):
                if flag in settings and not isinstance(settings[flag], bool):
                    raise ValueError
            if settings.get("no-build") is False or settings.get("no-build-isolation") is True:
                report("uv-build-execution-enabled", "uv settings explicitly permit source builds or disable their isolation.", "process")
            if settings.get("require-hashes") is False or settings.get("require-build-hashes") is False:
                report("uv-hash-enforcement-disabled", "uv settings explicitly disable an artifact hash requirement.")
            if settings.get("keyring-provider") == "subprocess":
                report("uv-keyring-subprocess", "uv uses an external credential-provider process.", "secrets.read")
            insecure = settings.get("allow-insecure-host", [])
            if not isinstance(insecure, list) or not all(isinstance(v, str) for v in insecure):
                raise ValueError
            if insecure:
                report("uv-tls-verification-relaxed", "uv settings relax TLS verification for configured hosts.", "network")
            indexes = settings.get("index", [])
            if not isinstance(indexes, list) or len(indexes) > 256:
                raise ValueError
            urls = []
            for index in indexes:
                if not isinstance(index, dict) or not isinstance(index.get("url"), str):
                    raise ValueError
                urls.append(index["url"])
                if index.get("authenticate") == "never":
                    report("uv-index-auth-disabled", "uv index configuration disables authentication discovery.", severity="MEDIUM")
            for key in ("index-url", "extra-index-url", "find-links"):
                if key in settings:
                    values = settings[key] if isinstance(settings[key], list) else [settings[key]]
                    if not all(isinstance(v, str) for v in values):
                        raise ValueError
                    urls.extend(values)
            row["indexes"] = len(urls)
            for url in urls:
                endpoint = urlsplit(url)
                if endpoint.scheme not in {"http", "https"} or not endpoint.hostname or "${" in url:
                    report("uv-source-uninspected", "uv source is local, dynamic, or uses an unsupported protocol.")
                elif endpoint.scheme == "http":
                    report("uv-cleartext-source", "uv settings select a cleartext package source.", "network")
            sources = settings.get("sources", {})
            if not isinstance(sources, dict) or len(sources) > 5000:
                raise ValueError
            row["source_overrides"] = len(sources)
            if sources:
                report("uv-source-overrides", "uv configuration changes package source selection; review the associated lock and content.", "network")
            for key in ("override-dependencies", "exclude-dependencies", "dependency-metadata"):
                if settings.get(key):
                    report("uv-resolution-overrides", "uv settings replace or omit dependency resolution metadata.")
            if settings.get("index-strategy") in {"unsafe-first-match", "unsafe-best-match"}:
                report("uv-cross-index-resolution", "uv permits cross-index dependency selection requiring dependency-confusion review.", "network")
        except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
            if row not in rows:
                rows.append(row)
            report("uv-config-invalid", "uv installer settings could not be fully inspected.")
    return rows
