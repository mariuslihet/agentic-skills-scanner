"""Real config input, explicit unsafe mutations, and literal-address boundaries."""
import json
import tarfile
from pathlib import Path

import pytest
import yaml

from skill_scanner.analysis import analyze, redact, redact_object
from skill_scanner.inventory import inventory
from skill_scanner.profiles import address_scope, endpoints, load_profile, profile_findings
from skill_scanner.yarn_config import inspect_yarn_configuration
from skill_scanner.yaml_data import parse_yaml_mapping

CORPUS = Path(__file__).parent / "corpus/yarn"


def config(document, extras=None):
    findings = []
    def add(rule, severity, category, path, *args, **kwargs):
        findings.append({"rule": rule, "severity": severity, **kwargs})
    bodies = {".yarnrc.yml": yaml.safe_dump(document), **(extras or {})}
    return inspect_yarn_configuration(bodies, add), findings


def upstream():
    return parse_yaml_mapping((CORPUS / ".yarnrc.yml").read_text())[0]


def test_actual_yarn_configuration():
    result, findings = config(upstream())
    assert result[0]["valid"] and not findings


def test_nested_yarn_tls_checksum_and_auth_are_detected_without_disclosure():
    doc = upstream()
    # A recorded real artifact digest is used as inert mutation content, never as a usable credential.
    proof = json.loads((CORPUS / "provenance.json").read_text(encoding="utf-8-sig"))
    literal = proof["files"]["yarn.lock"]
    doc.update({"checksumBehavior": "ignore", "unsafeHttpWhitelist": ["localhost"],
                "npmScopes": {"local": {"enableStrictSsl": "false", "npmAuthToken": literal,
                                         "npmRegistryServer": "http://localhost"}}})
    _, findings = config(doc)
    assert {"yarn-checksum-bypass", "yarn-cleartext-allowlist", "yarn-tls-verification-disabled",
            "yarn-inline-auth", "yarn-cleartext-source"} <= {f["rule"] for f in findings}
    assert literal not in json.dumps(findings)
    doc["npmScopes"]["local"]["npmAuthToken"] = "${YARN_TOKEN}"
    assert "yarn-inline-auth" not in {f["rule"] for f in config(doc)[1]}


@pytest.mark.parametrize("value", [[], "invalid", {"nested": "true"}])
def test_yarn_malformed_security_settings(value):
    doc = upstream()
    doc["enableStrictSsl"] = value
    assert "yarn-config-invalid" in {f["rule"] for f in config(doc)[1]}


def test_yarn_release_and_plugin_file_coverage():
    doc = upstream()
    doc["yarnPath"] = "local.cjs"
    doc["plugins"] = [{"path": "plugins/scan.cjs"}]
    with tarfile.open(CORPUS.parent / "npm-tarball/remapping-2.3.0.tgz") as archive:
        member = next(m for m in archive if m.isfile() and m.name.endswith(".js"))
        source = archive.extractfile(member).read().decode()
    result, findings = config(doc, {"local.cjs": source, "plugins/scan.cjs": source})
    assert result[0]["valid"] and len(result[0]["executables"]) == 2
    assert {f["rule"] for f in findings} == {"yarn-executable-override"}
    assert "yarn-executable-missing" in {f["rule"] for f in config(doc)[1]}
    doc["yarnPath"] = "../outside.cjs"
    assert "yarn-executable-escape" in {f["rule"] for f in config(doc)[1]}
    doc["ignorePath"] = "true"
    assert len(config(doc)[0][0]["executables"]) == 1


@pytest.mark.parametrize("host,expected", [
    ("localhost", "loopback"), ("service.localhost.", "loopback"), ("printer.local", "local-name"),
    ("127.0.0.1", "loopback"), ("127.1", "loopback"), ("2130706433", "loopback"),
    ("0x7f000001", "loopback"), ("0177.0.0.1", "loopback"), ("::1", "loopback"),
    ("::ffff:127.0.0.1", "loopback"), ("169.254.169.254", "link-local"),
    ("10.0.0.1", "private"), ("0.0.0.0", "unspecified"), ("224.0.0.1", "multicast"),
    ("100.64.0.1", "nonpublic"), ("registry.npmjs.org", "hostname"), ("8.8.8.8", "public"),
    ("999.0.0.1", "invalid-literal")])
def test_literal_address_classification(host, expected):
    assert address_scope(host) == expected


def test_profile_denies_nonpublic_destinations_and_never_resolves_dns(tmp_path):
    path = tmp_path / "profile.json"
    path.write_text(json.dumps({"version": 1, "name": "Literal destination boundary", "deny_nonpublic_destinations": True}))
    bundle = {"bodies": {"source.py": '"http://[::ffff:127.0.0.1]/"\n"https://registry.npmjs.org/"'}}
    records = endpoints(bundle)
    assert records[0]["address_scope"] == "loopback"
    findings = profile_findings(bundle, {"permissions": {"observed": []}, "findings": []}, load_profile(path))
    assert len(findings) == 1 and findings[0]["mandatory"]


def test_url_userinfo_and_query_redaction():
    for scheme in ("http", "https", "git+https", "ssh"):
        text = scheme + "://upstream:local-credential@registry.npmjs.org/file?access=local#fragment"
        cleaned = redact_object({"source": text})["source"]
        assert "upstream" not in cleaned and "local-credential" not in cleaned
        if scheme in {"http", "https", "git+https"}:
            assert "access=local" not in cleaned
        assert "registry.npmjs.org" in cleaned


def test_actual_source_mutated_with_url_auth_is_reported_without_leakage(tmp_path):
    body = (CORPUS / "package.json").read_text()
    document = json.loads(body)
    document["homepage"] = "https://local:credential-material@registry.npmjs.org/"
    (tmp_path / "package.json").write_text(json.dumps(document))
    result = analyze(inventory(tmp_path))
    assert any(f["rule"] == "url-embedded-credentials" for f in result["findings"])
    assert "credential-material" not in json.dumps(result)
