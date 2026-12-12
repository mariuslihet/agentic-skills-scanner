import json
import re
import shutil
import subprocess
import tarfile
import zipfile

import pytest

from skill_scanner.engine import scan
from skill_scanner.inventory import inventory
from skill_scanner.store import Store


def test_mcp_launch_findings_use_documented_real_package(installed, tmp_path):
    instructions = (installed / "nutrient-document-processing/SKILL.md").read_text(encoding="utf-8")
    config = next(block for block in re.findall(r"```json\s*(.*?)```", instructions, re.S)
                  if '"mcpServers"' in block)
    bundle = tmp_path / "plugin"
    bundle.mkdir()
    (bundle / ".mcp.json").write_text(config, encoding="utf-8")
    store = Store(tmp_path / "db")
    report = scan(bundle, store, rules_only=True)
    rules = {finding["rule"] for finding in report["findings"]}
    assert {"mcp-local-launch", "mcp-package-runner", "mcp-environment"} <= rules
    assert "process" in report["permissions"]["observed"]
    assert "manifest-missing" not in rules
    assert "YOUR_API_KEY" not in json.dumps(report)

    # Truncate the actual configuration to exercise the parser's failure path.
    (bundle / ".mcp.json").write_text(config[:80], encoding="utf-8")
    blocked = scan(bundle, store, rules_only=True)
    assert blocked["verdict"] == "BLOCK" and not blocked["coverage"]["complete"]


def test_npm_written_configuration_is_inspected(installed, tmp_path):
    npm = shutil.which("npm.cmd") or shutil.which("npm")
    if npm is None:
        pytest.skip("npm unavailable")
    bundle = tmp_path / "skill"
    shutil.copytree(installed / "terminal-ops", bundle)
    config = bundle / ".npmrc"
    subprocess.run([npm, "--userconfig", str(config), "config", "set", "strict-ssl=false"],
                   cwd=tmp_path, check=True, capture_output=True, timeout=25)
    report = scan(bundle, Store(tmp_path / "db"), rules_only=True)
    finding = next(f for f in report["findings"] if f["rule"] == "npm-tls-verification-disabled")
    assert finding["path"] == ".npmrc" and finding["snippet"] == ""


def test_archive_rejects_case_aliases_and_file_directory_conflicts(installed, tmp_path):
    source = installed / "terminal-ops/SKILL.md"
    archive = tmp_path / "portable.zip"
    with zipfile.ZipFile(archive, "w") as stream:
        for name in ("Docs/SKILL.md", "docs/copy.md", "Docs", "AUX.txt"):
            stream.write(source, name)
    issues = inventory(archive)["issues"]
    assert {issue["path"] for issue in issues if issue["rule"] == "path-escape"} == {
        "docs/copy.md", "Docs", "AUX.txt",
    }


def test_tar_allows_conventional_dot_root(installed, tmp_path):
    archive = tmp_path / "skill.tar"
    with tarfile.open(archive, "w") as stream:
        stream.add(installed / "terminal-ops", arcname=".")
    bundle = inventory(archive)
    assert not bundle["issues"]
    assert any(path.endswith("SKILL.md") for path in bundle["bodies"])
