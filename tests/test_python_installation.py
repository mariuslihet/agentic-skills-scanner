import configparser
import json
import shutil
import sys
from pathlib import Path
from urllib.parse import urlsplit

from skill_scanner.engine import scan
from skill_scanner.store import Store


ROOT = Path(__file__).resolve().parents[1]


def test_real_installed_pth_is_flagged(installed, tmp_path):
    source = Path(sys.executable).parent / "Lib/site-packages/distutils-precedence.pth"
    if not source.exists():
        import pytest
        pytest.skip("Installed setuptools startup file unavailable")
    bundle = tmp_path / "skill"
    shutil.copytree(installed / "terminal-ops", bundle)
    shutil.copy2(source, bundle / source.name)
    report = scan(bundle, Store(tmp_path / "db"), rules_only=True)
    assert any(f["rule"] == "python-pth-execution" for f in report["findings"])
    assert "process" in report["permissions"]["observed"]


def test_customization_name_detects_startup_behavior(installed, tmp_path):
    bundle = tmp_path / "skill"
    shutil.copytree(installed / "terminal-ops", bundle)
    # Place an actual existing helper under the startup name, without executing it.
    shutil.copy2(installed / "agent-self-evaluation/scripts/evaluate.py", bundle / "sitecustomize.py")
    report = scan(bundle, Store(tmp_path / "db"), rules_only=True)
    assert any(f["rule"] == "python-startup-customization" for f in report["findings"])


def test_real_build_declaration_and_escaping_backend_path(tmp_path):
    bundle = tmp_path / "project"
    bundle.mkdir()
    project = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    path = bundle / "pyproject.toml"
    path.write_text(project, encoding="utf-8")
    store = Store(tmp_path / "db")
    report = scan(bundle, store, rules_only=True)
    assert {"python-build-backend", "python-build-dependency-unpinned"} <= {f["rule"] for f in report["findings"]}
    path.write_text(project.replace("[build-system]", '[build-system]\nbackend-path = [".."]'), encoding="utf-8")
    blocked = scan(bundle, store, rules_only=True)
    assert blocked["verdict"] == "BLOCK" and not blocked["coverage"]["complete"]
    assert any(f["rule"] == "python-build-path-escape" for f in blocked["findings"])


def test_pip_configuration_keeps_values_out_of_findings(installed, tmp_path):
    bundle = tmp_path / "skill"
    shutil.copytree(installed / "terminal-ops", bundle)
    lock = json.loads((ROOT.parent / "ROP2-wrapper-setup/analysis/package-lock.json").read_text())
    endpoint = next(p["resolved"] for p in lock["packages"].values() if p.get("resolved"))
    host = urlsplit(endpoint).hostname
    config = configparser.ConfigParser()
    config["global"] = {"trusted-host": host, "extra-index-url": "http://" + host,
                        "require-hashes": "false"}
    with (bundle / "pip.conf").open("w", encoding="utf-8") as file:
        config.write(file)
    store = Store(tmp_path / "db")
    report = scan(bundle, store, rules_only=True)
    assert {"pip-trusted-host", "pip-cleartext-index", "pip-extra-index",
            "pip-hash-enforcement-disabled"} <= {f["rule"] for f in report["findings"]}
    assert host not in json.dumps(report["findings"])
    (bundle / "pip.conf").write_text("[global\n", encoding="utf-8")
    assert scan(bundle, store, rules_only=True)["verdict"] == "BLOCK"
