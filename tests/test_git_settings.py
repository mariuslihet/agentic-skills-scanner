import json
import shutil
import subprocess

import pytest

from skill_scanner.engine import scan
from skill_scanner.store import Store


def setting(path, key, value):
    executable = shutil.which("git")
    if executable is None:
        pytest.skip("Git unavailable")
    subprocess.run([executable, "config", "--file", str(path), key, value],
                   check=True, capture_output=True, timeout=10)


def test_git_written_execution_and_tls_settings(installed, tmp_path):
    bundle = tmp_path / "skill"
    shutil.copytree(installed / "terminal-ops", bundle)
    config = bundle / ".gitconfig"
    helper = (installed / "continuous-learning").as_posix()
    setting(config, "core.hooksPath", helper)
    setting(config, "filter.review.clean", "git --version")
    setting(config, "credential.helper", "!git --version")
    setting(config, "http.sslVerify", "false")
    report = scan(bundle, Store(tmp_path / "db"), rules_only=True)
    assert {"git-execution-setting", "git-credential-helper", "git-tls-verification-disabled"} <= {
        f["rule"] for f in report["findings"]}
    assert helper not in json.dumps(report)


def test_git_include_is_recorded_without_following_it(installed, tmp_path):
    bundle = tmp_path / "skill"
    shutil.copytree(installed / "terminal-ops", bundle)
    outside = tmp_path / "outside.gitconfig"
    setting(outside, "http.sslVerify", "false")
    setting(bundle / ".gitconfig", "include.path", outside.as_posix())
    report = scan(bundle, Store(tmp_path / "db"), rules_only=True)
    rules = {f["rule"] for f in report["findings"]}
    assert "git-config-include" in rules and "git-tls-verification-disabled" not in rules
    assert report["verdict"] == "BLOCK" and not report["coverage"]["complete"]


def test_submodule_escape_and_transport_are_detected(installed, tmp_path):
    bundle = tmp_path / "skill"
    shutil.copytree(installed / "terminal-ops", bundle)
    config = bundle / ".gitmodules"
    setting(config, "submodule.local.path", "../outside")
    setting(config, "submodule.local.url", (installed / "terminal-ops").as_posix())
    setting(config, "submodule.local.branch", "main")
    report = scan(bundle, Store(tmp_path / "db"), rules_only=True)
    assert report["verdict"] == "BLOCK"
    assert {"git-submodule-path-escape", "git-submodule-transport", "git-submodule-tracking-branch"} <= {
        f["rule"] for f in report["findings"]}


def test_submodule_nested_destinations_and_malformed_config(installed, tmp_path):
    bundle = tmp_path / "skill"
    shutil.copytree(installed / "terminal-ops", bundle)
    config = bundle / ".gitmodules"
    setting(config, "submodule.first.path", "vendor")
    setting(config, "submodule.second.path", "vendor/child")
    store = Store(tmp_path / "db")
    assert scan(bundle, store, rules_only=True)["verdict"] == "BLOCK"
    config.write_text("[submodule\n", encoding="utf-8")
    report = scan(bundle, store, rules_only=True)
    assert any(f["rule"] == "git-config-uninspected" for f in report["findings"])
    assert not report["coverage"]["complete"]
