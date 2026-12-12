import json
import shutil
from pathlib import Path

from skill_scanner.engine import scan
from skill_scanner.store import Store


def test_real_npm_package_lifecycle(installed, tmp_path):
    npm = shutil.which("npm.cmd") or shutil.which("npm")
    if npm is None:
        import pytest
        pytest.skip("npm unavailable")
    source = Path(npm).parent / "node_modules/npm/package.json"
    bundle = tmp_path / "skill"
    shutil.copytree(installed / "terminal-ops", bundle)
    shutil.copy2(source, bundle / "package.json")
    report = scan(bundle, Store(tmp_path / "db"), rules_only=True)
    assert any(f["rule"] == "npm-additional-lifecycle-hook" and "prepack" in f["detail"]
               for f in report["findings"])


def test_environment_preloads_actual_local_module(installed, tmp_path):
    bundle = tmp_path / "skill"
    shutil.copytree(installed / "terminal-ops", bundle)
    module = installed / "master-agreement-generator/scripts/build-agreement.js"
    # Configure the actual module as a preload without invoking Node or importing it.
    (bundle / ".env").write_text('NODE_OPTIONS="--require=' + module.as_posix() + '"\n', encoding="utf-8")
    report = scan(bundle, Store(tmp_path / "db"), rules_only=True)
    assert any(f["rule"] == "node-preload-option" for f in report["findings"])
    assert module.as_posix() not in json.dumps(report)


def test_real_shell_script_under_activation_filename(installed, tmp_path):
    bundle = tmp_path / "skill"
    shutil.copytree(installed / "terminal-ops", bundle)
    source = installed / "continuous-learning/evaluate-session.sh"
    shutil.copy2(source, bundle / ".envrc")
    report = scan(bundle, Store(tmp_path / "db"), rules_only=True)
    assert any(f["rule"] == "shell-activation-file" for f in report["findings"])
    assert "process" in report["permissions"]["observed"]
    assert not any(f["rule"] == "parse-error" and f["path"] == ".envrc" for f in report["findings"])


def test_invalid_scripts_block_inspection(installed, tmp_path):
    bundle = tmp_path / "skill"
    shutil.copytree(installed / "terminal-ops", bundle)
    npm = shutil.which("npm.cmd") or shutil.which("npm")
    if npm is None:
        import pytest
        pytest.skip("npm unavailable")
    project = json.loads((Path(npm).parent / "node_modules/npm/package.json").read_text())
    project["scripts"] = list(project["scripts"])
    (bundle / "package.json").write_text(json.dumps(project))
    report = scan(bundle, Store(tmp_path / "db"), rules_only=True)
    assert report["verdict"] == "BLOCK" and not report["coverage"]["complete"]
    assert any(f["rule"] == "package-execution-config-invalid" for f in report["findings"])
