"""Dependency edges exported from actual upstream lock graphs, with legacy preservation."""
import copy
from pathlib import Path

import pytest

from skill_scanner.dependencies import cyclone_dx
from skill_scanner.engine import scan
from skill_scanner.store import Store
from skill_scanner.evidence import create_evidence, verify_evidence

CORPUS = Path(__file__).parent / "corpus"


@pytest.mark.parametrize("name", ["uv-lock", "poetry", "cargo"])
def test_real_lock_edges_export_only_existing_bom_references(name, tmp_path):
    report = scan(CORPUS / name, Store(tmp_path / "audit"), rules_only=True)
    output = cyclone_dx(report)
    references = {c["bom-ref"] for c in output["components"]}
    edges = output["dependencies"]
    assert edges and sum(len(e["dependsOn"]) for e in edges) > 40
    assert all(e["ref"] in references and set(e["dependsOn"]) <= references for e in edges)
    assert any(p["name"] == "sentinel:dependency-graph-scope" for p in output["metadata"]["properties"])
    legacy = copy.deepcopy(report)
    legacy["dependencies"].pop("graph_export_version")
    assert "dependencies" not in cyclone_dx(legacy)


def test_ambiguous_identity_does_not_manufacture_a_graph_edge(tmp_path):
    report = scan(CORPUS / "uv-lock", Store(tmp_path / "audit"), rules_only=True)
    graph = report["dependencies"]["python_locks"][0]
    edge = graph["edges"][0]
    graph["ambiguous_identities"] = [edge["source"]]
    output = cyclone_dx(report)
    omitted = next(p["value"] for p in output["metadata"]["properties"] if p["name"] == "sentinel:omitted-lock-edges")
    assert int(omitted) > 0


def test_graph_evidence_archive_round_trip_uses_actual_audited_report(tmp_path):
    store = Store(tmp_path / "audit")
    report = scan(CORPUS / "poetry", store, rules_only=True)
    package = create_evidence(store, report["id"], tmp_path / "evidence.zip")
    assert verify_evidence(package["path"], package["sha256"])["valid"]
