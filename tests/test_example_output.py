import json
from collections import Counter
from pathlib import Path

import pytest

from apim_assess.analyzer.engine import analyze
from apim_assess.analyzer.policy_resolver import resolve
from apim_assess.artifacts import digest
from apim_assess.config import load_analysis_config
from apim_assess.models.findings import PortfolioAssessment
from apim_assess.models.snapshot import Snapshot
from apim_assess.reporting.trends import daily_points
from scripts.generate_example import build_snapshot

EXAMPLE = Path(__file__).resolve().parents[1] / "samples" / "example-output"


@pytest.fixture(scope="module")
def showcase():
    snapshot = build_snapshot()
    settings = load_analysis_config(EXAMPLE / "assessment.yaml")
    return snapshot, analyze(snapshot, settings.rules)


def test_saved_showcase_is_reproducible_and_digest_bound(showcase):
    snapshot, assessment = showcase
    saved_snapshot = Snapshot.model_validate_json((EXAMPLE / "snapshot.json").read_text("utf-8"))
    saved_findings = PortfolioAssessment.model_validate_json(
        (EXAMPLE / "findings.json").read_text("utf-8")
    )
    assert saved_snapshot == snapshot
    assert build_snapshot() == snapshot
    assert saved_findings.snapshot_digest == digest(saved_snapshot)
    assert saved_findings == assessment
    html = (EXAMPLE / "apim-assessment-report.html").read_text("utf-8")
    for instance in snapshot.instances:
        assert instance.name in html
        assert instance.environment_source in html
    assert "SYNTHETIC_SHOWCASE" in html
    assert "<script src=" not in html
    assert '<link rel="stylesheet"' not in html


def test_scenarios_demonstrate_real_controls_and_gaps(showcase):
    snapshot, assessment = showcase
    findings = {
        (finding.resource_id.rsplit("/", 1)[-1], finding.rule.id): finding
        for finding in assessment.findings
    }
    commerce, ai, dev = [instance.name for instance in snapshot.instances]
    for name, rule, expected in (
        (commerce, "APIM-SEC-004", "pass"),
        (commerce, "APIM-SEC-019", "fail"),
        (commerce, "APIM-PERF-005", "pass"),
        (ai, "APIM-AIGW-001", "fail"),
        (ai, "APIM-AIGW-002", "pass"),
        (ai, "APIM-AIGW-003", "fail"),
        (ai, "APIM-AIGW-004", "pass"),
        (ai, "APIM-AIGW-005", "pass"),
        (ai, "APIM-AIGW-006", "fail"),
        (ai, "APIM-SEC-004", "fail"),
        (ai, "APIM-PERF-001", "fail"),
        (dev, "APIM-PERF-005", "unknown"),
        (dev, "APIM-COST-003", "unsupported"),
    ):
        assert findings[name, rule].result.outcome == expected, (name, rule)
    waived = findings[commerce, "APIM-REL-011"]
    assert waived.waiver_justification.startswith("SYNTHETIC EXAMPLE ONLY")
    assert waived.result.outcome == "unknown"
    assert {finding.result.outcome for finding in assessment.findings} == {
        "pass",
        "fail",
        "unknown",
        "unsupported",
        "not_applicable",
    }
    views = resolve(snapshot.instances[0])
    assert any(
        view.operation_path == "apis/legacy-erp/operations/lookup-stock" and view.missing_base
        for view in views
    )
    assert any(view.workspace == "workspaces/fulfilment" and not view.issues for view in views)
    assert any(view.product_path == "products/partners" and not view.issues for view in views)
    oauth_evidence = findings[ai, "APIM-AIGW-006"].result.evidence
    assert any(
        item.api_path == "apis/catalog-mcp" and item.outcome == "pass" for item in oauth_evidence
    )
    assert any(
        item.api_path == "apis/inventory-mcp" and item.outcome == "fail" for item in oauth_evidence
    )


def test_hourly_traffic_is_consistent_and_missing_days_stay_missing(showcase):
    snapshot, _ = showcase
    for instance in snapshot.instances:
        api_totals = Counter()
        status_totals = Counter()
        for series in instance.metrics:
            if series.name != "Requests":
                continue
            totals = api_totals if "ApiId" in series.dimensions else status_totals
            for point in series.points:
                totals[point.timestamp] += point.total
        assert api_totals == status_totals
        logs = instance.log_analytics
        if logs.status == "complete":
            workspace = logs.workspaces[0]
            assert workspace.aggregate.requests == sum(api_totals.values())
            assert sum(item.gateway_5xx for item in workspace.hotspots) == (
                workspace.aggregate.gateway_5xx
            )
        else:
            points = daily_points(instance.metrics[0], "average", snapshot)
            assert len(points) == 30
            assert sum(point["value"] is None for point in points) == 27
            assert all(point["hours"] == 24 for point in points[-3:])


def test_example_contains_only_declared_fictional_identities(showcase):
    snapshot, _ = showcase
    for instance in snapshot.instances:
        assert instance.name.startswith("fictional-")
        subscription = instance.resource_id.split("/")[2]
        assert subscription in {
            "00000000-0000-0000-0000-000000000001",
            "00000000-0000-0000-0000-000000000002",
        }
        assert instance.environment_source.startswith("Fully synthetic")
        for resource in instance.inventory.resources:
            assert resource.resource_id.startswith(instance.resource_id + "/")
        for document in (
            *instance.inventory.policies.values(),
            *instance.inventory.fragments.values(),
        ):
            assert document.status != "available" or document.xml is not None
            assert not document.has_inline_secret_pattern
    metadata = json.loads((EXAMPLE / "provenance.json").read_text("utf-8"))
    assert metadata["source_release"] == "v1.0.1"
    assert metadata["live_collection"] is False
