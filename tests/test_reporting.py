import os
import re
import shutil
import subprocess
from datetime import timedelta, timezone
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote
from xml.etree import ElementTree

import pytest

from apim_assess.analyzer.engine import analyze
from apim_assess.artifacts import digest
from apim_assess.models.adjacent import LogAggregate, LogAnalytics, LogLatency, WorkspaceLogs
from apim_assess.models.findings import Evidence, RuleSettings, Thresholds, Waiver
from apim_assess.models.policy import PolicyCoverage
from apim_assess.models.snapshot import MetricPoint, MetricSeries
from apim_assess.models.upstream import Upstream, UpstreamProbe, UpstreamRoute
from apim_assess.reporting.generator import (
    confidence,
    evidence_patterns,
    group_findings,
    outcome_counts,
    policy_summary,
    render,
)
from apim_assess.reporting.trends import daily_points, telemetry_charts


class ReportParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.external_runtime = []
        self.options = []
        self.svg_count = 0
        self.script_sources = []
        self.scope_select = False
        self.ids = []
        self.views = []
        self.rules = []
        self.icons = []
        self.trend_buttons = []

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        if "data-trend-toggle" in attributes:
            self.trend_buttons.append(attributes)
        if "id" in attributes:
            self.ids.append(attributes["id"])
        if "data-view" in attributes:
            self.views.append(attributes["data-view"])
        if "data-rule" in attributes:
            self.rules.append(attributes["data-rule"])
        if tag == "link" and attributes.get("rel") == "icon":
            self.icons.append(attributes)
            if attributes.get("href", "").startswith("data:image/svg+xml,"):
                return
        if tag in {"script", "link", "img", "iframe", "object"}:
            if attributes.get("src") or attributes.get("href") or attributes.get("data"):
                self.external_runtime.append((tag, attrs))
        if tag == "select":
            self.scope_select = attributes.get("id") == "scope-select"
        if tag == "option" and self.scope_select:
            self.options.append(attributes.get("value"))
        if tag == "svg":
            self.svg_count += 1
        if tag == "script":
            self.script_sources.append(attributes.get("src"))


def test_self_contained_multi_instance_deck(snapshot):
    assessment = analyze(snapshot)
    html = render(snapshot, assessment)
    parser = ReportParser()
    parser.feed(html)
    assert parser.external_runtime == []
    assert len(parser.options) == 4
    assert parser.svg_count == 8  # topology plus observed capacity in portfolio/instance
    for instance in snapshot.instances:
        assert instance.resource_id in html
    for result in assessment.findings:
        assert result.rule.id in html
    assert "<h2>Well Architected pillar health</h2>" in html
    assert "<h2>Pillar health</h2>" not in html
    for code, label in (
        ("REL", "Reliability"),
        ("SEC", "Security"),
        ("COST", "Cost Optimization"),
        ("OPS", "Operational Excellence"),
        ("PERF", "Performance Efficiency"),
    ):
        assert f'data-pillar="{code}">{label}</button>' in html
    assert '<div class="ring ring-na" style="--p: 0"><strong>N/A</strong></div>' in html
    for score in assessment.pillar_scores:
        if score.score is not None:
            expected_tone = (
                "ring-pass"
                if score.score >= 80
                else "ring-warning"
                if score.score >= 50
                else "ring-fail"
            )
            assert (
                f'<div class="ring {expected_tone}" style="--p: {score.score}">'
                f"<strong>{score.score}</strong></div>"
            ) in html
    assert "Not assessed; not a healthy score." in html
    assert "SYNTHETIC_PARTIAL_DATA" in html


def topology_diagrams(html):
    return [
        ElementTree.fromstring(svg)
        for svg in re.findall(r'<svg class="topology".*?</svg>', html, re.DOTALL)
    ]


@pytest.mark.parametrize("providers", [("appgw",), ("afd",), ("afd", "appgw")])
@pytest.mark.parametrize("status", ["complete", "partial"])
def test_topology_shows_matched_upstreams_as_separate_paths(full_snapshot, providers, status):
    instance = full_snapshot.instances[0]
    instance.upstream = Upstream.model_validate(
        {
            provider: {
                "status": status,
                "routes": [
                    {"provider": provider, "reference": f"synthetic-route-{index}"}
                    for index in range(2 if provider == "appgw" else 1)
                ],
            }
            for provider in providers
        }
    )
    html = render(full_snapshot, analyze(full_snapshot))
    diagrams = topology_diagrams(html)
    assert len(diagrams) == 2  # Portfolio and instance scopes.
    for diagram in diagrams:
        groups = diagram.findall("g")
        assert [group.attrib["data-upstream-provider"] for group in groups] == list(providers)
        for group, provider in zip(groups, providers, strict=True):
            text = " ".join(group.itertext())
            assert ("Application Gateway" if provider == "appgw" else "Front Door") in text
            assert ("2 matched route(s)" if provider == "appgw" else "1 matched route(s)") in text
            lines = group.findall("line")
            assert len(lines) == 2
            assert lines[0].attrib["x1"] == "94"  # Clients to provider.
            assert lines[1].attrib["x2"] == "390"  # Provider to APIM, never provider to provider.
        assert not diagram.findall("line")  # No fabricated direct Clients -> APIM edge.
        assert "Upstream not established" not in "".join(diagram.itertext())
    for provider in providers:
        label = "Application Gateway" if provider == "appgw" else "Front Door"
        assert f"{label}: {status} /" in html
    assert "direct client access and WAF protection are not established" in html
    assert "not as a verified chain" in html


@pytest.mark.parametrize(
    "status",
    [None, "complete", "partial", "unavailable", "disabled", "unsupported", "not_applicable"],
)
def test_topology_without_matches_preserves_collection_uncertainty(full_snapshot, status):
    instance = full_snapshot.instances[0]
    instance.upstream = (
        Upstream.model_validate({"afd": {"status": status}, "appgw": {"status": status}})
        if status is not None
        else None
    )
    html = render(full_snapshot, analyze(full_snapshot))
    diagrams = topology_diagrams(html)
    assert len(diagrams) == 2
    for diagram in diagrams:
        text = "".join(diagram.itertext())
        assert (
            "No matched upstream" if status == "complete" else "Upstream not established"
        ) in text
        assert not diagram.findall("g")
        assert len(diagram.findall("rect")) == 3
        assert all("topology-uncertain" in line.attrib["class"] for line in diagram.findall("line"))
    if status is None:
        assert "Not collected" in html
    else:
        assert f"Application Gateway: {status} / 0 matched route(s)" in html
    assert "No matched route does not prove upstream absence." in html


def test_topology_does_not_share_upstream_routes_between_instances(snapshot):
    snapshot.instances[0].upstream = Upstream(
        appgw=UpstreamProbe(
            status="complete",
            routes=[UpstreamRoute(provider="appgw", reference="synthetic-route")],
        )
    )
    for instance in snapshot.instances[1:]:
        instance.upstream = None
    diagrams = topology_diagrams(render(snapshot, analyze(snapshot)))
    assert len(diagrams) == len(snapshot.instances) * 2
    for index, diagram in enumerate(diagrams):
        assert bool(diagram.findall("g")) == (index in {0, len(snapshot.instances)})


def test_pillar_ring_colors_match_score_thresholds(snapshot):
    from apim_assess.analyzer.engine import mcsb_coverage, mcsb_score, scores

    assessment = analyze(snapshot)
    ops_rules = sorted({f.rule.id for f in assessment.findings if f.rule.pillar == "OPS"})
    for finding in assessment.findings:
        if finding.rule.pillar == "REL":
            finding.result.outcome = "pass"
        elif finding.rule.pillar == "OPS":
            if finding.rule.id == ops_rules[0]:
                finding.result.outcome = "pass"
            elif finding.rule.id == ops_rules[1]:
                finding.result.outcome = "fail"
            else:
                finding.result.outcome = "not_applicable"
        elif finding.rule.pillar == "COST":
            finding.result.outcome = "fail"
    assessment.pillar_scores = scores(assessment.findings)
    assessment.mcsb_coverage = mcsb_coverage(assessment.findings)
    assessment.mcsb_assessed_score = mcsb_score(assessment.mcsb_coverage)
    html = render(snapshot, assessment)
    assert '<div class="ring ring-pass" style="--p: 100.0"><strong>100.0</strong></div>' in html
    assert "ring-warning" in html
    assert '<div class="ring ring-fail" style="--p: 0.0"><strong>0.0</strong></div>' in html


def test_favicon_is_embedded_svg_without_external_dependencies(snapshot):
    parser = ReportParser()
    parser.feed(render(snapshot, analyze(snapshot)))
    assert len(parser.icons) == 1
    icon = parser.icons[0]
    assert icon["type"] == "image/svg+xml"
    assert icon["href"].startswith("data:image/svg+xml,")
    svg = ElementTree.fromstring(unquote(icon["href"].split(",", 1)[1]))
    assert svg.tag == "{http://www.w3.org/2000/svg}svg"
    assert svg.attrib["viewBox"] == "0 0 64 64"
    assert svg.findall("{http://www.w3.org/2000/svg}path")
    for element in svg.iter():
        assert element.tag not in {
            "{http://www.w3.org/2000/svg}script",
            "{http://www.w3.org/2000/svg}foreignObject",
            "{http://www.w3.org/2000/svg}image",
        }
        assert all(
            not name.endswith("href") and not name.startswith("on") for name in element.attrib
        )
    assert "url(" not in "".join(svg.itertext())
    assert parser.external_runtime == []


@pytest.mark.parametrize("href", ["https://example.com/favicon.svg", "favicon.ico"])
def test_report_parser_still_detects_external_favicons(href):
    parser = ReportParser()
    parser.feed(f'<link rel="icon" href="{href}">')
    assert len(parser.external_runtime) == 1


def test_untrusted_names_evidence_and_urls_are_safe(snapshot):
    snapshot.instances[0].name = '</script><img src=x onerror="alert(1)">'
    assessment = analyze(snapshot)
    assessment.findings[0].result.summary = "<svg onload=alert(1)>"
    html = render(snapshot, assessment)
    assert '<img src=x onerror="alert(1)">' not in html
    assert "&lt;svg onload=alert(1)&gt;" in html
    assert "&lt;/script&gt;" in html
    assessment.findings[0].rule.references = ["javascript:alert(1)"]
    with pytest.raises(ValueError, match="HTTPS Microsoft Learn"):
        render(snapshot, assessment)


def test_mismatched_artifacts_and_duplicate_findings_are_rejected(snapshot):
    assessment = analyze(snapshot)
    changed = snapshot.model_copy(deep=True)
    changed.instances[0].environment = "non-prod"
    with pytest.raises(ValueError, match="exact snapshot"):
        render(changed, assessment)
    assessment.findings.append(assessment.findings[0])
    with pytest.raises(ValueError, match="duplicate"):
        render(snapshot, assessment)


def test_inconsistent_scores_are_rejected(snapshot):
    assessment = analyze(snapshot)
    assessment.pillar_scores[0].score = -1
    with pytest.raises(ValueError, match="scores"):
        render(snapshot, assessment)


def test_missing_rule_results_are_not_reported_as_coverage(snapshot):
    assessment = analyze(snapshot)
    assessment.findings.pop()
    with pytest.raises(ValueError, match="every catalog rule"):
        render(snapshot, assessment)


def test_stored_control_rollups_are_checked(snapshot):
    from apim_assess.analyzer.engine import load_rules
    from apim_assess.reporting.generator import MCSB_CONTROLS

    catalog_controls = {control for rule in load_rules() for control in rule.mcsb_controls}
    assert catalog_controls <= set(MCSB_CONTROLS)
    for meta in MCSB_CONTROLS.values():
        assert meta["domain"] and meta["title"] and meta["description"]

    assessment = analyze(snapshot)
    html = render(snapshot, assessment)
    assert html.isascii()
    for row in assessment.mcsb_coverage:
        meta = MCSB_CONTROLS[row.control]
        assert meta["domain"] in html
        assert meta["title"] in html
        assert meta["description"] in html
        assert f'<option value="{row.control}">{row.control} / {meta["title"]}</option>' in html

    assessment.mcsb_coverage[0].status = "pass"
    assessment.mcsb_coverage[0].passed += 1
    with pytest.raises(ValueError, match="MCSB coverage"):
        render(snapshot, assessment)


def test_waiver_html_is_escaped_and_explorer_uses_text_not_markup(snapshot):
    from apim_assess.models.findings import RuleSettings, Waiver

    assessment = analyze(
        snapshot,
        RuleSettings(
            waivers=[
                Waiver(rule_id="APIM-REL-001", justification='<img src=x onerror="alert(1)">'),
            ]
        ),
    )
    html = render(snapshot, assessment)
    assert '<img src=x onerror="alert(1)">' not in html
    assert "&lt;img" in html
    assert "result.textContent.toLowerCase().includes(search)" in html
    assert ".innerHTML" not in html


def test_focused_report_groups_each_rule_and_preserves_artifacts(snapshot):
    assessment = analyze(snapshot)
    original = assessment.model_dump_json()
    html = render(snapshot, assessment)
    parser = ReportParser()
    parser.feed(html)
    assert parser.views == [
        "overview",
        "findings",
        "gaps",
        "roadmap",
        "mcsb",
        "policy",
        "method",
        "notes",
    ]
    assert len(parser.ids) == len(set(parser.ids))
    for rule in {finding.rule.id for finding in assessment.findings}:
        assert parser.rules.count(rule) == len(snapshot.instances) + 1
    assert 'data-mode="focused"' in html
    assert assessment.model_dump_json() == original
    assert render(snapshot, assessment) == html


def test_grouping_keeps_mixed_outcomes_and_excludes_waivers_from_confidence(snapshot):
    base = analyze(snapshot).findings[0]
    rows = [base.model_copy(deep=True) for _ in range(3)]
    for row, instance in zip(rows, snapshot.instances, strict=True):
        row.resource_id = instance.resource_id
    rows[0].result.outcome = "fail"
    rows[0].severity = "Critical"
    rows[1].result.outcome = "unknown"
    rows[2].result.outcome = "fail"
    rows[2].waiver_justification = "Accepted for testing"
    groups = group_findings(rows)
    assert len(groups) == 1
    assert groups[0]["outcome"] == "fail"
    assert [row.result.outcome for row in groups[0]["findings"]] == ["fail", "unknown", "fail"]
    assert group_findings(list(reversed(rows))) == groups
    assert outcome_counts(rows) == {
        "fail": 1,
        "unknown": 1,
        "unsupported": 0,
        "pass": 0,
        "waived": 1,
        "not_applicable": 0,
    }
    assert confidence(rows) == 50
    rows[0].result.outcome = "not_applicable"
    rows[1].result.outcome = "unsupported"
    assert confidence(rows) == 0
    rows[1].result.outcome = "not_applicable"
    assert confidence(rows) is None


def test_evidence_patterns_preserve_all_sources_paths_and_escaping(snapshot):
    assessment = analyze(snapshot)
    evidence = [
        Evidence(
            source=f"source-{index}",
            detail='<script>alert("pattern")</script>',
            api_path=f"apis/orders/operations/{index}",
        )
        for index in range(405)
    ]
    assessment.findings[0].result.evidence = evidence
    patterns = evidence_patterns(evidence)
    assert len(patterns) == 1 and patterns[0]["items"] == evidence
    html = render(snapshot, assessment)
    assert "405 items" in html
    assert "source-404" in html and "apis/orders/operations/404" in html
    assert '<script>alert("pattern")</script>' not in html
    assert "&lt;script&gt;" in html


def test_evidence_grouping_uses_explicit_outcomes_and_preserves_legacy_context():
    legacy = {"source": "legacy", "detail": "has_inline_secret_pattern=False", "api_path": None}
    context = Evidence.model_validate(legacy)
    evidence = [
        Evidence(source="clean", detail="identical detail", outcome="pass"),
        Evidence(source="flagged", detail="identical detail", outcome="fail"),
        context,
        Evidence(source="unavailable", detail="missing", outcome="unknown"),
    ]
    patterns = evidence_patterns(evidence)
    assert [pattern["outcome"] for pattern in patterns] == ["fail", "unknown", "pass", None]
    assert [item.source for pattern in patterns for item in pattern["items"]] == [
        "flagged",
        "unavailable",
        "clean",
        "legacy",
    ]
    assert Evidence.model_validate_json(evidence[0].model_dump_json()).outcome == "pass"


def test_report_filters_and_embedded_favicon_in_a_real_browser(snapshot, tmp_path):
    browser = next(
        (
            candidate
            for candidate in (
                shutil.which("google-chrome"),
                shutil.which("chromium"),
                shutil.which("chromium-browser"),
                r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
            )
            if candidate and Path(candidate).is_file()
        ),
        None,
    )
    if browser is None:
        pytest.skip("A local Chrome/Chromium/Edge executable is required for browser checks")
    target_rule = "APIM-REL-001"
    assessment = analyze(
        snapshot,
        RuleSettings(
            waivers=[
                Waiver(
                    rule_id=target_rule,
                    resource_id=snapshot.instances[2].resource_id,
                    justification="Synthetic browser test waiver",
                )
            ]
        ),
    )
    target = next(
        row
        for row in assessment.findings
        if row.rule.id == target_rule and row.result.outcome == "fail"
    )
    target.result.evidence = [
        Evidence(source="BROWSER_FAIL", detail="identical detail", outcome="fail"),
        *(
            Evidence(source=f"BROWSER_PASS_{index}", detail="identical detail", outcome="pass")
            for index in range(106)
        ),
        Evidence(source="BROWSER_UNKNOWN", detail="unavailable", outcome="unknown"),
        Evidence(source="BROWSER_CONTEXT", detail="has_inline_secret_pattern=False"),
    ]
    waived = next(
        row
        for row in assessment.findings
        if row.rule.id == target_rule and row.waiver_justification is not None
    )
    waived.result.evidence = [
        Evidence(
            source="BROWSER_WAIVED",
            detail="Original observation retained under a rule waiver",
            outcome=waived.result.outcome,
        )
    ]
    original = assessment.model_dump_json()
    harness = (Path(__file__).parent / "fixtures" / "report_filters.js").read_text(encoding="utf-8")
    harness += """
      const favicon = new Image();
      favicon.onload = () => {
        if (favicon.naturalWidth > 0 && favicon.naturalHeight > 0) {
          document.documentElement.dataset.faviconTests = "passed";
        }
      };
      favicon.src = document.querySelector('link[rel="icon"]').href;
    """
    html = render(snapshot, assessment).replace("</body>", f"<script>{harness}</script></body>")
    page = tmp_path / "evidence-filters.html"
    page.write_text(html, encoding="utf-8")
    command = [
        browser,
        "--headless=new",
        "--disable-gpu",
        "--disable-background-networking",
        "--disable-component-update",
        "--disable-extensions",
        "--disable-sync",
        "--no-first-run",
        "--no-default-browser-check",
        f"--user-data-dir={tmp_path / 'browser-profile'}",
        "--dump-dom",
        "--virtual-time-budget=3000",
        page.as_uri(),
    ]
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        command.insert(1, "--no-sandbox")
    completed = subprocess.run(
        command, capture_output=True, encoding="utf-8", timeout=60, check=True
    )
    assert 'data-filter-tests="passed"' in completed.stdout, completed.stdout[:1500]
    assert 'data-favicon-tests="passed"' in completed.stdout, completed.stdout[:1500]
    assert assessment.model_dump_json() == original


def test_policy_api_rollups_preserve_distinct_product_and_operation_contexts():
    base = PolicyCoverage(
        resource_id="instance",
        api_path="apis/orders",
        operation_path="apis/orders/operations/get",
        product_path=None,
        subscription_required=True,
        authentication="present",
        jwt="present",
        rate_limit="absent",
        inheritance="present",
        cors="not_applicable",
        backend="unknown",
    )
    product = base.model_copy(update={"product_path": "products/public", "jwt": "unknown"})
    other_operation = base.model_copy(update={"operation_path": "apis/orders/operations/post"})
    rows = [base, product, other_operation]
    summary = policy_summary(rows)
    assert len(summary) == 1
    assert summary[0]["operations"] == 2
    assert summary[0]["rows"] == rows
    assert summary[0]["counts"]["jwt"] == {"present": 2, "unknown": 1}
    assert summary[0]["counts"]["rate_limit"] == {"absent": 3}


def test_daily_rollups_preserve_missing_days_zeroes_and_aggregation(dimensional_snapshot):
    series = dimensional_snapshot.instances[0].metrics[0]
    averages = daily_points(series, "average", dimensional_snapshot)
    maxima = daily_points(series, "maximum", dimensional_snapshot)
    requests = daily_points(
        dimensional_snapshot.instances[0].metrics[1], "total", dimensional_snapshot
    )
    assert len(averages) == 30
    assert (averages[0]["value"], averages[0]["hours"], averages[0]["expected"]) == (20, 2, 24)
    assert maxima[0]["value"] == 80
    assert requests[0]["value"] == 40
    assert averages[1]["value"] is None and averages[1]["hours"] == 0
    assert averages[2]["value"] == 0 and averages[2]["hours"] == 1
    # Missing days separate polylines instead of inventing an interpolation.
    chart = telemetry_charts(dimensional_snapshot.instances, dimensional_snapshot, Thresholds())[0]
    assert len(chart["lines"][0]["segments"]) == 2
    assert chart["lines"][0]["points"][1]["value"] is None


@pytest.mark.parametrize("days", [60, 90])
def test_longer_requested_window_exposes_missing_history(dimensional_snapshot, days):
    dimensional_snapshot.telemetry_start = dimensional_snapshot.telemetry_end - timedelta(days=days)
    series = dimensional_snapshot.instances[0].metrics[0]
    points = daily_points(series, "average", dimensional_snapshot)
    assert len(points) == days
    assert sum(point["expected"] for point in points) == days * 24
    assert sum(point["hours"] for point in points) == 3
    assert all(point["value"] is None and point["hours"] == 0 for point in points[: days - 30])
    html = render(dimensional_snapshot, analyze(dimensional_snapshot))
    assert f"{days}-Day Telemetry &amp; Trends" in html
    assert "Requested telemetry window (UTC):" in html
    assert dimensional_snapshot.telemetry_start.isoformat() in html
    assert "Not collected</td><td>0 / 24 (partial / gap)" in html
    assert "does not prove full-window log retention or continuous logging" in html


def test_daily_rollups_use_utc_and_count_partial_window_edges(snapshot):
    snapshot.telemetry_start += timedelta(hours=18)
    snapshot.telemetry_end = snapshot.telemetry_start + timedelta(days=1)
    series = MetricSeries(
        name="Requests",
        status="available",
        unit="Count",
        points=[
            MetricPoint(
                timestamp=(snapshot.telemetry_start + timedelta(hours=hour)).astimezone(
                    timezone(timedelta(hours=8))
                ),
                total=value,
            )
            for hour, value in [(0, 3), (8, 7)]
        ],
    )
    points = daily_points(series, "total", snapshot)
    assert [(point["day"], point["value"], point["expected"]) for point in points] == [
        ("2026-01-01", 3, 6),
        ("2026-01-02", 7, 18),
    ]


def test_portfolio_trends_do_not_double_count_splits_or_average_instances(dimensional_snapshot):
    charts = telemetry_charts(dimensional_snapshot.instances, dimensional_snapshot, Thresholds())
    assert [len(chart["lines"]) for chart in charts] == [6, 4, 2, 4]
    assert all(line["points"][0]["value"] == 40 for line in charts[1]["lines"])
    assert all(line["points"][0]["value"] == 40 for line in charts[2]["lines"])
    selected = telemetry_charts(
        [dimensional_snapshot.instances[1]], dimensional_snapshot, Thresholds()
    )
    assert [len(chart["lines"]) for chart in selected] == [4, 2, 1, 2]
    assert all(
        dimensional_snapshot.instances[0].name not in line["label"]
        for chart in selected
        for line in chart["lines"]
    )
    assert charts[0]["references"][0]["value"] == 70
    assert charts[0]["references"][1]["value"] == 85
    assert charts[3]["references"][0]["value"] == 2000


def test_chart_legends_are_concise_but_retain_identity_and_aggregation(dimensional_snapshot):
    charts = telemetry_charts(dimensional_snapshot.instances, dimensional_snapshot, Thresholds())
    instance = dimensional_snapshot.instances[0]
    parts = instance.resource_id.split("/")
    status = charts[1]["lines"][0]
    assert status["label"] == f"{instance.name} / 2xx"
    assert status["tooltip"] == f"{instance.name} ({parts[4]}, {parts[2]}) / 2xx / total"
    for chart in charts:
        for line in chart["lines"]:
            assert parts[2] not in line["label"]
            assert not line["label"].endswith("/ total")
    assert [line["label"].rsplit(" / ", 1)[-1] for line in charts[0]["lines"][:2]] == [
        "Avg",
        "Max",
    ]
    assert [line["label"].rsplit(" / ", 1)[-1] for line in charts[3]["lines"][:2]] == [
        "Avg",
        "Max",
    ]
    html = render(dimensional_snapshot, analyze(dimensional_snapshot))
    parser = ReportParser()
    parser.feed(html)
    button = next(
        item
        for item in parser.trend_buttons
        if item["data-trend-toggle"] == "trend-0-status-line-0"
    )
    assert button["title"] == button["aria-label"] == status["tooltip"]
    assert f'<th scope="row">{status["tooltip"]}</th>' in html


@pytest.mark.parametrize(
    ("second_group", "second_subscription"),
    [
        ("other-rg", "00000000-0000-0000-0000-000000000001"),
        ("shared-rg", "00000000-0000-0000-0000-000000000002"),
        ("SHARED-RG", "00000000-0000-0000-0000-000000000002"),
    ],
)
def test_duplicate_apim_names_get_only_needed_stable_qualifiers(
    dimensional_snapshot, second_group, second_subscription
):
    first, second = dimensional_snapshot.instances
    first.name, second.name = "shared", "SHARED"
    for instance, group, subscription in (
        (first, "shared-rg", "00000000-0000-0000-0000-000000000001"),
        (second, second_group, second_subscription),
    ):
        parts = instance.resource_id.split("/")
        parts[2], parts[4], parts[-1] = subscription, group, instance.name
        instance.resource_id = "/".join(parts)
    original = dimensional_snapshot.model_dump_json()
    chart = telemetry_charts(dimensional_snapshot.instances, dimensional_snapshot, Thresholds())[1]
    if second_group.casefold() == "shared-rg":
        qualifiers = ["shared-rg, 00000000-0000-0000-0000-000000000001"]
        qualifiers.append(f"{second_group}, {second_subscription}")
    else:
        qualifiers = ["shared-rg", "other-rg"]
    expected = [
        f"{instance.name} ({qualifier}) / 2xx"
        for instance, qualifier in zip((first, second), qualifiers, strict=True)
    ]
    assert [line["label"] for line in chart["lines"][::2]] == expected
    for instance, label in zip((first, second), expected, strict=True):
        selected = telemetry_charts([instance], dimensional_snapshot, Thresholds())[1]
        assert selected["lines"][0]["label"] == label
    assert dimensional_snapshot.model_dump_json() == original


def test_dimensional_html_is_accessible_scoped_self_contained_and_escaped(dimensional_snapshot):
    instance = dimensional_snapshot.instances[0]
    instance.name = 'gateway" onfocus="alert(1)'
    instance.metrics[3].dimensions["GatewayResponseCodeCategory"] = (
        "</text><img src=x onerror=alert(1)>"
    )
    assessment = analyze(dimensional_snapshot)
    original = dimensional_snapshot.model_dump_json()
    html = render(dimensional_snapshot, assessment)
    parser = ReportParser()
    parser.feed(html)
    assert parser.external_runtime == []
    assert len(parser.ids) == len(set(parser.ids))
    assert parser.svg_count == 16  # 4 trend charts + topology for each of 3 scopes
    assert "30-Day Telemetry &amp; Trends" in html
    assert 'data-trend-toggle="trend-0-utilization-line-0"' in html
    assert 'aria-controls="trend-0-utilization-line-0" aria-pressed="true"' in html
    assert "<caption>Request volume by top APIs" in html
    assert "2 / 24 (partial / gap)" in html
    assert "&lt;/text&gt;&lt;img" in html and "<img src=x" not in html
    assert parser.trend_buttons
    assert all("onfocus" not in button for button in parser.trend_buttons)
    button = next(
        item
        for item in parser.trend_buttons
        if item["data-trend-toggle"] == "trend-0-status-line-1"
    )
    assert instance.name in button["title"]
    assert instance.metrics[3].dimensions["GatewayResponseCodeCategory"] in button["title"]
    assert "not request-weighted or p95" in html
    assert dimensional_snapshot.model_dump_json() == original


def test_legacy_and_unavailable_trends_never_render_healthy_zeroes(snapshot):
    instance = snapshot.instances[0]
    instance.metrics.append(
        MetricSeries(name="Requests", dimensions={"ApiId": "*"}, status="unavailable")
    )
    charts = telemetry_charts(snapshot.instances, snapshot, Thresholds())
    assert charts[1]["lines"] == charts[2]["lines"] == charts[3]["lines"] == []
    assert any("unavailable; not a healthy zero" in note for note in charts[2]["notes"])
    assert any("not collected" in note for note in charts[3]["notes"])
    html = render(snapshot, analyze(snapshot))
    assert "14-Day Telemetry &amp; Trends" in html
    assert "Legacy snapshots may not contain dimensional telemetry" in html


def test_optional_kql_latency_is_rendered_separately_and_absent_additions_are_omitted(snapshot):
    snapshot.schema_version = "1.4"
    aggregate = LogAggregate(
        requests=10,
        tls_known=10,
        weak_tls=0,
        response_known=10,
        gateway_5xx=0,
        backend_known=10,
        backend_5xx=0,
        latency_samples=10,
        backend_p95_ms=250,
        cache_hits=0,
        cache_misses=0,
    )
    legacy = WorkspaceLogs(
        workspace="legacy",
        table="ApiManagementGatewayLogs",
        status="complete",
        aggregate=aggregate,
    )
    assert "api_latency" not in legacy.model_dump()
    current = legacy.model_copy(
        update={
            "workspace": "current",
            "api_latency": [
                LogLatency(
                    api_reference="<untrusted-api>",
                    samples=10,
                    average_ms=100,
                    maximum_ms=300,
                    p95_ms=250,
                )
            ],
        }
    )
    snapshot.instances[0].log_analytics = LogAnalytics(
        status="complete",
        workspaces=[legacy, current],
    )
    html = render(snapshot, analyze(snapshot))
    assert "Per-API latency not collected." in html
    assert "Logged backend latency /" in html
    assert "&lt;untrusted-api&gt;" in html and "<untrusted-api>" not in html
    assert "not Azure Monitor time-series samples" in html
    assert not telemetry_charts(snapshot.instances, snapshot, Thresholds())[3]["lines"]


@pytest.mark.parametrize("version", ["1.0", "1.1", "1.2", "1.3", "1.4"])
def test_absent_dimension_metadata_does_not_change_legacy_serialization(snapshot, version):
    snapshot.schema_version = version
    before = digest(snapshot)
    data = snapshot.model_dump()
    assert "dimensions" not in data["instances"][0]["metrics"][0]
    snapshot.instances[0].metrics[0].dimensions = {"Location": "eastus"}
    assert digest(snapshot) != before
    snapshot.instances[0].metrics[0].dimensions = {}
    assert digest(snapshot) == before
