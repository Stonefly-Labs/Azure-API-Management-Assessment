(() => {
  const assert = (condition, message) => {
    if (!condition) throw new Error(message);
  };
  try {
    document.querySelector(".tab[data-view='findings']").click();
    const scope = document.querySelector(".scope:not([hidden])");
    const finding = scope.querySelector(".finding[data-rule='APIM-REL-001']");
    finding.open = true;
    const result = finding.querySelector(".instance-result:not([hidden])");
    const pattern = outcome => result.querySelector(`[data-evidence-outcome="${outcome}"]`);
    const toggle = outcome => scope.querySelector(`.outcome-toggles [data-outcome="${outcome}"]`);
    const coverage = result.querySelector(".evidence-coverage");
    const count = () => result.querySelector(".evidence-count").textContent;
    assert(result.dataset.outcome === "fail", "Failed-only must select a failing instance");
    assert(!pattern("fail").hidden && pattern("pass").hidden, "106 passing observations must be hidden");
    assert(pattern("unknown").hidden, "Unknown observations must not be relabeled as failures");
    assert(!pattern("").hidden, "Unclassified legacy context must remain available");
    assert(pattern("").textContent.includes("Context"), "Unclassified evidence must be explicitly labeled");
    assert(count().includes("2 of 109 evidence items"), "Counts must describe shown versus retained items");
    assert(finding.querySelectorAll("[data-instance]:not([hidden])").length === 1,
      "Nonmatching instance tabs must not bypass outcome filters");

    toggle("pass").click();
    assert(!pattern("pass").hidden && pattern("unknown").hidden, "Combined outcome selection must reveal passes only when selected");
    assert(count().includes("108 of 109 evidence items"), "Combined filter counts must include all 106 passing sources");
    toggle("pass").click();
    assert(pattern("pass").hidden, "Removing Pass must hide clean evidence again");
    toggle("unknown").click();
    assert(!pattern("unknown").hidden && pattern("pass").hidden, "Review gaps must remain independently selectable");
    toggle("unknown").click();

    assert(!coverage.hidden, "Coverage button must be visible when outcome filters hide some evidence groups");
    coverage.click();
    assert(!coverage.hidden, "Coverage button must stay visible while override is active so user can return to filters");
    assert(!pattern("pass").hidden && !pattern("unknown").hidden, "Coverage toggle must restore all evidence");
    assert(count().includes("109 of 109 evidence items"), "Coverage toggle must restore complete counts");
    assert(pattern("pass").querySelectorAll("li").length === 106, "Filtering must never discard sources");
    coverage.click();
    assert(pattern("pass").hidden, "Coverage toggle must return to selected outcomes");
    toggle("pass").click();
    toggle("unknown").click();
    assert(coverage.hidden, "Coverage button must hide when outcome filters already show all evidence groups");
    toggle("pass").click();
    toggle("unknown").click();
    assert(!coverage.hidden, "Coverage button must reappear when outcome filters hide evidence groups again");
    coverage.click();
    scope.querySelector(".reset-filters").click();
    assert(pattern("pass").hidden && coverage.getAttribute("aria-pressed") === "false",
      "Reset must clear coverage overrides as well as outcome selections");

    toggle("waived").click();
    toggle("fail").click();
    const waived = finding.querySelector(".instance-result:not([hidden])");
    assert(waived.dataset.outcome === "waived", "Waived filter must select the waived instance");
    assert(!waived.querySelector(".evidence-pattern").hidden, "Waived results must retain their original observations");
    assert(waived.querySelector(".evidence-coverage").hidden,
      "Coverage button must hide when waived result already shows all evidence groups");
    assert(finding.querySelectorAll("[data-instance]:not([hidden])").length === 1,
      "Waived selection must not expose nonmatching tabs");

    const select = document.getElementById("scope-select");
    select.value = "2";
    select.dispatchEvent(new Event("change"));
    document.querySelector(".tab[data-view='findings']").click();
    const instance = document.querySelector(".scope:not([hidden])");
    const scoped = instance.querySelector(".finding[data-rule='APIM-REL-001']");
    assert(!scoped.hidden, "Instance scope must preserve the failing rule");
    assert(scoped.querySelector("[data-evidence-outcome='pass']").hidden,
      "Portfolio coverage/outcome choices must not leak into another scope");

    document.querySelector(".tab[data-view='notes']").click();
    const notesPanel = instance.querySelector("[data-panel='notes']");
    assert(!notesPanel.hidden, "Other findings tab must display the notes panel");
    assert(notesPanel.querySelector(".notes-rendered .empty") !== null,
      "Empty notes must show the empty state message");

    notesPanel.querySelector(".notes-template").click();
    const notesInput = notesPanel.querySelector(".notes-input");
    assert(notesInput.value.includes("## [High] Manual observation title"),
      "Insert template button must populate Markdown source");
    assert(notesPanel.querySelector(".notes-rendered h2 .badge.fail").textContent === "High",
      "Bracketed severity tag in heading must render a styled badge");

    notesInput.value = [
      "## [Critical] Custom gateway observation",
      "",
      "| Area | Status |",
      "| --- | --- |",
      "| Gateway | **Needs review** |",
      "",
      "- Safe link: [Learn](https://learn.microsoft.com/azure/api-management/)",
      "- Blocked link: [Bad](javascript:alert(1))",
      "- Raw HTML: <img src=x onerror=alert(1)>",
      "",
      "```xml",
      "<policies><inbound /></policies>",
      "```",
    ].join("\n");
    notesInput.dispatchEvent(new Event("input"));

    const rendered = notesPanel.querySelector(".notes-rendered");
    assert(rendered.querySelector("h2 .badge.fail").textContent === "Critical",
      "Critical heading tag must render fail badge");
    assert(rendered.querySelector("table tbody td strong").textContent === "Needs review",
      "Markdown tables and inline bold must render into DOM elements");
    assert(rendered.querySelectorAll("a").length === 1 &&
      rendered.querySelector("a").href.startsWith("https://learn.microsoft.com/"),
      "Only http/https links may render as anchor elements");
    assert(rendered.querySelector("img") === null && rendered.textContent.includes("<img src=x onerror=alert(1)>"),
      "Raw HTML in Markdown must be rendered as literal text, never DOM elements");
    assert(rendered.querySelector("pre code").textContent.includes("<policies><inbound /></policies>"),
      "Fenced code blocks must render inside pre/code");
    assert(document.querySelector("#scope-0 .notes-input").value === notesInput.value,
      "Assessor notes must stay synchronized across scopes");

    notesPanel.querySelector("[data-notes-mode='preview']").click();
    assert(notesPanel.querySelector(".notes-workspace").dataset.notesMode === "preview",
      "Preview mode button must switch workspace mode to preview");
    let downloadedName = "";
    const originalAnchorClick = HTMLAnchorElement.prototype.click;
    HTMLAnchorElement.prototype.click = function () { downloadedName = this.download; };
    try {
      notesPanel.querySelector(".notes-export").click();
    } finally {
      HTMLAnchorElement.prototype.click = originalAnchorClick;
    }
    const exportedNotesJson = document.getElementById("assessor-notes-data").textContent;
    assert(downloadedName === "apim-assessment-report.html" &&
      document.documentElement.dataset.notesExported === "true" &&
      window.__lastExportedHtml.includes("Custom gateway observation") &&
      exportedNotesJson.includes("\\u003cimg src=x onerror=alert(1)>") &&
      !exportedNotesJson.includes("<img"),
      "Export must trigger standalone HTML download with escaped angle brackets");

    document.documentElement.dataset.filterTests = "passed";
  } catch (error) {
    document.documentElement.dataset.filterTests = "failed";
    document.documentElement.dataset.filterError = String(error);
  }
})();
