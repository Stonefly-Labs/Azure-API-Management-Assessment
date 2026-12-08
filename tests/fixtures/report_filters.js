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

    coverage.click();
    assert(!pattern("pass").hidden && !pattern("unknown").hidden, "Coverage toggle must restore all evidence");
    assert(count().includes("109 of 109 evidence items"), "Coverage toggle must restore complete counts");
    assert(pattern("pass").querySelectorAll("li").length === 106, "Filtering must never discard sources");
    coverage.click();
    assert(pattern("pass").hidden, "Coverage toggle must return to selected outcomes");
    coverage.click();
    scope.querySelector(".reset-filters").click();
    assert(pattern("pass").hidden && coverage.getAttribute("aria-pressed") === "false",
      "Reset must clear coverage overrides as well as outcome selections");

    toggle("waived").click();
    toggle("fail").click();
    const waived = finding.querySelector(".instance-result:not([hidden])");
    assert(waived.dataset.outcome === "waived", "Waived filter must select the waived instance");
    assert(!waived.querySelector(".evidence-pattern").hidden, "Waived results must retain their original observations");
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
    document.documentElement.dataset.filterTests = "passed";
  } catch (error) {
    document.documentElement.dataset.filterTests = "failed";
    document.documentElement.dataset.filterError = String(error);
  }
})();
