"use strict";
// Every piece of log-derived text is inserted with textContent (never innerHTML),
// so a malicious log line cannot inject markup (XSS).
const $ = (id) => document.getElementById(id);
const MAX_BYTES = 2 * 1024 * 1024;

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

function showError(message) {
  $("error").textContent = message;
  $("error").hidden = !message;
}

function updateSizeHint() {
  const text = $("logs").value;
  const bytes = new Blob([text]).size;
  const lines = text ? text.split("\n").length : 0;
  $("size-hint").textContent = text ? `${lines.toLocaleString()} lines, ${(bytes / 1024).toFixed(1)} KB (limit 2 MB)` : "";
}

async function init() {
  try {
    const health = await (await fetch("/api/health")).json();
    const badge = $("llm-badge");
    badge.hidden = false;
    badge.textContent = health.llm_configured ? "Gemini connected" : "Offline mode (no API key)";
    badge.classList.toggle("live", health.llm_configured);
    const samples = (await (await fetch("/api/samples")).json()).samples;
    for (const name of samples) {
      const opt = el("option", "", name.replace(/^\d+_/, "").replace(/_/g, " "));
      opt.value = name;
      $("sample").appendChild(opt);
    }
  } catch (_) { /* page still works without samples */ }
}

$("logs").addEventListener("input", updateSizeHint);

$("upload-btn").addEventListener("click", () => $("file").click());
$("file").addEventListener("change", async (event) => {
  const file = event.target.files[0];
  if (!file) return;
  if (file.size > MAX_BYTES) { showError("That file is larger than 2 MB. Upload a smaller excerpt."); return; }
  $("logs").value = await file.text();
  showError("");
  updateSizeHint();
  event.target.value = "";
});

$("sample").addEventListener("change", async (event) => {
  const name = event.target.value;
  if (!name) return;
  try {
    const res = await fetch(`/api/samples/${encodeURIComponent(name)}`);
    if (!res.ok) throw new Error();
    $("logs").value = (await res.json()).logs;
    showError("");
    updateSizeHint();
  } catch (_) { showError("Could not load that sample."); }
});

$("analyze-btn").addEventListener("click", analyze);

async function analyze() {
  const logs = $("logs").value;
  if (!logs.trim()) { showError("Paste or upload some logs first."); return; }
  if (new Blob([logs]).size > MAX_BYTES) { showError("Logs are larger than 2 MB. Paste a smaller excerpt."); return; }
  showError("");
  const button = $("analyze-btn");
  button.disabled = true;
  button.textContent = "Analyzing...";
  try {
    const res = await fetch("/api/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        raw_logs: logs,
        service_filter: $("service").value.trim() || null,
        window_minutes: $("window").value ? Number($("window").value) : null,
        top_n: Number($("topn").value),
      }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(typeof data.detail === "string" ? data.detail : "Analysis failed. Check your input and try again.");
    render(data);
  } catch (err) {
    showError(err.message || "Network error. Try again.");
  } finally {
    button.disabled = false;
    button.textContent = "Analyze incident";
  }
}

function render(data) {
  const { analysis, metrics } = data;
  $("input-view").hidden = true;
  $("result-view").hidden = false;
  window.scrollTo(0, 0);

  $("summary").textContent = analysis.incident_summary;
  const warning = $("warning");
  warning.textContent = analysis.warning || "";
  warning.hidden = !analysis.warning;

  const metricBox = $("metrics");
  metricBox.replaceChildren();
  const tokens = analysis.usage && analysis.usage.prompt_tokens;
  const items = [
    [`${metrics.token_reduction_pct}%`, "fewer input tokens (estimate)"],
    [`${metrics.raw_tokens_est.toLocaleString()} to ${metrics.condensed_tokens_est.toLocaleString()}`, "tokens, raw to condensed"],
    [`${metrics.events_analysed.toLocaleString()} to ${metrics.patterns_sent}`, "events to unique patterns sent"],
    [analysis.source === "llm" ? `Gemini${tokens ? ` (${tokens} prompt tokens)` : ""}` : "Rule-based", "analysis source"],
  ];
  for (const [value, label] of items) {
    const box = el("div", "metric");
    box.append(el("b", "", value), el("span", "", label));
    metricBox.appendChild(box);
  }

  const timeline = $("timeline");
  timeline.replaceChildren();
  for (const item of analysis.timeline) {
    const li = el("li");
    const details = el("details", `sev-${item.severity}`);
    const summary = el("summary");
    summary.append(el("span", "time", item.timestamp), el("span", "", item.event), el("span", "count", `${item.severity} x${item.count}`));
    details.append(summary, el("div", "detail", item.details));
    li.appendChild(details);
    timeline.appendChild(li);
  }

  const causes = $("causes");
  causes.replaceChildren();
  analysis.root_causes.forEach((cause, index) => {
    const li = el("li", index === 0 ? "cause top" : "cause");
    li.append(
      el("h3", "", `${cause.rank}. ${cause.hypothesis}`),
      el("span", `conf conf-${cause.confidence}`, `Confidence: ${cause.confidence}`),
      el("p", "", cause.reasoning),
    );
    causes.appendChild(li);
  });

  const steps = $("steps");
  steps.replaceChildren();
  analysis.next_steps.forEach((step) => {
    const li = el("li");
    const label = el("label");
    const box = el("input");
    box.type = "checkbox";
    box.addEventListener("change", updateProgress);
    const body = el("span");
    const text = el("span", "step-text", step.step);
    if (step.priority === "Immediate") text.appendChild(el("span", "prio", "Do now"));
    body.append(text, el("code", "", step.command_or_action));
    label.append(box, body);
    li.appendChild(label);
    steps.appendChild(li);
  });
  updateProgress();
  $("condensed").textContent = data.condensed_prompt_text;
}

function updateProgress() {
  const boxes = document.querySelectorAll("#steps input");
  const done = [...boxes].filter((b) => b.checked).length;
  $("progress").textContent = boxes.length ? `${done} of ${boxes.length} done` : "";
}

const setAll = (open) => document.querySelectorAll("#timeline details").forEach((d) => { d.open = open; });
$("expand-all").addEventListener("click", () => setAll(true));
$("collapse-all").addEventListener("click", () => setAll(false));
$("back-btn").addEventListener("click", () => {
  $("result-view").hidden = true;
  $("input-view").hidden = false;
});

init();
