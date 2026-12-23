"use strict";

let account = null;
let directorySequence = 0;
let detailSequence = 0;
let findingSequence = 0;
let settingsVersion = 0;

function sentinelFetch(url, options = {}) {
  const headers = new Headers(options.headers);
  if (options.method && options.method !== "GET") headers.set("X-Sentinel-Request", "dashboard");
  return fetch(url, {...options, headers}).then(response => {
    if (response.status === 401 && account) window.location.reload();
    return response;
  });
}

async function api(url, method = "GET", body) {
  const options = {method};
  if (body !== undefined) {
    options.headers = {"Content-Type": "application/json"};
    options.body = JSON.stringify(body);
  }
  const response = await sentinelFetch(url, options);
  const result = await response.json();
  if (!response.ok) {
    const detail = result.detail;
    const message = Array.isArray(detail) ? detail.map(item => item.msg).join(". ") : detail;
    const error = new Error(message || "The request failed.");
    error.status = response.status;
    throw error;
  }
  return result;
}

function hasRole(role) { return account?.roles.includes(role); }
function formField(form, name) { return form.elements.namedItem(name); }
function formValue(form, name) { return formField(form, name).value; }
function localTime(value) { return value ? new Date(value).toLocaleString() : "None observed"; }
function pretty(value) { return JSON.stringify(value, null, 2); }
function shortArn(arn) { return arn.split("/").at(-1); }
function displayTypes(types) { return types.map(type => labels[type] || type).join(", ") || "Unclassified"; }

function formQuery(form) {
  return new URLSearchParams([...new FormData(form)].filter(([, value]) => String(value).trim()));
}

function readError(panel, error) {
  const category = error.status === 401 || error.status === 403 ? "Unauthorized"
    : error.status === 404 ? "Evidence unavailable" : "Failed to load";
  panel.replaceChildren(text("p", category + " · " + error.message, "notice"));
}

function button(label, onClick, ariaLabel) {
  const control = text("button", label, "secondary");
  if (ariaLabel) control.setAttribute("aria-label", ariaLabel);
  control.type = "button";
  control.addEventListener("click", onClick);
  return control;
}

function disclosure(label, value) {
  const detail = document.createElement("details");
  detail.append(text("summary", label), text("pre", pretty(value)));
  return detail;
}

async function loadDirectory(offset = 0) {
  const panel = el("directory-results"), sequence = ++directorySequence;
  const query = formQuery(el("directory-form"));
  const exportLink = el("inventory-export");
  exportLink.classList.add("hidden");
  const exportQuery = query.toString();
  query.set("offset", offset);
  panel.replaceChildren(text("p", "Loading inventory…", "subtle"));
  try {
    const result = await api("/identity-directory?" + query);
    if (sequence !== directorySequence) return;
    exportLink.href = "/reports/inventory.csv?" + exportQuery;
    exportLink.classList.remove("hidden");
    const scan = result.scan;
    panel.replaceChildren(text("p", (scan.synthetic ? "SYNTHETIC DEMO DATA · " : "")
      + scan.collection_status + " scan · " + localTime(scan.collected_at)
      + " · " + Math.floor(scan.age_seconds / 60) + " minutes old" + (scan.stale ? " · Stale" : ""),
      scan.collection_status === "partial" || scan.stale ? "notice" : "small-note"));
    if (scan.errors.length) panel.append(disclosure("Scan coverage errors", scan.errors));
    if (result.oidc_coverage?.listing_status === "unavailable") {
      panel.append(text("p", "OIDC provider listing unavailable · " + result.oidc_coverage.trust_referenced_count
        + " provider references found in collected role trusts.", "small-note"));
    }
    if (result.monitor) {
      const attempt = result.monitor;
      panel.append(text("p", "Last refresh attempt · " + attempt.status + " · " + localTime(attempt.completed_at)
        + (attempt.overdue ? " · Overdue" : ""), "small-note"),
        disclosure("Inventory refresh and pagination", attempt));
    }
    if (!result.rows.length) {
      panel.append(text("p", "No identities match these filters. Clear the filters above to see every identity in the saved scan.", "subtle"));
      return;
    }
    for (const row of result.rows) {
      const item = text("div", "", "work-row");
      const state = row.lifecycle ? row.lifecycle.state + (row.lifecycle.provisional ? " (provisional)" : "") : "Unclassified";
      const band = row.risk ? row.risk.display_band || row.risk.band || "Uncertain" : "Unavailable";
      const live = row.lifecycle?.bindings.filter(binding => binding.live).length ?? 0;
      item.append(text("strong", row.name), text("p", displayTypes(row.types) + " · " + state + " · Risk " + band
        + " · " + live + " current bindings · Last use " + localTime(row.lifecycle?.last_use?.event_time)
        + " · Policy " + (row.policy_status || "Unavailable"), "small-note"),
        button("Open evidence", () => openIdentity(row.arn), "Open evidence for " + row.name));
      panel.append(item);
    }
    const navigation = text("div", "", "work-nav");
    if (offset > 0) navigation.append(button("Previous", () => loadDirectory(Math.max(0, offset - 20)), "Previous page of identities"));
    navigation.append(text("span", (offset + 1) + "–" + (offset + result.rows.length) + " of " + result.total, "small-note"));
    if (offset + result.rows.length < result.total) navigation.append(button("Next", () => loadDirectory(offset + 20), "Next page of identities"));
    panel.append(navigation);
  } catch (error) { if (sequence === directorySequence) readError(panel, error); }
}

let fieldSequence = 0;
function nextFieldId(name) { return "field-" + (++fieldSequence) + "-" + name; }
function makeInput(form, label, name, maxlength, placeholder = "", required = true) {
  const input = document.createElement("input");
  input.name = name;
  input.maxLength = maxlength;
  input.required = required;
  input.placeholder = placeholder;
  input.id = nextFieldId(name);
  const wrapper = text("label", label);
  wrapper.htmlFor = input.id;
  wrapper.append(input);
  form.append(wrapper);
}

function submitButton(form, label) {
  const control = text("button", label, "primary");
  control.type = "submit";
  form.append(control);
  return control;
}

function initialBaselineForm(row) {
  const form = text("form", "", "work-form");
  const optional = row.baseline.versioned_set_available;
  const approvalFields = optional ? text("details", "", "evidence-items") : form;
  if (optional) {
    approvalFields.append(text("summary", "Add a permission probe (optional)"));
    form.append(approvalFields);
  }
  makeInput(approvalFields, "Permission action", "action", 256, "s3:GetObject", !optional);
  makeInput(approvalFields, "Resource ARN", "resource", 2048, "", !optional);
  makeInput(approvalFields, "IAM context (optional JSON)", "context", 2048, '{"s3:ResourceAccount":"123456789012"}', false);
  const policyOption = text("label", "Include saved S3 bucket policy");
  const includeBucket = document.createElement("input");
  includeBucket.type = "checkbox";
  includeBucket.id = nextFieldId("include_bucket_policy");
  policyOption.htmlFor = includeBucket.id;
  policyOption.prepend(includeBucket);
  approvalFields.append(policyOption);
  makeInput(approvalFields, "Trust caller role ARN (for sts:AssumeRole only)", "trust_caller", 2048, "", false);
  makeInput(form, "Approval reason", "reason", 500);
  const submit = submitButton(form, "Approve initial baseline");
  const message = text("p", "", "small-note");
  message.setAttribute("role", "status");
  form.append(message);
  form.addEventListener("submit", async event => {
    event.preventDefault();
    if (!window.confirm("Approve this identity's current permissions as its baseline? Future drift is measured against this approval. This does not change anything in AWS.")) return;
    submit.disabled = true;
    submit.textContent = "Approving baseline…";
    try {
      const supplied = formValue(form, "context").trim();
      const context = supplied ? JSON.parse(supplied) : {};
      const action = formValue(form, "action").trim();
      const resource = formValue(form, "resource").trim();
      if (Boolean(action) !== Boolean(resource)) throw new Error("Enter both the permission action and resource.");
      const probes = action ? [{action, resource, context, include_bucket_policy: includeBucket.checked,
        trust_caller_arn: formValue(form, "trust_caller").trim() || null}] : [];
      await api("/baseline/initial", "POST", {arn: row.arn, scan_version: row.baseline.current_scan,
        reason: formValue(form, "reason"), probes});
      await openIdentity(row.arn);
      el("identity-detail").prepend(text("p", "Baseline approved. Future scans are compared against this approval.", "notice"));
    } catch (error) { message.textContent = error.message; }
    finally { submit.disabled = false; submit.textContent = "Approve initial baseline"; }
  });
  return form;
}

function showConfigurationChanges(panel, comparison) {
  const changes = comparison?.configuration_changes ?? [];
  if (!changes.length) return;
  const section = document.createElement("details");
  section.append(text("summary", "Policy configuration changes (" + changes.length + ")"));
  for (const change of changes) {
    const entry = text("div", "", "work-row");
    const attribution = change.cloudtrail;
    entry.append(text("strong", change.kind + " · " + change.change + " · " + change.source));
    if (attribution?.status === "unique_target_match") {
      const actor = attribution.actor_arn || "Actor ARN unavailable";
      entry.append(text("p", "Matching CloudTrail event · " + attribution.api + " · " + actor
        + " · " + localTime(attribution.event_time), "small-note"));
    } else if (attribution?.status === "ambiguous") {
      entry.append(text("p", attribution.candidate_count + " events matched the target. Actor attribution is unresolved.", "small-note"));
    }
    entry.append(disclosure("Versions, affected identities, and CloudTrail evidence", change));
    section.append(entry);
  }
  panel.append(section);
}

function showPermissionGraph(panel, graph) {
  panel.append(text("h3", "Permission relationships", "evidence-note"));
  if (graph.reason) {
    panel.append(text("p", graph.reason, "small-note"));
    return;
  }
  panel.append(text("p", "Saved " + localTime(graph.observed_at) + " · Engine " + graph.engine_version
    + " · " + graph.coverage, "small-note"));
  const graphDetails = document.createElement("details");
  const relationships = graph.relationships;
  graphDetails.append(text("summary", "Policy source → action → resource (" + relationships.length + ")"));
  const display = value => Array.isArray(value) ? value.join(", ") : String(value ?? "Unavailable");
  const table = evidenceTable(["Policy source", "Effect", "Action selector", "Resource selector"],
    relationships.map(row => [row.source + " · " + row.kind + (row.policy_version ? " · " + row.policy_version : ""),
      row.effect, row.action_selector + " " + display(row.action),
      row.resource_selector + " " + display(row.resource)]));
  if (relationships.length) graphDetails.append(table, disclosure("Statement conditions and policy hashes", relationships));
  else graphDetails.append(text("p", "No active permission statements were collected.", "small-note"));
  if (graph.relationships_truncated) graphDetails.append(text("p", "Showing the first 300 policy relationships.", "small-note"));
  panel.append(graphDetails);
  if (graph.decisions.length) {
    const probes = document.createElement("details");
    probes.append(text("summary", "Recorded permission probes (" + graph.decisions.length + ")"),
      evidenceTable(["Action", "Resource", "Baseline", "Current"], graph.decisions.map(
        row => [row.action, row.resource, row.baseline_decision, row.decision])),
      disclosure("Probe context, matching statements and uncertainty", graph.decisions),
      text("p", "Decisions apply to the recorded action, resource and context.", "small-note"));
    panel.append(probes);
  } else {
    panel.append(text("p", "Recorded decisions appear after the latest scan is compared with an approved baseline.", "small-note"));
  }
  const paths = document.createElement("details");
  paths.append(text("summary", "Potential AssumeRole paths (" + graph.potential_paths.length + ")"));
  if (graph.potential_paths.length) {
    const list = document.createElement("ul");
    for (const path of graph.potential_paths) list.append(text("li", path.roles.map(shortArn).join(" → ")));
    paths.append(list, disclosure("Allow declarations and policy conditions", graph.potential_paths));
    for (const prerequisite of graph.path_prerequisites) paths.append(text("p", prerequisite, "small-note"));
    if (graph.paths_truncated) paths.append(text("p", "Showing the first 50 paths.", "small-note"));
  } else {
    paths.append(text("p", "No paths were identified from the collected Allow statements and known roles.", "small-note"));
  }
  panel.append(paths);
  if (graph.potential_pass_role?.length) {
    panel.append(disclosure("Potential PassRole delegations", {
      evidence: graph.potential_pass_role,
      prerequisite: "Confirm the service can receive the role and the identity can perform the service operation.",
    }));
  }
}

async function openIdentity(arn) {
  const panel = el("identity-detail"), sequence = ++detailSequence;
  panel.replaceChildren(text("p", "Loading identity evidence…", "subtle"));
  try {
    const row = await api("/identity-detail?" + new URLSearchParams({arn}));
    if (sequence !== detailSequence) return;
    panel.replaceChildren(text("h3", row.name), text("p", row.arn, "small-note"));
    if (row.lifecycle) {
      const lc = row.lifecycle;
      panel.append(text("p", lc.state + (lc.provisional ? " · Provisional" : "") + " · " + lc.reason, "small-note"),
        text("p", "Last attributable use " + localTime(lc.last_use?.event_time) + " · " + (lc.last_use?.api ?? "No event"), "small-note"),
        disclosure("Current and historical bindings", lc.bindings), disclosure("Coverage and uncertainty", lc.coverage_notes));
      showRisk(panel, row.risk);
    }
    if (row.lifecycle) {
      const links = text("p", "", "identity-links");
      const query = new URLSearchParams({arn: row.arn});
      for (const [page, label] of [["activity", "Workload activity"], ["least-privilege", "Recommendation readiness"], ["risk", "Risk details"]]) {
        const link = text("a", label);
        link.href = "/workspace/" + page + "?" + query;
        links.append(link);
      }
      panel.append(links);
    }
    if (row.oidc_providers?.length) panel.append(disclosure("OIDC provider references and metadata", row.oidc_providers));
    if (row.policies?.groups?.length) panel.append(disclosure("Inherited IAM groups", row.policies.groups));
    if (row.iam_last_used?.LastUsedDate) {
      panel.append(text("p", "IAM last used " + localTime(row.iam_last_used.LastUsedDate) +
        " in " + row.iam_last_used.Region, "small-note"));
    }
    if (row.legacy_key_usage?.length) panel.append(disclosure("Legacy key status and last-used evidence", row.legacy_key_usage));
    const effective = row.effective_permissions;
    if (effective) {
      panel.append(disclosure("Versioned effective permissions (" + effective.result.allow.length + " allowed, " +
        effective.result.conditional.length + " conditional)", effective));
    }
    showPermissionGraph(panel, row.permission_graph);
    panel.append(disclosure("Collected policy sources and versions", row.policies ?? "Unavailable"),
      text("h3", "Baseline · " + row.baseline.state, "evidence-note"),
      disclosure("Baseline approval history", row.baseline.history));
    if (row.baseline.reevaluation_history.length) {
      panel.append(disclosure("CloudTrail reevaluation history", row.baseline.reevaluation_history));
    }
    if (row.baseline.comparison) {
      panel.append(disclosure("Latest recorded permission decisions", row.baseline.comparison));
      showConfigurationChanges(panel, row.baseline.comparison.comparison);
    }
    if (hasRole("Analyst") && (row.kind === "role" || row.types.includes("T4")) && row.policy_status === "collected" && row.baseline.state === "Unreviewed") {
      panel.append(text("p", row.baseline.versioned_set_available ? "Approval records the current versioned permission set." :
        "Record a permission probe to approve this snapshot.", "small-note"), initialBaselineForm(row));
    }
  } catch (error) { if (sequence === detailSequence) readError(panel, error); }
}

function reviewForm(row) {
  const form = text("form", "", "work-form");
  makeInput(form, "Review reason", "reason", 500);
  const choice = document.createElement("select");
  choice.name = "decision";
  choice.append(text("option", "Keep open"));
  if (row.evidence.reviewable) choice.append(text("option", "Approve"));
  choice.id = nextFieldId("decision");
  const label = text("label", "Decision");
  label.htmlFor = choice.id;
  label.append(choice);
  form.append(label);
  const submit = submitButton(form, "Record decision");
  form.addEventListener("submit", async event => {
    event.preventDefault();
    if (formValue(form, "decision") === "Approve" && !window.confirm("Approve this drift? The changed permissions become the new approved baseline. This does not change anything in AWS.")) return;
    submit.disabled = true;
    submit.textContent = "Recording decision…";
    const message = el("findings-action");
    try {
      const result = await api("/findings/" + row.id + "/review", "POST", {
        scan_version: row.evidence.scan_version, baseline_version: row.evidence.baseline_version,
        decision: formValue(form, "decision"), reason: formValue(form, "reason")});
      message.textContent = result.duplicate ? "This decision was already recorded." : "Review saved · " + result.state;
      await loadFindings();
    } catch (error) { message.textContent = error.message; }
    finally { submit.disabled = false; submit.textContent = "Record decision"; }
  });
  return form;
}

function suppressionForm(row) {
  const form = text("form", "", "work-form");
  makeInput(form, "Suppression reason", "reason", 500);
  const days = document.createElement("input");
  days.type = "number";
  days.name = "days";
  days.required = true;
  days.min = "1";
  days.max = "30";
  days.value = "7";
  days.id = nextFieldId("days");
  const label = text("label", "Days to suppress");
  label.htmlFor = days.id;
  label.append(days);
  form.append(label);
  const submit = submitButton(form, "Suppress finding");
  form.addEventListener("submit", async event => {
    event.preventDefault();
    if (!window.confirm("Suppress this finding for " + days.value + " day(s)? It stays unfixed and reappears when suppression ends.")) return;
    submit.disabled = true;
    submit.textContent = "Suppressing…";
    const message = el("findings-action");
    try {
      const result = await api("/findings/" + row.id + "/suppress", "POST", {
        revision: row.revision, days: Number(days.value), reason: formValue(form, "reason")
      });
      message.textContent = "Suppressed until " + localTime(result.suppressed_until) + ".";
      await loadFindings();
    } catch (error) { message.textContent = error.message; }
    finally { submit.disabled = false; submit.textContent = "Suppress finding"; }
  });
  const detail = document.createElement("details");
  detail.append(text("summary", "Temporarily suppress"), form);
  return detail;
}

const TRIAGE_LABELS = {open: "Open", acknowledged: "Acknowledged", "in-progress": "In progress",
  resolved: "Resolved", "accepted-risk": "Accepted risk"};

function triageLine(row) {
  const triage = row.triage;
  if (!triage) return null;
  return text("p", "Triage " + (TRIAGE_LABELS[triage.status] || triage.status)
    + " · Owner " + (triage.owner || "unassigned")
    + " · Due " + triage.due_date + (triage.due_date_explicit ? "" : " (SLA " + triage.sla_days + "d)")
    + (triage.overdue ? " · OVERDUE" : "")
    + (triage.updated_by ? " · Updated by " + triage.updated_by + " " + localTime(triage.updated_at) : "")
    + (triage.note ? " · " + triage.note : ""), "small-note");
}

function triageForm(row) {
  const form = text("form", "", "work-form");
  const choice = document.createElement("select");
  choice.name = "status";
  for (const [value, label] of Object.entries(TRIAGE_LABELS)) {
    const option = text("option", label);
    option.value = value;
    choice.append(option);
  }
  choice.value = row.triage?.status || "open";
  choice.id = nextFieldId("triage-status");
  const statusLabel = text("label", "Triage status");
  statusLabel.htmlFor = choice.id;
  statusLabel.append(choice);
  form.append(statusLabel);
  makeInput(form, "Owner", "owner", 80, "Who owns this?", false);
  formField(form, "owner").value = row.triage?.owner || "";
  makeInput(form, "Due date (optional)", "due_date", 10, "YYYY-MM-DD", false);
  const due = formField(form, "due_date");
  due.type = "date";
  if (row.triage?.due_date_explicit) due.value = row.triage.due_date;
  makeInput(form, "Triage note", "note", 500, "Required to accept risk", false);
  formField(form, "note").value = row.triage?.note || "";
  const submit = submitButton(form, "Save triage");
  form.addEventListener("submit", async event => {
    event.preventDefault();
    if (choice.value === "accepted-risk" && !window.confirm("Accept this risk? The finding stays in evidence and the note records who accepted it and why.")) return;
    submit.disabled = true;
    submit.textContent = "Saving triage…";
    const message = el("findings-action");
    try {
      const result = await api("/findings/" + row.id + "/triage", "POST", {
        status: choice.value,
        owner: formValue(form, "owner").trim() || null,
        due_date: due.value || null,
        note: formValue(form, "note").trim() || null});
      message.textContent = "Triage saved · " + (TRIAGE_LABELS[result.triage.status] || result.triage.status)
        + " · Due " + result.triage.due_date + (result.triage.overdue ? " · OVERDUE" : "");
      await loadFindings();
    } catch (error) { message.textContent = error.message; }
    finally { submit.disabled = false; submit.textContent = "Save triage"; }
  });
  const detail = document.createElement("details");
  detail.append(text("summary", "Triage: status, owner, due date"), form);
  return detail;
}

async function loadFindings() {
  const panel = el("finding-results"), sequence = ++findingSequence;
  const query = formQuery(el("finding-filters"));
  const exportLink = el("findings-export");
  exportLink.classList.add("hidden");
  panel.replaceChildren(text("p", "Loading findings…", "subtle"));
  try {
    const rows = await api("/findings?" + query);
    if (sequence !== findingSequence) return;
    exportLink.href = "/reports/findings.pdf?" + query;
    exportLink.classList.remove("hidden");
    panel.replaceChildren();
    if (rows.length) {
      const open = rows.filter(row => row.state === "Open").length;
      const severe = rows.filter(row => row.state === "Open" && ["Critical", "High"].includes(row.severity)).length;
      const overdue = rows.filter(row => row.triage?.overdue).length;
      const unassigned = rows.filter(row => row.state === "Open" && !row.triage?.owner
        && ["open", "acknowledged", "in-progress"].includes(row.triage?.status)).length;
      panel.append(text("p", rows.length + " finding(s) shown · " + open + " open · " + severe + " open Critical/High — triage those first."
        + " · " + overdue + " SLA overdue · " + unassigned + " active unassigned.", "activity-summary"));
    }
    if (!rows.length) panel.append(text("p", "No findings match these filters. Clear the filters above, or use Sync saved evidence to refresh findings from the latest scan.", "subtle"));
    for (const row of rows) {
      const item = text("div", "", "work-row");
      item.append(text("strong", (row.finding_type ?? row.kind) + " · " + shortArn(row.identity) + " · " + row.severity + " · " + row.state),
        text("p", row.evidence.summary + " " + row.evidence.uncertainty, "small-note"),
        text("p", "First observed " + localTime(row.first_seen) + " · Last observed " + localTime(row.last_seen)
          + " · Alert " + row.delivery_state + (row.attempts ? " · " + row.attempts + " attempts" : "")
          + (row.delivery_result ? " · " + row.delivery_result : ""), "small-note"),
        disclosure("Evidence and versions", row.evidence));
      showConfigurationChanges(item, row.evidence.comparison);
      if (row.reviews?.length) item.append(disclosure("Review audit", row.reviews));
      if (row.suppressed_until) item.append(text("p", "Suppressed until " + localTime(row.suppressed_until), "small-note"));
      const triage = triageLine(row);
      if (triage) item.append(triage);
      if (row.state === "Open" && hasRole("Analyst")) {
        item.append(triageForm(row));
        if (row.kind === "Drift") item.append(reviewForm(row));
        item.append(suppressionForm(row));
      }
      panel.append(item);
    }
  } catch (error) { if (sequence === findingSequence) readError(panel, error); }
}

async function loadAdmin() {
  const form = el("settings-form");
  const [configuration, users, audit] = await Promise.all([api("/admin/settings"), api("/admin/users"), api("/admin/audit")]);
  settingsVersion = configuration.version;
  for (const [key, value] of Object.entries(configuration.settings)) {
    const field = formField(form, key);
    if (typeof value === "boolean") field.checked = value;
    else field.value = Array.isArray(value) ? value.join(", ") : value;
  }
  el("admin-audit").textContent = pretty(audit);
  const panel = el("admin-users");
  panel.replaceChildren();
  for (const user of users) {
    const row = text("div", "", "work-row");
    row.append(text("p", user.username + " · " + user.roles.join(", ") + " · " + (user.enabled ? "Enabled" : "Revoked"), "small-note"),
      button("Edit " + user.username, () => {
        const editor = el("user-form");
        formField(editor, "username").value = user.username;
        formField(editor, "password").value = "";
        formField(editor, "enabled").checked = user.enabled;
        for (const role of ["Viewer", "Analyst", "Administrator"]) formField(editor, role).checked = user.roles.includes(role);
      }));
    panel.append(row);
  }
}

el("sign-in-form").addEventListener("submit", async event => {
  event.preventDefault();
  const form = event.currentTarget, message = el("session-message");
  const submit = form.querySelector("button");
  submit.disabled = true;
  try {
    await api("/auth/login", "POST", {username: formValue(form, "username"), password: formValue(form, "password")});
    window.location.reload();
  } catch (error) {
    message.textContent = error.message;
    message.classList.remove("hidden");
    submit.disabled = false;
  }
});
el("sign-out").addEventListener("click", async () => {
  try { await api("/auth/logout", "POST"); window.location.reload(); }
  catch (error) { el("session-account").textContent = error.message; }
});
el("directory-form")?.addEventListener("submit", event => {
  event.preventDefault();
  detailSequence++;
  el("identity-detail").replaceChildren();
  loadDirectory();
});
el("finding-filters")?.addEventListener("submit", event => { event.preventDefault(); loadFindings(); });
el("clear-finding-filters")?.addEventListener("click", () => { el("finding-filters").reset(); loadFindings(); });
el("clear-inventory-filters")?.addEventListener("click", () => {
  el("directory-form").reset();
  detailSequence++;
  el("identity-detail").replaceChildren();
  loadDirectory();
});
el("refresh-findings")?.addEventListener("click", async () => {
  const control = el("refresh-findings"), message = el("findings-action");
  control.disabled = true;
  control.textContent = "Syncing…";
  try {
    await api("/findings/refresh", "POST");
    message.textContent = "Findings synchronized from saved evidence.";
    await loadFindings();
  } catch (error) { message.textContent = error.message; }
  finally { control.disabled = false; control.textContent = "Sync saved evidence"; }
});
el("settings-form")?.addEventListener("submit", async event => {
  event.preventDefault();
  const form = event.currentTarget;
  const list = key => formValue(form, key).split(",").map(value => value.trim()).filter(Boolean);
  try {
    await api("/admin/settings", "PUT", {version: settingsVersion, reason: formValue(form, "reason"), settings: {
      project_id: formValue(form, "project_id"), region: formValue(form, "region"),
      activity_enabled: formField(form, "activity_enabled").checked,
      experimental_enabled: formField(form, "experimental_enabled").checked,
      stale_minutes: Number(formValue(form, "stale_minutes")), retry_seconds: Number(formValue(form, "retry_seconds")),
      protected_operations: list("protected_operations"), trusted_deployers: list("trusted_deployers"), trusted_accounts: list("trusted_accounts"),
      webhook: formValue(form, "webhook").trim()
    }});
    formField(form, "reason").value = "";
    el("admin-message").textContent = "Settings saved.";
    await loadAdmin();
  } catch (error) { el("admin-message").textContent = error.message; }
});
el("user-form")?.addEventListener("submit", async event => {
  event.preventDefault();
  const form = event.currentTarget;
  try {
    await api("/admin/users", "PUT", {
      username: formValue(form, "username").trim().toLowerCase(),
      password: formValue(form, "password") || null,
      enabled: formField(form, "enabled").checked,
      roles: ["Viewer", "Analyst", "Administrator"].filter(role => formField(form, role).checked)
    });
    form.reset();
    el("admin-message").textContent = "User saved. Changed access takes effect immediately.";
    await loadAdmin();
  } catch (error) { el("admin-message").textContent = error.message; }
});

(async function startWorkspace() {
  try {
    account = await api("/auth/me");
    el("session-account").textContent = account.username + " · " + account.roles.join(", ");
    el("sign-in").classList.add("hidden");
    el("workspace").classList.remove("hidden");
    if (hasRole("Analyst")) el("refresh-findings")?.classList.remove("hidden");
    document.querySelector("[data-admin-nav]").classList.toggle("hidden", !hasRole("Administrator"));
    const page = document.querySelector("[data-workspace-page]").dataset.workspacePage;
    const loaders = {
      inventory: loadDirectory,
      permissions: load,
      findings: loadFindings,
      activity: () => {
        loadActivity(); loadVerifiedDrift(); loadLambdaTrace(); loadSharedLambdaRole(); loadComputeLab();
        loadIdentityPicker(loadLifecycle);
      },
      "least-privilege": () => { loadCandidateLab(); loadIdentityPicker(role => loadRoleAssessment(role, page)); },
      risk: () => { loadRiskLab(); loadIdentityPicker(role => loadRoleAssessment(role, page)); },
      anomalies: loadAnomalyLab,
      administration: () => {
        if (!hasRole("Administrator")) { el("admin-denied").classList.remove("hidden"); return; }
        el("admin-panel").classList.remove("hidden");
        loadAdmin().catch(error => { el("admin-message").textContent = error.message; });
      },
    };
    loaders[page]();
  } catch (error) {
    if (error.status !== 401) {
      el("session-message").textContent = error.message;
      el("session-message").classList.remove("hidden");
    }
  }
})();
