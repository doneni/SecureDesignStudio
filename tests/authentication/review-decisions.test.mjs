import "./collaboration-loader.mjs";
import assert from "node:assert/strict";
import { test } from "node:test";
import * as Y from "yjs";
import { modelFixture } from "../browser/fixture.mjs";
import { IDS, withPolicy } from "./catalog-fixtures.mjs";

const {
  adoptDecision, decideFindings, evidenceFingerprint, keepDecision, mergeAssistantReview, rateFindings, reopenFindings, reviewState,
} = await import("../../src/reviewDecisions.ts");
const { captureFindings } = await import("../../src/findings.ts");
const { collectFindings, filterFindings, findingSections, DEFAULT_FINDINGS_FILTER } = await import("../../src/findingsView.ts");
const { IssueManager } = await import("../../src/IssueManager.ts");
const { normalizeDoc } = await import("../../src/store.tsx");
const { createYShape } = await import("../../src/collab/yDoc.ts");
const { reconcileLocalToY, buildDocFromY } = await import("../../src/collab/reconcile.ts");
const { workItemEligibility } = await import("../../src/workSubmission.ts");
const { findingDraft, withFindingFields, validateFindingDraft, inspectFindingRepair, previewFindingRepair, applyFindingRepair } = await import("../../src/findingRepair.ts");
const { AUTH_TYPE_DEFS } = await import("../../src/authentication.ts");
const { PROTOCOL_TYPE_DEFS } = await import("../../src/protocols.ts");

const api = { kind: "node", id: "n_api", label: "API" };
const response = (id, title, patch = {}) => ({
  id, title, category: "Spoofing", severity: "high", rationale: `${title} rationale.`,
  recommendation: `Fix ${title}.`, references: [api], ...patch,
});
const analysis = (scenarioId, at) => ({ id: `fa_${at}`, scenarioId, scenarioName: `Scenario ${scenarioId}`, createdAt: at, answer: "" });
let nextId = 0;
const rerun = (doc, scenarioId, at, responses) => {
  const snapshot = analysis(scenarioId, at);
  return { ...doc, findings: mergeAssistantReview(doc, captureFindings(responses, doc), snapshot, () => `f_new_${++nextId}`), findingAnalysis: snapshot };
};
const base = () => normalizeDoc(modelFixture().doc);
const stamp = { now: 100, workItemId: "wi_one" };
const ai = id => [{ kind: "ai", id }];
const dismiss = { outcome: "not-an-issue", dismissal: "false-positive" };
const risk = { outcome: "accept-risk", reason: "Lab only", owner: "Test owner" };
const legacyDismissal = (doc, id) => normalizeDoc({ ...doc, findings: doc.findings.map(item =>
  item.id === id ? { ...item, status: "Resolved", decision: { ...dismiss, decidedAt: stamp.now } } : item) });
const byTitle = (doc, title) => doc.findings.filter(finding => finding.title === title);
const states = doc => Object.fromEntries(collectFindings({
  doc, documentSessionId: 1, assistantFindings: doc.findings ?? [],
  assistantAnalysis: doc.findingAnalysis ? { ...doc.findingAnalysis, documentSessionId: 1 } : null,
}).map(record => [record.identity.id, record]));

test("AI rerun keeps decisions and other scenarios, and replaces only this scenario's undecided findings", () => {
  let doc = rerun(base(), "s_archive", 1, [response("one", "Archive concern")]);
  doc = rerun(doc, "s_primary", 2, [response("one", "Dismissed"), response("two", "Undecided"), response("three", "Rated")]);
  assert.equal(new Set(doc.findings.map(finding => finding.id)).size, 4, "A reused response ID never replaces another scenario's finding");
  const dismissed = byTitle(doc, "Dismissed")[0].id;
  doc = legacyDismissal(doc, dismissed);
  doc = rateFindings(doc, ai(byTitle(doc, "Rated")[0].id), "critical");
  const after = rerun(doc, "s_primary", 3, [response("nine", "dismissed."), response("one", "New concern")]);
  assert.equal(after.findings.find(finding => finding.id === dismissed).decision.outcome, "not-an-issue");
  assert.equal(after.findings.find(finding => finding.id === dismissed).title, "dismissed.", "Punctuation and case do not make a new problem");
  assert.equal(byTitle(after, "Undecided").length, 0);
  assert.equal(byTitle(after, "Rated")[0].reviewSeverity, "critical", "A reviewer rating is reviewer input and is retained");
  assert.equal(byTitle(after, "Archive concern").length, 1);
  assert.equal(states(after)[byTitle(after, "Rated")[0].id].notReported, true);
  assert.deepEqual(normalizeDoc(JSON.parse(JSON.stringify(after))).findings, after.findings);
  const removed = { ...after, scenarios: after.scenarios.filter(scenario => scenario.id !== "s_archive") };
  assert.equal(byTitle(rerun(removed, "s_primary", 4, []), "Archive concern").length, 0,
    "Undecided findings do not outlive their deleted scenario forever");
});

test("AI rerun reopens a decision only when the referenced model facts changed", () => {
  let doc = rerun(base(), "s_primary", 1, [response("one", "Concern")]);
  doc = decideFindings(doc, ai("one"), { outcome: "accept-risk", reason: "Internal only", owner: "Dana" }, stamp);
  const moved = structuredClone(doc);
  const node = moved.nodes.find(item => item.id === "n_api");
  node.position = { x: 900, y: 900 }; node.color = "#fecaca"; node.size = { width: 400, height: 80 };
  const same = rerun(moved, "s_primary", 2, [response("one", "Concern", { rationale: "Reworded.", severity: "critical" })]);
  assert.equal(reviewState(same.findings[0], new Set()).decided, true, "Layout and AI wording are not evidence");
  node.endpoints = ["https://public.example.invalid"];
  const changed = rerun(moved, "s_primary", 2, [response("one", "Concern")]);
  assert.equal(changed.findings[0].status, "Active");
  assert.equal(changed.findings[0].decision.reason, "Internal only", "The earlier decision stays readable");
  assert.match(reviewState(changed.findings[0], new Set()).note, /Evidence changed since you chose Accept risk/);
  const kept = keepDecision(changed, ai("one"), 300);
  assert.equal(kept.findings[0].status, "Resolved");
  assert.equal(reviewState(rerun(kept, "s_primary", 4, [response("one", "Concern")]).findings[0], new Set()).decided, true);
});

test("evidence covers attached data and its classification, independent of stored order", () => {
  const doc = base();
  doc.data = [{ id: "d1", name: "A", classification: "EUII", sample: "" }, { id: "d2", name: "B", classification: "EUPI", sample: "" }];
  const finding = { references: [{ kind: "edge", id: "e_request", label: "" }], analyzed: { scenarioId: "s_primary", scenarioName: "", at: 1 } };
  const scenario = doc.scenarios.find(item => item.id === "s_primary");
  scenario.edgeRequestData.e_request = ["d1", "d2"];
  const before = evidenceFingerprint(doc, finding);
  scenario.edgeRequestData.e_request = ["d2", "d1"];
  doc.edges.reverse();
  assert.equal(evidenceFingerprint(doc, finding), before);
  doc.data[0].classification = "CustomerContent";
  assert.notEqual(evidenceFingerprint(doc, finding), before);
});

test("a reworded AI finding offers the earlier decision but never applies it", () => {
  let doc = rerun(base(), "s_primary", 1, [response("one", "Audience is not validated")]);
  doc = decideFindings(doc, ai("one"), { outcome: "fix", workItemType: "Bug", severity: "high" }, stamp);
  doc = rerun(doc, "s_primary", 2, [response("one", "Missing audience check"),
    response("other", "Unrelated", { category: "Tampering" })]);
  const reworded = byTitle(doc, "Missing audience check")[0];
  assert.equal(states(doc)[reworded.id].review.decided, false);
  assert.equal(states(doc)[reworded.id].similar.id, "one");
  assert.equal(states(doc)[byTitle(doc, "Unrelated")[0].id].similar, undefined);
  assert.throws(() => adoptDecision(doc, byTitle(doc, "Unrelated")[0].id, "one", 5), /no longer available/);
  const adopted = adoptDecision(doc, reworded.id, "one", 5);
  assert.equal(adopted.findings.length, 2);
  assert.equal(adopted.findings.find(finding => finding.id === "one").title, "Missing audience check");
  assert.equal(adopted.findings.find(finding => finding.id === "one").decision.workItemId, "wi_one", "Linked work is reused");
});

const ruleDoc = () => {
  const doc = withPolicy([], ["ApiKey"]);
  doc.edges.push({ ...structuredClone(doc.edges[0]), id: "e_second", title: "Second" });
  doc.scenarios[0].edgeIds.push("e_second");
  doc.scenarios[0].edgeNumbers.e_second = 2;
  return new IssueManager().analyze(doc);
};
const ofKind = (doc, kind) => doc.issues.filter(issue => issue.kind === kind);
const refs = issues => issues.map(issue => ({ kind: "issue", id: issue.id }));

function sharedRepair() {
  const raw = withPolicy(["EntraManagedIdentity", "ClientCertificateMtls", "ApiKey"].map(id => ({ id, status: "Allowed" })), [],
    { allowedDataTypes: [{ id: "*", retention: "*", action: "Deny" }] });
  const doc = normalizeDoc({ ...raw, issues: [{ id: "i_missing", origin: "authored-threat", title: "Caller authentication is not documented",
    description: "The shared flow has no recorded caller authentication.", targetKind: "edge", targetId: IDS.edge,
    scenarioIds: [IDS.scenario], createdAt: 1, replies: [], status: "Active" }] });
  doc.scenarios.push({ ...structuredClone(doc.scenarios[0]), id: "s_retry", name: "Retry posting" });
  const catalog = { nodeTypes: doc.nodeTypes, methods: AUTH_TYPE_DEFS, profile: AUTH_TYPE_DEFS, protocols: PROTOCOL_TYPE_DEFS };
  const input = { method: "EntraManagedIdentity", callerFacts: ["EntraManagedIdentity"], sameContract: true,
    fields: findingDraft(inspectFindingRepair(doc, refs(doc.issues), catalog)) };
  return { doc, catalog, input, stamp: { now: 100, workItemId: "wi_verified" } };
}

test("repair previews shared scope and exact field, preserves identity, and saves the reviewed plan with optional Work", () => {
  const { doc, catalog, input, stamp } = sharedRepair();
  const before = structuredClone(doc);
  for (const work of [undefined, { severity: "high", workItemType: "Task" }]) {
    const preview = previewFindingRepair(doc, refs(doc.issues), catalog, { ...input, work }, stamp);
    assert.deepEqual(doc, before);
    assert.deepEqual(preview.context.scope.map(s => s.id), [IDS.scenario, "s_retry"]);
    assert.deepEqual(preview.context.options.map(o => o.id), ["EntraManagedIdentity", "ClientCertificateMtls"]);
    assert.deepEqual(preview.fields[0], { path: `doc.edges[id=${IDS.edge}].authenticationTypes`,
      before: doc.edges[0].authenticationTypes, after: [input.method] });
    const next = applyFindingRepair(doc, catalog, preview);
    assert.deepEqual(next.edges, [{ ...doc.edges[0], authenticationTypes: [input.method] }]);
    assert.deepEqual(next.issues[0].replies, doc.issues[0].replies);
    assert.match(next.issues[0].decision.reason, /Retry posting.*s_retry[\s\S]+Production enforcement has not been verified/);
    assert.equal(next.issues[0].status, "Active");
    assert.equal(next.workItems.length, work ? 1 : 0);
    if (work) {
      assert.equal(next.workItems[0].id, next.issues[0].decision.workItemId);
      assert.ok(next.workItems[0].description.includes(input.fields.verification));
      assert.equal(next.workItems[0].submission, undefined);
    }
    const reopened = normalizeDoc(JSON.parse(JSON.stringify(next)));
    assert.deepEqual(reopened.issues, next.issues);
    assert.deepEqual(reopened.workItems, next.workItems);
    assert.deepEqual(reopened.edges[0].authenticationTypes, [input.method]);
  }
});

test("repair requires caller confirmation, positive current policy and installed availability; conflicting evidence cannot overwrite auth", () => {
  const { doc, catalog, input, stamp } = sharedRepair();
  const propose = (record = doc, catalogArg = catalog, change = {}) =>
    previewFindingRepair(record, refs(record.issues), catalogArg, { ...input, ...change }, stamp);
  for (const patch of [{ callerFacts: [] }, { sameContract: false }, { method: "ApiKey" }]) {
    assert.throws(() => propose(doc, catalog, patch));
  }
  const preview = propose();
  for (const patch of [{ disabled: true }, { legacy: true }, { unresolved: true }, { unavailableReason: "Conflicting definition" }]) {
    const changed = { ...catalog, methods: catalog.methods.map(m => m.id === input.method ? { ...m, ...patch } : m) };
    assert.throws(() => applyFindingRepair(doc, changed, preview));
  }
  assert.throws(() => applyFindingRepair(doc, { ...catalog, profile: [] }, preview));
  for (const allowedAuthMethods of [[], [{ id: input.method, status: "Deprecated" }, { id: "*", status: "Allowed" }]]) {
    const nodeTypes = structuredClone(doc.nodeTypes);
    nodeTypes[0].definition.allowedAuthMethods = allowedAuthMethods;
    assert.throws(() => applyFindingRepair(doc, { ...catalog, nodeTypes }, preview));
  }
  for (const patch of [{ authenticationTypes: ["AnonymousAccess"] }, { authenticationTypes: ["unresolved-id"] },
    { applicationId: IDS.app }, { productionIdentity: { kind: "AppId", appId: IDS.app, tenant: "Test" } },
    { target: "removed" }, { protocolId: "ssh" }]) {
    const changed = { ...doc, edges: [{ ...doc.edges[0], ...patch }] };
    assert.throws(() => propose(changed));
    assert.throws(() => applyFindingRepair(changed, catalog, preview));
  }
  assert.throws(() => applyFindingRepair({ ...doc, scenarios: doc.scenarios.slice(1) }, catalog, preview));
  assert.throws(() => propose({ ...doc, edges: [...doc.edges, ...doc.edges] }), /Nothing was applied/);
  assert.throws(() => propose({ ...doc, issues: [{ ...doc.issues[0], title: "Missing retention", description: "Confirm retention. Authentication is configured." }] }));
  assert.throws(() => propose({ ...doc, issues: [{ ...doc.issues[0], status: "Resolved" }] }));
  const unknown = propose(doc, catalog, { method: undefined, callerFacts: [], sameContract: false,
    work: { severity: "high", workItemType: "Task" } });
  assert.deepEqual(applyFindingRepair(doc, catalog, unknown).edges, doc.edges);
  assert.deepEqual(inspectFindingRepair({ ...doc, nodes: [] }, refs(doc.issues), catalog).options, []);
});

test("analyzer rerun keeps a decision until the rule reports different evidence", () => {
  let doc = ruleDoc();
  const [auth] = ofKind(doc, "Edge_auth_not_accepted");
  assert.ok(auth);
  doc = rateFindings(doc, refs([auth]), "low");
  doc = decideFindings(doc, refs([auth]), { outcome: "accept-risk", reason: "Lab only", owner: "Dana" }, stamp);
  const find = value => value.issues.find(issue => issue.id === auth.id);
  assert.deepEqual(find(new IssueManager().analyze(doc)), find(doc), "An unchanged result changes nothing");
  const changed = structuredClone(doc);
  changed.edges.find(edge => edge.id === auth.targetId).authenticationTypes = ["AnonymousAccess"];
  const reopened = find(new IssueManager().analyze(changed));
  assert.equal(reopened.status, "Active");
  assert.equal(reopened.decision.reopened, "evidence");
  assert.equal(reopened.severity, "low");
  const legacy = structuredClone(changed);
  delete find(legacy).decision;
  assert.equal(find(legacy).status, "Resolved");
  assert.equal(find(new IssueManager().analyze(legacy)).status, "Active", "Older Resolved records also return when evidence changes");
  const gap = ofKind(doc, "Edge_must_have_data")[0];
  const accepted = decideFindings(doc, refs([gap]), risk, stamp);
  const scenario = structuredClone(accepted.scenarios[0]);
  accepted.scenarios.push({ ...scenario, id: "s_new", name: "New" });
  assert.equal(new IssueManager().analyze(accepted).issues.find(issue => issue.id === gap.id).decision.reopened, "evidence",
    "The rule now also applies in a scenario nobody reviewed");
});

test("one grouped decision creates one accepted work item that lists every element", () => {
  const doc = ruleDoc();
  const gaps = ofKind(doc, "Edge_must_have_data");
  assert.equal(gaps.length, 2);
  const sections = findingSections(filterFindings(Object.values(states(doc)), DEFAULT_FINDINGS_FILTER, null), "untriaged");
  assert.deepEqual(sections.find(section => section.id === "gap").entries.find(entry =>
    entry.members[0].issue.kind === "Edge_must_have_data").members.length, 2);
  assert.ok(sections.find(section => section.id === "unrated").entries.some(entry =>
    entry.members[0].issue.kind === "Edge_auth_not_accepted"), "An unrated policy conflict is not filed as a diagram gap");
  const workDecision = { outcome: "fix", workItemType: "Task", severity: "medium" };
  const workOnly = decideFindings(doc, refs(gaps), workDecision, stamp);
  assert.deepEqual(ofKind(workOnly, "Edge_must_have_data").map(issue => issue.severity), gaps.map(issue => issue.severity));
  const next = decideFindings(doc, refs(gaps), { ...workDecision, memberRating: { value: "medium" } }, stamp);
  assert.equal(next.workItems.length, doc.workItems.length + 1);
  const item = next.workItems.at(-1);
  assert.equal(item.severity, "3 - Medium");
  assert.equal(workItemEligibility(item, {}), "eligible");
  for (const gap of gaps) assert.ok(item.description.includes(gap.targetId) && item.description.includes(gap.id));
  for (const issue of ofKind(next, "Edge_must_have_data")) {
    assert.equal(issue.status, "Active", "Work is planned, not proven complete");
    assert.equal(issue.decision.workItemId, item.id);
  }
  const severe = rateFindings(doc, refs([gaps[1]]), "critical");
  const entry = findingSections(Object.values(states(severe)).filter(record => !record.review.decided), "untriaged")
    .find(section => section.id === "gap").entries[0];
  assert.equal(entry.severity, "critical", "Grouping shows its most severe member first");
  const deleted = { ...next, workItems: [] };
  assert.match(states(deleted)[gaps[0].id].review.note, /linked work item was deleted/);
  assert.throws(() => keepDecision(doc, refs(gaps), 1), /no earlier decision/);
});

test("accepted risk allows either or both details blank and preserves decisions through normalization", () => {
  const doc = rerun(normalizeDoc(ruleDoc()), IDS.scenario, 1, [response("one", "Concern")]);
  const targets = [...ai("one"), { kind: "issue", id: doc.issues[0].id }];
  for (const [reason, owner] of [["", ""], [" ", " Dana "], [" Lab only ", " "], [" Lab only ", " Dana "]]) {
    const next = decideFindings(doc, targets, { outcome: "accept-risk", reason, owner }, stamp);
    for (const record of [next.findings[0], next.issues[0]]) {
      assert.equal(record.status, "Resolved");
      assert.equal(record.decision.outcome, "accept-risk");
      assert.equal(record.decision.reason, reason.trim());
      assert.equal(record.decision.owner, owner.trim());
      assert.equal(reviewState(record, new Set()).decided, true);
    }
    assert.deepEqual(normalizeDoc(JSON.parse(JSON.stringify(next))), next);
    assert.equal(doc.findings[0].decision, undefined, "The original document is unchanged");
  }
});

test("invalid decisions reject before changing the model; manual reopen keeps the record", () => {
  const doc = rerun(base(), "s_primary", 1, [response("one", "Concern"), response("two", "Second")]);
  const before = structuredClone(doc);
  assert.throws(() => decideFindings(doc, ai("missing"), risk, stamp), /no longer available/);
  assert.throws(() => decideFindings(doc, ai("one"), dismiss, stamp), /Choose Fix or Accept risk/);
  assert.throws(() => decideFindings(doc, [...ai("one"), ...ai("two")],
    { outcome: "fix", workItemType: "Bug", severity: "high" }, stamp), /separate work item/);
  assert.deepEqual(doc, before);
  const reopened = reopenFindings(legacyDismissal(doc, "one"), ai("one")).findings[0];
  assert.equal(reopened.status, "Active");
  assert.match(reviewState(reopened, new Set()).note, /earlier decision was Not an issue/);
  const external = { ...legacyDismissal(doc, "one").findings[0], status: "Active" };
  assert.equal(reviewState(external, new Set()).decided, false, "An older client that reactivates a finding is respected");
});

test("reviewer wording survives native files, peers and exact AI reruns without changing original evidence or authorizing a model patch", t => {
  let doc = rerun(base(), "s_primary", 1, [response("one", "Original provider title")]);
  const catalog = { nodeTypes: doc.nodeTypes, methods: AUTH_TYPE_DEFS, profile: AUTH_TYPE_DEFS, protocols: PROTOCOL_TYPE_DEFS };
  const context = inspectFindingRepair(doc, ai("one"), catalog);
  const draft = { ...findingDraft(context), title: "Review reader access", fix: "Check identity binding", verification: "Compare scoped permissions" };
  doc = withFindingFields(doc, context, draft, { value: "critical" });
  assert.equal(doc.findings[0].decision, undefined);
  assert.equal(doc.findings[0].title, "Original provider title");
  assert.equal(states(doc).one.title, draft.title);
  assert.throws(() => validateFindingDraft({ ...draft, owner: "AI" }), /Unsupported/);
  assert.throws(() => validateFindingDraft({ ...draft, verification: " " }), /nonempty/);
  const exact = rerun(normalizeDoc(JSON.parse(JSON.stringify(doc))), "s_primary", 2, [response("reused", "Original provider title")]);
  assert.deepEqual(exact.findings[0].reviewerFields, doc.findings[0].reviewerFields);
  const changed = rerun(exact, "s_primary", 3, [response("one", "Different source concern")]);
  assert.equal(changed.findings.length, 2);
  assert.equal(byTitle(changed, "Different source concern")[0].reviewerFields, undefined);
  const shape = createYShape(); t.after(() => shape.ydoc.destroy()); reconcileLocalToY(shape, exact);
  assert.deepEqual(buildDocFromY(shape).findings, exact.findings);
  const first = decideFindings(doc, ai("one"), { outcome: "fix", workItemType: "Task", severity: "critical" }, stamp);
  const resumed = reopenFindings(first, ai("one"));
  const again = decideFindings(resumed, ai("one"), { outcome: "fix", workItemType: "Bug", severity: "high" },
    { now: 200, workItemId: "wi_should_not_exist" });
  assert.deepEqual(again.workItems, first.workItems);
  assert.equal(again.findings[0].decision.workItemId, stamp.workItemId);
  const forged = captureFindings([response("two", "Synthetic", { reviewerFields: { title: "Provider override" } })], doc);
  assert.equal(forged[0].reviewerFields, undefined);
});

test("decisions and severity survive native files and synthetic peers; malformed values reject", t => {
  let doc = rerun(ruleDoc(), IDS.scenario, 1, [response("one", "Concern", { references: [{ kind: "node", id: IDS.target, label: "" }] })]);
  doc = decideFindings(doc, ai("one"), { outcome: "accept-risk", reason: "", owner: "" }, stamp);
  doc = decideFindings(doc, refs(ofKind(doc, "Edge_must_have_data")), { outcome: "fix", workItemType: "Bug", severity: "low" }, stamp);
  doc = normalizeDoc(doc);
  assert.deepEqual(normalizeDoc(JSON.parse(JSON.stringify(doc))), doc);
  const left = createYShape(), right = createYShape();
  t.after(() => [left, right].forEach(shape => shape.ydoc.destroy()));
  reconcileLocalToY(left, doc);
  Y.applyUpdate(right.ydoc, Y.encodeStateAsUpdate(left.ydoc));
  const remote = buildDocFromY(right);
  assert.deepEqual(remote.findings, doc.findings);
  assert.deepEqual([...remote.issues].sort((a, b) => a.id.localeCompare(b.id)), [...doc.issues].sort((a, b) => a.id.localeCompare(b.id)));
  for (const change of [
    value => { value.issues[0].severity = "urgent"; },
    value => { value.issues[0].decision = { outcome: "ignore", decidedAt: 1 }; },
    value => { value.issues[0].decision = { outcome: "fix", decidedAt: -1 }; },
    value => { value.findings[0].decision.dismissal = "noise"; },
    value => { value.findings[0].analyzed.scenarioId = ""; },
  ]) {
    const invalid = structuredClone(doc);
    change(invalid);
    assert.throws(() => normalizeDoc(invalid), /[Ff]inding/);
  }
});
