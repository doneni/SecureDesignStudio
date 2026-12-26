import { authMethodStatusOnNode, nodeTypeDefFor } from "./policy";
import { resolveProtocolReference, type ProtocolTypeDef } from "./protocols";
import { normalizeReviewerFields } from "./findings";
import { applyFindingRatingEdit, recordFindingFix, reviewState, type FindingRatingEdit, type FindingRef, type FindingWork } from "./reviewDecisions";
import type { AuthTypeDef, FindingFields, NodeTypeRef, PsDocument } from "./types";

// Only these two caller contracts have a validated repair for a blank field.
const contracts = {
  EntraManagedIdentity: {
    fact: "This is an Azure-hosted workload with a managed identity available for this HTTPS API call, without a user.",
    why: "The platform supplies the workload credential; the design does not introduce a separate client certificate to manage.",
    verify: "Verify the assigned workload identity, token audience and least-privilege authorization at the receiver.",
  },
  ClientCertificateMtls: {
    fact: "The caller can present a client certificate that the receiver supports at the agreed TLS termination point.",
    why: "An established client-certificate contract can identify the workload at TLS termination. A server certificate alone cannot.",
    verify: "Verify client-certificate validation, caller mapping, authorization and rotation ownership at TLS termination.",
  },
} as const;
export type RepairMethod = keyof typeof contracts;
export interface RepairCatalog {
  nodeTypes: readonly NodeTypeRef[];
  methods: readonly AuthTypeDef[];
  profile: readonly AuthTypeDef[];
  protocols: readonly ProtocolTypeDef[];
}
export interface RepairInput {
  method?: RepairMethod;
  callerFacts: readonly RepairMethod[];
  sameContract: boolean;
  fields: FindingFields;
  // Absent means keep the finding ratings, even when new Work uses the group maximum.
  memberRating?: FindingRatingEdit;
  work?: FindingWork;
  existingWorkId?: string;
}
export interface RepairStamp { now: number; workItemId: string }

function uniqueById<T extends { id: string }>(items: readonly T[], id: string): T | undefined {
  const matches = items.filter(item => item.id === id);
  return matches.length === 1 ? matches[0] : undefined;
}

const ruleAdvice: Record<string, string> = {
  Edge_must_have_data: "Confirm the actual request and response data with the flow owners for each scenario before adding a data attachment.",
  Node_retention_missing: "Ask the data owner how long each listed item is retained in this scenario; do not infer a retention period.",
  Edge_multiple_auth_methods: "Identify the method actually used on each hop. If these calls have different contracts, model separate flows.",
  Edge_auth_not_accepted: "Compare the caller's intended identity with the receiver's supported methods. Do not weaken the receiver policy to clear this finding.",
  Edge_data_not_accepted: "Confirm which data must reach each receiver. Remove unnecessary transfers or agree a permitted route with the data owner.",
  Node_data_not_accepted: "Review each reported classification and retention with the data owner before changing the stored data or policy.",
  Edge_missing_application_id: "Obtain the exact caller application ID from its owner. Do not substitute the receiving API's ID.",
  Edge_invalid_application_id: "Check the recorded ID against the caller's application registration before correcting it.",
};

function noteAdvice(title: string, evidence: string) {
  const text = `${title} ${evidence}`;
  if (/\bretention\b/i.test(text)) return "Confirm the required retention period, deletion trigger and evidence of deletion for the data named in this note.";
  if (/\b(access|permissions?|authorization)\b/i.test(text)) return "Identify which principals need the reported access and for which operation. Ask the owner to compare the enforced permissions with that requirement.";
  if (/\b(logs?|traces?|telemetry)\b/i.test(text)) return "Identify which fields reach the log or trace and who can read them. Verify that unnecessary sensitive values are excluded.";
  return `Ask the owner to identify the control for "${title}" and the evidence that would demonstrate it for the referenced element.`;
}

// Rank only authored requirements on the exact target and its scenario-local incident
// flows. Text similarity selects excerpts for a draft, never facts for a diagram edit.
function recordedControl(doc: PsDocument, issue: PsDocument["issues"][number]) {
  const scenarios = doc.scenarios.filter(s => !issue.scenarioIds.length || issue.scenarioIds.includes(s.id));
  const target = (issue.targetKind === "node" ? doc.nodes : doc.edges).find(item => item.id === issue.targetId);
  if (!target) return undefined;
  const edges = issue.targetKind === "edge" ? doc.edges.filter(e => e.id === target.id)
    : doc.edges.filter(e => (e.source === target.id || e.target === target.id) && scenarios.some(s => s.edgeIds.includes(e.id)));
  const statements = [{ label: target.title || target.id, text: target.description },
    ...edges.map(e => ({ label: e.title || e.id, text: e.requiredAccessRights ?? "" }))];
  const words = (s: string) => new Set((s.toLowerCase().match(/[\p{L}\p{N}]+/gu) ?? [])
    .filter(w => w.length > 2 && !/^(?:the|for|and|are|from|with|before|after|that|this|reference|requirement|review|concern|test|verify|not|only)$/.test(w)));
  // A trailing qualification ("...; X alone is insufficient") isn't the control to implement.
  const terms = words(`${issue.title} ${issue.description.split(";")[0]}`);
  const matches = statements.flatMap(({ label, text }) => text.split(/(?<=[.!?])\s+|\n+/).map(sentence => {
    const value = sentence.replace(/^reference requirement:\s*/i, "").trim();
    return { label, value, score: [...words(value)].filter(word => terms.has(word)).length };
  })).filter(s => s.score >= 2 && s.value.length <= 1200).sort((a, b) => b.score - a.score);
  if (!matches.length) return undefined;
  return [...new Set(matches.slice(0, 2).map(s => `${s.label}: ${s.value}`))].join("\n");
}

export function inspectFindingRepair(doc: PsDocument, refs: readonly FindingRef[], catalog: RepairCatalog) {
  const members = refs.map(ref => {
    const issue = ref.kind === "issue" ? uniqueById(doc.issues, ref.id) : undefined;
    const ai = ref.kind === "ai" ? uniqueById(doc.findings ?? [], ref.id) : undefined;
    const record = issue ?? ai;
    if (!record) throw new Error("This finding ID is missing or ambiguous; no other record can be substituted.");
    const targets = issue ? [{ kind: issue.targetKind, id: issue.targetId }] : ai!.references.map(({ kind, id }) => ({ kind, id }));
    const target = issue ? targets[0] : ai?.focusReference;
    const evidence = issue?.description || ai?.rationale || "";
    const control = issue && !issue.kind ? recordedControl(doc, issue) : undefined;
    const check = !issue?.kind && evidence.match(/^(?:[^:\n]{1,60}:\s*)?((?:test|verify|confirm|check|validate|compare|demonstrate)\b[\s\S]*)$/i)?.[1];
    const advice = ai?.recommendation.trim() || (issue?.kind && Object.hasOwn(ruleAdvice, issue.kind) && ruleAdvice[issue.kind]) ||
      (control ? `Verify the recorded design; correct any confirmed mismatch:\n${control}` : check || undefined) ||
      (issue?.kind ? `Verify the recorded ${issue.kind} observation with the element owner before changing the model.`
        : noteAdvice(record.title, evidence));
    return { ref, title: record.title, evidence, advice, check, overrides: record.reviewerFields, targets, target, rule: issue?.kind,
      scenarioIds: issue?.scenarioIds ?? (ai?.analyzed ? [ai.analyzed.scenarioId] : []) };
  });
  if (!members.length || new Set(refs.map(ref => `${ref.kind}:${ref.id}`)).size !== refs.length ||
      (members.length > 1 && (!members[0].rule || members.some(item => item.rule !== members[0].rule)))) {
    throw new Error("Review a single finding or one exact analyzer rule group.");
  }
  const [first] = members;
  const scope = doc.scenarios.filter(s => members.some(m => m.scenarioIds.includes(s.id) || m.targets.some(t =>
    (t.kind === "edge" ? s.edgeIds : t.kind === "node" ? s.nodeIds : s.boundaryIds).includes(t.id))))
    .map(({ id, name }) => ({ id, name }));
  // Text can surface a discussion topic, never authorize a method or provide caller evidence.
  const authGap = !first.rule && /\b(?:(?:unspecified|undocumented|unknown|missing|blank|unrecorded|no recorded) (?:caller |flow )?(?:auth(?:entication)?|identity)|(?:auth(?:entication)?(?: method)?|caller identity) (?:is |was )?(?:unspecified|undocumented|unknown|missing|blank|unrecorded|not (?:recorded|specified|documented)))\b/i.test(`${first.title}\n${first.evidence}`);
  const edge = members.length === 1 && authGap && first.target?.kind === "edge" &&
    first.targets.filter(target => target.kind === "edge").length === 1
    ? uniqueById(doc.edges, first.target.id) : undefined;
  const caller = edge && uniqueById(doc.nodes, edge.source);
  const receiver = edge && uniqueById(doc.nodes, edge.target);
  const users = edge ? doc.scenarios.filter(s => s.edgeIds.includes(edge.id)) : [];
  const shared = !!caller && !!receiver && users.length > 0 &&
    users.every(s => s.nodeIds.includes(caller.id) && s.nodeIds.includes(receiver.id) && uniqueById(doc.scenarios, s.id)) &&
    first.scenarioIds.every(id => users.some(s => s.id === id));
  const protocol = edge?.protocolId && resolveProtocolReference(edge.protocolId, doc.protocolDefinitions, catalog.protocols);
  const eligible = edge && shared && !edge.authenticationTypes?.length && !edge.constraints?.trim() &&
    (!protocol || (edge.protocolId === "https" && protocol.status === "resolved" && protocol.selectable &&
      protocol.definition.semantics.channelProtection === "implicit-tls"));
  const options = (Object.keys(contracts) as RepairMethod[]).flatMap(id => {
    const method = catalog.methods.find(item => item.id === id);
    const usable = (m?: AuthTypeDef) => m && !m.disabled && !m.legacy && !m.unresolved && !m.unavailableReason && !m.behavior.anonymous;
    if (!eligible || !method || !usable(method) || !usable(catalog.profile.find(item => item.id === id)) ||
        authMethodStatusOnNode(receiver, id, catalog.nodeTypes) !== "Allowed" ||
        nodeTypeDefFor(receiver, catalog.nodeTypes)?.allowedAuthMethods.filter(rule => rule.id === id).length !== 1) return [];
    if (id === "EntraManagedIdentity" && (edge.applicationId?.trim() || edge.productionIdentity?.kind === "AppId")) return [];
    if (id === "ClientCertificateMtls" && (edge.productionIdentity || edge.audience?.trim())) return [];
    return [{ id, label: method.label, ...contracts[id] }];
  });
  const flow = edge && { id: edge.id, title: edge.title, caller: caller && { id: caller.id, title: caller.title, description: caller.description },
    receiver: receiver && { id: receiver.id, title: receiver.title }, methods: edge.authenticationTypes, protocol: edge.protocolId,
    recordedManagedIdentity: edge.productionIdentity?.kind === "ManagedIdentity" };
  return { members, scope: shared && edge ? users.map(({ id, name }) => ({ id, name })) : scope, flow, options };
}

type Inspection = ReturnType<typeof inspectFindingRepair>;
function sourceFields({ members, flow }: Inspection): FindingFields {
  const [first] = members, group = members.length > 1;
  return {
    title: (first.title || "Review finding") + (group ? ` (${members.length} elements)` : ""),
    description: [...new Set(members.map(m => m.evidence).filter(Boolean))].join("\n") || "No source description recorded.",
    fix: flow && !flow.methods?.length ? "Confirm the caller authentication contract with the receiver owner for each affected scenario. Record only the agreed method." : first.advice,
    verification: first.check ? `${first.check}\nAttach redacted expected and actual results for both an allowed case and a rejected case.` :
      flow ? "Check the agreed caller identity and authorization at the receiver in each affected scenario; attach the redacted results." :
        `Compare the expected and actual behavior for ${members.map(m => m.target?.id ?? m.ref.id).join(", ")}. Attach a redacted test result or configuration reference showing whether the proposed fix is needed.`,
  };
}
export function findingDraft(context: Inspection): FindingFields {
  return { ...sourceFields(context), ...(context.members.length === 1 ? context.members[0].overrides : {}) };
}
export function validateFindingDraft(value: unknown): FindingFields {
  const fields = normalizeReviewerFields(value);
  if (!fields.title || !fields.description || !fields.fix || !fields.verification) throw new Error("Provide a title, problem, proposed fix and verification step.");
  return { title: fields.title, description: fields.description, fix: fields.fix, verification: fields.verification };
}
export function withFindingFields(doc: PsDocument, context: Inspection, fields: FindingFields, memberRating?: FindingRatingEdit): PsDocument {
  fields = validateFindingDraft(fields);
  doc = applyFindingRatingEdit(doc, context.members.map(member => member.ref), memberRating);
  if (context.members.length !== 1) return doc; // A grouped draft describes the Work, never overwrites each member's text.
  const source = sourceFields(context), ref = context.members[0].ref;
  const overrides: Partial<FindingFields> = {};
  for (const key of Object.keys(source) as (keyof FindingFields)[]) if (source[key] !== fields[key]) overrides[key] = fields[key];
  const extra = Object.keys(overrides).length ? { reviewerFields: overrides } : {};
  if (ref.kind === "issue") return { ...doc, issues: doc.issues.map(issue => {
    if (issue.id !== ref.id) return issue;
    const { reviewerFields, ...source } = issue;
    return { ...source, ...extra };
  }) };
  return { ...doc, findings: doc.findings!.map(finding => {
    if (finding.id !== ref.id) return finding;
    const { reviewerFields, ...source } = finding;
    return { ...source, ...extra };
  }) };
}

const stale = "The finding, model or authentication policy changed. Nothing was applied. Review a fresh preview.";
export function previewFindingRepair(doc: PsDocument, refs: readonly FindingRef[], catalog: RepairCatalog,
  input: RepairInput, stamp: RepairStamp) {
  const context = inspectFindingRepair(doc, refs, catalog);
  const workIds = new Set(doc.workItems.map(item => item.id));
  if (refs.some(ref => reviewState((ref.kind === "issue" ? doc.issues : doc.findings)!.find(r => r.id === ref.id)!, workIds).decided)) {
    throw new Error("This exact finding is no longer waiting for a decision.");
  }
  const fieldsDraft = validateFindingDraft(input.fields);
  const option = context.options.find(item => item.id === input.method);
  if (input.method && (!option || !input.sameContract || !input.callerFacts.includes(input.method))) throw new Error(stale);
  if (!option && !input.work && !input.existingWorkId) throw new Error("Choose a supported model change or local Work.");
  if (input.existingWorkId && (option || input.work || !uniqueById(doc.workItems, input.existingWorkId))) {
    throw new Error("Choose one exact existing Work item before linking.");
  }
  if (input.work && workIds.has(stamp.workItemId)) throw new Error("That Work ID already exists. Prepare a new preview.");
  const summary = [
    option ? `Design intent: ${context.flow!.id} declares ${option.label} (${option.id}). ${option.fact}`
      : "Verification/remediation only; no diagram field changed.",
    `Scope: ${context.scope.map(s => `${s.name} (${s.id})`).join(", ") || "No current scenario"}.`,
    option?.verify, "Production enforcement has not been verified.",
  ].filter(Boolean).join("\n");
  const changed = option ? { ...doc, edges: doc.edges.map(e => e.id === context.flow!.id ? { ...e, authenticationTypes: [option.id] } : e) } : doc;
  const method = option && catalog.methods.find(m => m.id === option.id);
  const saveMethod = method && !doc.authenticationDefinitions?.some(item => item.id === method.id) ? method : undefined;
  const reviewed = withFindingFields(saveMethod ? { ...changed, authenticationDefinitions: [...doc.authenticationDefinitions ?? [], saveMethod] }
    : changed, context, fieldsDraft, input.memberRating);
  const next = recordFindingFix(reviewed, refs, stamp, input.work, summary, fieldsDraft, input.existingWorkId);
  // Show the exact same values that Apply derives. No generated patches or AI text are executable.
  const fields = refs.flatMap(ref => {
    const key = ref.kind === "issue" ? "issues" : "findings";
    const before = doc[key]!.find(r => r.id === ref.id)!;
    const after = next[key]!.find(r => r.id === ref.id)!;
    return [...new Set([...Object.keys(before), ...Object.keys(after)])].flatMap(field => {
      const oldValue: unknown = Reflect.get(before, field), newValue: unknown = Reflect.get(after, field);
      if (oldValue === newValue) return [];
      return [{ path: `doc.${key}[id=${ref.id}].${field}`, before: oldValue, after: newValue }];
    });
  });
  if (option) fields.unshift({ path: `doc.edges[id=${context.flow!.id}].authenticationTypes`, before: context.flow!.methods, after: [option.id] });
  if (saveMethod) fields.push({ path: "doc.authenticationDefinitions (append)", before: undefined, after: saveMethod });
  if (next.workItems.length !== doc.workItems.length) fields.push({ path: "doc.workItems (append)", before: undefined, after: next.workItems.at(-1) });
  return { source: doc, refs, input, stamp, context, summary, fields, next };
}
export type RepairPreview = ReturnType<typeof previewFindingRepair>;

export function applyFindingRepair(doc: PsDocument, catalog: RepairCatalog, preview: RepairPreview): PsDocument {
  if (doc !== preview.source) throw new Error(stale);
  const current = previewFindingRepair(doc, preview.refs, catalog, preview.input, preview.stamp);
  if (JSON.stringify(current.fields) !== JSON.stringify(preview.fields) ||
      JSON.stringify(current.context) !== JSON.stringify(preview.context)) throw new Error(stale);
  if (current.input.method) {
    const id = current.context.flow!.id;
    const declared = uniqueById(current.next.edges, id)?.authenticationTypes;
    if (declared?.length !== 1 || declared[0] !== current.input.method ||
        !current.context.scope.every(s => uniqueById(current.next.scenarios, s.id)?.edgeIds.includes(id))) {
      throw new Error("The proposed change did not pass the model recheck. Nothing was applied.");
    }
  }
  return current.next;
}
