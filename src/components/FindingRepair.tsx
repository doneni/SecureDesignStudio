import { useId, useLayoutEffect, useRef, useState } from "react";
import type { WorkItemType } from "../../shared/adoContract";
import { useStore } from "../store";
import { findingRef, type Finding } from "../findingsView";
import { findingDraft, inspectFindingRepair, previewFindingRepair, type RepairMethod, type RepairPreview } from "../findingRepair";
import { FINDING_FIELD_LIMITS } from "../findings";
import { uid, type FindingFields, type FindingSeverity } from "../types";
import { SeveritySelect, severityLabel } from "./FindingDecision";
import type { FindingRatingEdit } from "../reviewDecisions";
import { FindingQuestion } from "./FindingQuestion";

export function FindingRepair({ members, severity: initialSeverity, onCancel, onApply, onSaved, onOpenWork }: {
  members: readonly Finding[]; severity?: FindingSeverity; onCancel: () => void;
  onApply: (preview: RepairPreview) => void; onSaved: () => void; onOpenWork: (id: string, trigger: HTMLButtonElement) => void;
}) {
  const { doc, nodeTypeCatalog, authenticationCatalog, authenticationLibrary, protocolLibrary, saveFindingFields } = useStore();
  const refs = members.map(findingRef), single = refs.length === 1;
  const catalog = { nodeTypes: nodeTypeCatalog, methods: authenticationCatalog, profile: authenticationLibrary, protocols: protocolLibrary };
  const inspect = () => {
    try {
      const context = inspectFindingRepair(doc, refs, catalog);
      return { doc, context, defaults: findingDraft(context) };
    } catch (cause) { return { doc, error: cause instanceof Error ? cause.message : "Cannot prepare this finding." }; }
  };
  const [base, setBase] = useState(inspect);
  const [edits, setEdits] = useState<Partial<FindingFields>>({});
  const mixedMaximum = !single && members.some(member => member.severity !== initialSeverity) ? initialSeverity : undefined;
  const [ratingEdit, setRatingEdit] = useState<FindingRatingEdit>();
  const selectedRating = ratingEdit ? ratingEdit.value : mixedMaximum ? undefined : initialSeverity;
  const severity = selectedRating ?? mixedMaximum;
  const [metadataOpen, setMetadataOpen] = useState(false);
  const [facts, setFacts] = useState<RepairMethod[]>([]);
  const [method, setMethod] = useState<RepairMethod>();
  const [preview, setPreview] = useState<RepairPreview>();
  const [existingId, setExistingId] = useState("");
  const [error, setError] = useState("");
  const root = useRef<HTMLFieldSetElement>(null);
  const id = useId();
  useLayoutEffect(() => { root.current?.querySelector<HTMLElement>("summary")?.focus(); }, []);
  if (!base.context || !base.defaults) return <div role="alert">{base.error} <button onClick={onCancel}>Cancel</button></div>;
  const { context, defaults } = base;
  const fields = { ...defaults, ...edits };
  const stale = base.doc !== doc;
  const linked = doc.workItems.find(w => members.some(m => m.workItemId === w.id));
  const edit = (patch: Partial<FindingFields>) => { setEdits(current => ({ ...current, ...patch })); setPreview(undefined); setError(""); };
  const run = (action: () => void) => {
    try { setError(""); action(); } catch (cause) { setError(cause instanceof Error ? cause.message : "Could not update the finding."); }
  };
  const prepare = (workItemType?: WorkItemType, existingWorkId?: string) => {
    if (stale || JSON.stringify(inspectFindingRepair(doc, refs, catalog)) !== JSON.stringify(context)) {
      throw new Error("The evidence or policy changed. Refresh this draft before continuing.");
    }
    if (workItemType && (!severity || linked)) throw new Error("Choose a severity or open the existing work item.");
    return previewFindingRepair(doc, refs, catalog, { fields, memberRating: ratingEdit, callerFacts: facts,
      method: workItemType || existingWorkId ? undefined : method, sameContract: !workItemType && !existingWorkId && !!method, existingWorkId,
      work: workItemType && severity ? { workItemType, severity } : undefined },
    { now: Date.now(), workItemId: uid("wi") });
  };
  const canUse = !stale && Object.values(fields).every(value => value.trim());
  const rating = <SeveritySelect id={`${id}-severity`} value={selectedRating}
    emptyLabel={mixedMaximum ? `Keep member ratings (new Work: ${severityLabel(mixedMaximum)})` : "Choose severity"}
    onChange={value => { setRatingEdit({ value }); setPreview(undefined); }} />;
  const ratingLabel = mixedMaximum && !ratingEdit?.value ? `Mixed ratings, highest ${severityLabel(mixedMaximum)}` :
    severity ? severityLabel(severity) : "Not rated";
  return <fieldset ref={root} className="ps-finding-decision ps-finding-repair" onKeyDown={event => {
    if (event.key === "Escape") { event.stopPropagation(); event.preventDefault(); onCancel(); }
  }}>
    <legend>{linked ? "Finding fields" : "Work draft"}</legend>
    <header className="ps-work-draft-header">
      <details open={metadataOpen} onToggle={e => setMetadataOpen(e.currentTarget.open)}>
        <summary className="nokey" aria-label={`${fields.title || "Untitled finding"}, ${ratingLabel}. Edit finding details`}>
          {fields.title || "Untitled finding"}{initialSeverity && ` · ${ratingLabel}`} <small> · Edit</small></summary>
        <label>Title<input value={fields.title} maxLength={FINDING_FIELD_LIMITS.title} onChange={e => edit({ title: e.target.value })} /></label>
        <label>Problem<textarea rows={2} value={fields.description} maxLength={FINDING_FIELD_LIMITS.description}
          onChange={e => edit({ description: e.target.value })} /></label>
        {initialSeverity && rating}
      </details>
      {!metadataOpen && <p className="ps-work-draft-problem">{fields.description}</p>}
      {!initialSeverity && rating}
    </header>
    <label>Proposed fix<textarea rows={2} value={fields.fix} maxLength={FINDING_FIELD_LIMITS.fix} onChange={e => edit({ fix: e.target.value })} /></label>
    <label>How to verify<textarea rows={2} value={fields.verification} maxLength={FINDING_FIELD_LIMITS.verification}
      onChange={e => edit({ verification: e.target.value })} /></label>
    {single && !stale && <FindingQuestion excerpt={[fields.title, fields.description].join("\n\n")} onAdopt={edit} />}
    {single ? <small>Source: {members[0].targetLabel} ({refs[0].id})</small>
      : <details><summary className="nokey">{refs.length} linked findings</summary><ul>{members.map(m => <li key={m.key}>{m.targetLabel} <code>{m.identity.id}</code></li>)}</ul></details>}
    {stale && <p role="status">The model changed. Your edits are kept; review the current evidence before continuing.</p>}
    {(stale || error) && <button type="button" onClick={() => {
      setBase(inspect()); setPreview(undefined); setFacts([]); setMethod(undefined); setError("");
    }}>Refresh draft</button>}
    {!linked ? <>
      <p>{!severity && "Choose a severity to create Work. "}Task for verification; Bug for a confirmed discrepancy. Neither submits to ADO.</p>
      <div className="ps-finding-decision-actions">{(["Task", "Bug"] as const).map(type => <button key={type} type="button"
        className={type === "Task" ? "ps-finding-primary" : undefined} disabled={!canUse || !severity}
        onClick={() => run(() => onApply(prepare(type)))}>Create {type}</button>)}</div>
      {doc.workItems.length > 0 && <details><summary className="nokey">Link existing Work instead</summary>
        <label>Existing work item<select value={existingId} onChange={e => setExistingId(e.target.value)}>
          <option value="">Choose an item</option>{doc.workItems.map(w => <option key={w.id} value={w.id}>{w.title || "Untitled"} ({w.id})</option>)}
        </select></label><p>Links only. The proposed fix and verification are not copied into this item; its acceptance and submission state stay unchanged.</p>
        <button type="button" disabled={!canUse || !existingId} onClick={() => run(() => onApply(prepare(undefined, existingId)))}>Link selected item</button>
      </details>}
    </> : <div><p>This finding already has linked Work. Its contents will not be replaced.</p>
      <button type="button" onClick={e => onOpenWork(linked.id, e.currentTarget)}>Open work item</button></div>}
    {single && (Object.keys(edits).length > 0 || severity !== initialSeverity) && <button type="button" disabled={!canUse}
      onClick={() => run(() => { saveFindingFields(refs[0], fields, severity, base.doc); onSaved(); })}>Save finding fields only</button>}
    {context.flow && context.options.length > 0 && <details><summary className="nokey">Repair diagram instead</summary>
      <p>Flow <code>{context.flow.id}</code>: {context.flow.caller?.title} &rarr; {context.flow.receiver?.title}.</p>
      <p>Affected scenarios: {context.scope.map(s => `${s.name} (${s.id})`).join(", ") || "No current scenario"}.</p>
      <p>{context.flow.methods?.length ? "Authentication is already recorded and will not be replaced." :
        "Unspecified does not mean anonymous. Confirm the same caller contract in every scenario, or leave the field unchanged."}</p>
      {context.options.map(o => <label key={o.id}><input type="checkbox" checked={facts.includes(o.id)} onChange={event => {
        setFacts(event.target.checked ? [...facts, o.id] : facts.filter(i => i !== o.id)); setMethod(undefined); setPreview(undefined);
      }} /> {o.fact}</label>)}
      {context.options.filter(o => facts.includes(o.id)).map(o => <label key={o.id}><input type="radio" name={`${id}-method`}
        checked={method === o.id} onChange={() => { setMethod(o.id); setPreview(undefined); }} /> Record {o.label} on this shared flow
        <p>{o.why} {o.verify}</p></label>)}
      {!preview ? <button type="button" disabled={!method || !canUse} onClick={() => run(() => setPreview(prepare()))}>Preview diagram change</button>
        : <><p>{preview.summary}</p><p>No Work will be created. Apply is one Undo step.</p>
          {preview.fields.map(field => <pre key={field.path}>{field.path}{"\n"}Before: {JSON.stringify(field.before) ?? "(not set)"}{"\n"}After: {JSON.stringify(field.after) ?? "(not set)"}</pre>)}
          <button type="button" className="ps-finding-primary" disabled={stale} onClick={() => run(() => onApply(preview))}>Apply to diagram</button></>}
    </details>}
    <button type="button" onClick={onCancel}>Cancel</button>
    {error && <p role="alert">{error}</p>}
  </fieldset>;
}
