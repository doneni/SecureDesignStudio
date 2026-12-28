import { useId, useLayoutEffect, useRef, useState } from "react";
import type { DecisionInput } from "../reviewDecisions";
import type { FindingSeverity } from "../types";

export const FINDING_SEVERITIES: readonly FindingSeverity[] = ["critical", "high", "medium", "low"];
export const severityLabel = (severity: FindingSeverity) => severity[0].toUpperCase() + severity.slice(1);

export function SeveritySelect({ id, label = "Severity", value, emptyLabel = "Not rated", describedBy, onChange }: {
  id: string;
  label?: string;
  value: FindingSeverity | undefined;
  emptyLabel?: string;
  describedBy?: string;
  onChange: (severity: FindingSeverity | undefined) => void;
}) {
  return <div className="ps-finding-rate"><label htmlFor={id}>{label}</label>
    <select id={id} value={value ?? ""} aria-describedby={describedBy}
      onChange={event => onChange(FINDING_SEVERITIES.find(severity => severity === event.target.value))}>
      <option value="">{emptyLabel}</option>
      {FINDING_SEVERITIES.map(severity => <option key={severity} value={severity}>{severityLabel(severity)}</option>)}
    </select>
  </div>;
}

// Collects only what one decision needs. The caller applies it and moves focus afterwards.
export function DecisionForm({ count, owner: initialOwner, onSubmit, onCancel }: {
  count: number;
  owner: string;
  onSubmit: (input: Exclude<DecisionInput, { outcome: "fix" }>) => void;
  onCancel: () => void;
}) {
  const id = useId();
  const root = useRef<HTMLFieldSetElement>(null);
  const [reason, setReason] = useState("");
  const [owner, setOwner] = useState(initialOwner);
  const scope = count > 1 ? ` for all ${count} findings` : "";
  useLayoutEffect(() => {
    root.current?.querySelector<HTMLElement>("select, textarea, input")?.focus({ preventScroll: true });
    root.current?.scrollIntoView({ block: "nearest", inline: "nearest" });
  }, []);

  return <fieldset ref={root} className="ps-finding-decision" onKeyDown={event => {
    if (event.key !== "Escape") return;
    event.preventDefault();
    event.stopPropagation();
    onCancel();
  }}>
      <legend>Accept risk{scope}</legend>
      <p>Reason and risk owner are optional.</p>
      <label htmlFor={`${id}-reason`}>Reason
        <textarea id={`${id}-reason`} rows={2} value={reason} onChange={event => setReason(event.target.value)} />
      </label>
      <label htmlFor={`${id}-owner`}>Risk owner
        <input id={`${id}-owner`} type="text" value={owner} onChange={event => setOwner(event.target.value)} />
      </label>
    <div className="ps-finding-decision-actions">
      <button type="button" className="ps-finding-primary"
        onClick={() => onSubmit({ outcome: "accept-risk", reason, owner })}>Save accepted risk</button>
      <button type="button" onClick={onCancel}>Cancel</button>
    </div>
  </fieldset>;
}
