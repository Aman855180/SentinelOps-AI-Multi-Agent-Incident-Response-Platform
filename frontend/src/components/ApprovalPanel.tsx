import React, { useState } from "react";
import type { IncidentDetail } from "../types";

interface Props {
  incident: IncidentDetail;
  busy: boolean;
  onApprove: (reason: string) => Promise<void>;
  onReject: (reason: string) => Promise<void>;
}

export const ApprovalPanel: React.FC<Props> = ({ incident, busy, onApprove, onReject }) => {
  const [reason, setReason] = useState("");
  const pending = incident.pending_approval;

  if (incident.status !== "awaiting_approval" || !pending) {
    return null;
  }

  return (
    <div className="panel approval-panel">
      <div className="panel-header">
        <div>
          <span className="badge status-awaiting_approval">HUMAN APPROVAL REQUIRED</span>
          <h3 style={{ marginTop: 8 }}>
            Proposed Action: <code className="mono">{pending.action}</code>
          </h3>
        </div>
        <span className={`badge sev-${pending.risk_level}`}>Risk: {pending.risk_level}</span>
      </div>

      <div className="approval-grid">
        <div>
          <div className="field-label">Target Arguments</div>
          <pre className="code-block">{JSON.stringify(pending.arguments, null, 2)}</pre>
        </div>
        <div>
          <div className="field-label">Policy Reasons</div>
          <ul className="clean-list">
            {pending.reasons.map((r, i) => (
              <li key={i}>{r}</li>
            ))}
          </ul>
          {incident.remediation_plan?.expected_outcome && (
            <>
              <div className="field-label" style={{ marginTop: 10 }}>Expected Outcome</div>
              <p>{incident.remediation_plan.expected_outcome}</p>
            </>
          )}
          {pending.diagnosis?.hypothesis && (
            <>
              <div className="field-label" style={{ marginTop: 10 }}>Root-Cause Hypothesis</div>
              <p>{pending.diagnosis.hypothesis}</p>
            </>
          )}
        </div>
      </div>

      <div className="approval-controls">
        <input
          type="text"
          placeholder="Operator review note / justification..."
          value={reason}
          onChange={(e) => setReason(e.target.value)}
          disabled={busy}
        />
        <button
          className="btn btn-approve"
          disabled={busy}
          onClick={() => onApprove(reason || "Approved via SRE console")}
        >
          {busy ? "Processing..." : "Approve & Execute"}
        </button>
        <button
          className="btn btn-reject"
          disabled={busy}
          onClick={() => onReject(reason || "Rejected via SRE console")}
        >
          {busy ? "Processing..." : "Reject & Escalate"}
        </button>
      </div>
    </div>
  );
};
