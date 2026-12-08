import type {
  InvestigationRecord,
  SecurityAlertRecord,
} from '../types/soc';

function sanitizeMarkdownInline(text: string): string {
  return text.replace(/[\r\n]+/g, ' ').replace(/\|/g, '\\|').trim();
}

export function extractAffectedEndpoints(
  investigation: InvestigationRecord,
  verifiedEvidence: SecurityAlertRecord[],
): {
  fromAlerts: string[];
  manualOnly: string[];
} {
  const alertEndpointSet = new Set<string>();
  for (const ev of verifiedEvidence) {
    if (ev.agentName) {
      alertEndpointSet.add(ev.agentName);
    }
  }
  for (const ref of investigation.alertRefs) {
    if (ref.agentName) {
      alertEndpointSet.add(ref.agentName);
    }
  }

  const manualOnly = investigation.manualEndpoints.filter(
    (ep) => !alertEndpointSet.has(ep),
  );

  return {
    fromAlerts: Array.from(alertEndpointSet),
    manualOnly,
  };
}

export function extractMitreSummary(
  verifiedEvidence: SecurityAlertRecord[],
): {
  tactics: string[];
  techniques: { id: string | null; name: string }[];
} {
  const tacticsSet = new Set<string>();
  const techniqueMap = new Map<string, { id: string | null; name: string }>();

  for (const ev of verifiedEvidence) {
    if (!ev.mitre) continue;
    for (const tactic of ev.mitre.tactics) {
      tacticsSet.add(tactic);
    }
    ev.mitre.techniques.forEach((techName, idx) => {
      const techId = ev.mitre?.ids[idx] ?? null;
      const key = `${techId ?? ''}::${techName}`;
      if (!techniqueMap.has(key)) {
        techniqueMap.set(key, { id: techId, name: techName });
      }
    });
    if (ev.mitre.techniques.length === 0) {
      for (const id of ev.mitre.ids) {
        const key = `${id}::`;
        if (!techniqueMap.has(key)) {
          techniqueMap.set(key, { id, name: id });
        }
      }
    }
  }

  return {
    tactics: Array.from(tacticsSet),
    techniques: Array.from(techniqueMap.values()),
  };
}

/**
 * Generates a Markdown investigation report containing strictly approved fields
 * (metadata, alert summary references, verified MITRE tags, analyst observations,
 * and conclusion — never raw logs or credentials).
 */
export function buildInvestigationMarkdownReport(
  investigation: InvestigationRecord,
  verifiedEvidence: SecurityAlertRecord[],
  missingRefs: string[],
  options: { isDemoMode?: boolean } = {},
): string {
  const missingSet = new Set(missingRefs);
  const evidenceByKey = new Map<string, SecurityAlertRecord>();
  for (const ev of verifiedEvidence) {
    evidenceByKey.set(ev.id, ev);
    if (ev.documentId) {
      evidenceByKey.set(ev.documentId, ev);
    }
  }

  const endpoints = extractAffectedEndpoints(investigation, verifiedEvidence);
  const mitre = extractMitreSummary(verifiedEvidence);

  const lines: string[] = [
    `# NEXUS SOC Investigation Report — ${sanitizeMarkdownInline(investigation.id)}`,
    '',
    ...(options.isDemoMode
      ? [
          '> **Demo Mode Notice:** Generated from the local deterministic NEXUS SOC demonstration dataset based on Wazuh event schemas (not live lab telemetry).',
          '',
        ]
      : []),
    '> **Storage Notice:** Investigation metadata and analyst observations are stored locally in the browser and are not synchronized across computers.',
    '',
    '## Investigation Overview',
    '',
    `- **ID:** \`${sanitizeMarkdownInline(investigation.id)}\``,
    `- **Title:** ${sanitizeMarkdownInline(investigation.title)}`,
    `- **Status:** ${investigation.status.toUpperCase()}`,
    `- **Priority:** ${investigation.priority.toUpperCase()}`,
    `- **Created At:** ${investigation.createdAt}`,
    `- **Updated At:** ${investigation.updatedAt}`,
    '',
    '### Description',
    investigation.description
      ? investigation.description
      : '_No description provided._',
    '',
    '## Affected Endpoints',
    '',
  ];

  if (endpoints.fromAlerts.length === 0 && endpoints.manualOnly.length === 0) {
    lines.push('_No affected endpoints recorded._');
  } else {
    for (const ep of endpoints.fromAlerts) {
      lines.push(`- \`${sanitizeMarkdownInline(ep)}\` _(from Wazuh alert evidence)_`);
    }
    for (const ep of endpoints.manualOnly) {
      lines.push(`- \`${sanitizeMarkdownInline(ep)}\` _(analyst-noted endpoint)_`);
    }
  }

  lines.push('', '## Associated Security Alerts (Wazuh Evidence)', '');

  if (investigation.alertRefs.length === 0) {
    lines.push('_No security alerts associated with this investigation._');
  } else {
    lines.push(
      '| Timestamp | Severity | Rule Level | Rule ID | Agent | Description | Indexer Status |',
      '| --- | --- | --- | --- | --- | --- | --- |',
    );
    for (const ref of investigation.alertRefs) {
      const live =
        evidenceByKey.get(ref.refKey) ?? evidenceByKey.get(ref.alertId);
      const isMissing = missingSet.has(ref.refKey) || missingSet.has(ref.alertId);
      const statusLabel = live
        ? options.isDemoMode
          ? 'Verified in Demo Dataset'
          : 'Verified in Indexer'
        : isMissing
          ? options.isDemoMode
            ? 'Unavailable in Demo Dataset'
            : 'Unavailable in Indexer'
          : 'Pending Verification';

      const ts = live?.timestamp ?? ref.timestamp;
      const sev = (live?.severity ?? ref.severity).toUpperCase();
      const lvl = live?.ruleLevel ?? ref.ruleLevel;
      const ruleId = live?.ruleId ?? ref.ruleId;
      const agent = live?.agentName ?? ref.agentName;
      const desc = live?.description ?? ref.description;

      lines.push(
        `| ${sanitizeMarkdownInline(ts)} | ${sev} | L${lvl} | ${sanitizeMarkdownInline(ruleId)} | ${sanitizeMarkdownInline(agent)} | ${sanitizeMarkdownInline(desc)} | ${statusLabel} |`,
      );
    }
  }

  lines.push('', '## Available MITRE ATT&CK Mappings (From Verified Alerts)', '');
  if (mitre.tactics.length === 0 && mitre.techniques.length === 0) {
    lines.push('_No MITRE ATT&CK classifications reported in verified alert evidence._');
  } else {
    if (mitre.tactics.length > 0) {
      lines.push(`- **Tactics:** ${mitre.tactics.map(sanitizeMarkdownInline).join(', ')}`);
    }
    if (mitre.techniques.length > 0) {
      const techStrings = mitre.techniques.map((t) =>
        t.id && t.id !== t.name
          ? `${sanitizeMarkdownInline(t.name)} (${sanitizeMarkdownInline(t.id)})`
          : sanitizeMarkdownInline(t.name),
      );
      lines.push(`- **Techniques:** ${techStrings.join(', ')}`);
    }
  }

  lines.push('', '## Analyst Observations', '');
  if (investigation.analystNotes.length === 0) {
    lines.push('_No analyst observations recorded._');
  } else {
    for (const note of investigation.analystNotes) {
      lines.push(`- **[${note.createdAt}]** ${note.content}`);
    }
  }

  lines.push('', '## Final Investigation Conclusion', '');
  lines.push(
    investigation.conclusion.trim()
      ? investigation.conclusion.trim()
      : '_Investigation conclusion pending analyst review._',
  );

  return lines.join('\n');
}
