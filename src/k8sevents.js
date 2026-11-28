'use strict';
// Offline parser and auditor for Kubernetes events JSON, pod status JSON and kubectl describe dumps.

const LOCAL_PATH_RE = /(?:\/Users\/[A-Za-z0-9._-]+|\/home\/[A-Za-z0-9._-]+|[A-Za-z]:\\Users\\[A-Za-z0-9._-]+)/;
const SECRET_RE = /(?:AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9]{16,}|Bearer\s+[A-Za-z0-9._-]{12,}|(?:api[_-]?key|secret|token|password)\s*[:=]\s*["']?[A-Za-z0-9._-]{8,})/i;

function csvCell(v) {
  const s = String(v == null ? '' : v);
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function addFinding(findings, rowFindings, severity, rule, scope, message) {
  const f = { severity, rule, scope, message };
  findings.push(f);
  if (rowFindings) rowFindings.push(f);
}

function finalizeRow(index, line, kind, badge, name, scope, value, attrs, raw, rowFindings) {
  const errorCount = rowFindings.filter((f) => f.severity === 'error').length;
  const warningCount = rowFindings.filter((f) => f.severity === 'warning').length;
  const risk = errorCount > 0 ? 'error' : warningCount > 0 ? 'warning' : 'ok';
  const security = errorCount > 0
    ? `${errorCount} error${errorCount > 1 ? 's' : ''}${warningCount ? `, ${warningCount} warn` : ''}`
    : warningCount > 0
      ? `${warningCount} warning${warningCount > 1 ? 's' : ''}`
      : 'ok';
  return {
    index,
    line,
    kind,
    badge,
    name,
    scope,
    value,
    security,
    risk,
    errorCount,
    warningCount,
    findings: rowFindings,
    attrs,
    raw,
  };
}

function parsePodsJson(pods, formatLabel, text) {
  const rows = [];
  const hotspots = [];
  const runtime = [];
  const findings = [];
  let totalRestarts = 0;
  let idx = 0;

  for (let i = 0; i < pods.length; i += 1) {
    const pod = pods[i] || {};
    const meta = pod.metadata || {};
    const spec = pod.spec || {};
    const status = pod.status || {};
    const ns = meta.namespace || 'default';
    const podName = meta.name || `pod-${i + 1}`;
    const phase = status.phase || 'Unknown';
    const node = spec.nodeName || status.hostIP || '-';
    const cSpecs = Array.isArray(spec.containers) ? spec.containers : [];
    const cStatuses = Array.isArray(status.containerStatuses) ? status.containerStatuses : [];
    const specMap = new Map(cSpecs.map((c) => [c.name, c]));

    const containers = cStatuses.length ? cStatuses : cSpecs.map((c) => ({ name: c.name, image: c.image, restartCount: 0, ready: false, state: {} }));

    for (const cs of containers) {
      const rf = [];
      const cSpec = specMap.get(cs.name) || {};
      const image = cs.image || cSpec.image || '-';
      const restarts = Number(cs.restartCount) || 0;
      totalRestarts += restarts;
      const waitingReason = (cs.state && cs.state.waiting && cs.state.waiting.reason) || '';
      const termReason = (cs.lastState && cs.lastState.terminated && cs.lastState.terminated.reason)
        || (cs.state && cs.state.terminated && cs.state.terminated.reason) || '';
      const exitCode = (cs.lastState && cs.lastState.terminated && cs.lastState.terminated.exitCode)
        ?? (cs.state && cs.state.terminated && cs.state.terminated.exitCode);
      const stateLabel = waitingReason || termReason || (cs.ready ? 'Ready' : phase);
      const scope = `${ns}/${podName}`;
      const raw = JSON.stringify({ pod: podName, namespace: ns, phase, container: cs, spec: cSpec }, null, 2);

      if (/CrashLoopBackOff/i.test(waitingReason)) {
        addFinding(findings, rf, 'error', 'CRASH_LOOP_BACKOFF', scope, `Container ${cs.name} is in CrashLoopBackOff (${restarts} restarts).`);
      }
      if (/OOMKilled/i.test(termReason) || exitCode === 137) {
        addFinding(findings, rf, 'error', 'OOM_KILLED', scope, `Container ${cs.name} was OOMKilled (exit code ${exitCode ?? 137}).`);
      }
      if (/ImagePullBackOff|ErrImagePull/i.test(waitingReason)) {
        addFinding(findings, rf, 'error', 'IMAGE_PULL_BACKOFF', scope, `Container ${cs.name} cannot pull image ${image} (${waitingReason}).`);
      }
      if (/:latest$/i.test(image) || (image !== '-' && !image.includes(':') && !image.includes('@sha256:'))) {
        addFinding(findings, rf, 'warning', 'MUTABLE_LATEST_IMAGE', scope, `Container ${cs.name} uses mutable image tag: ${image}`);
      }
      const secCtx = cSpec.securityContext || {};
      const podSec = spec.securityContext || {};
      if (secCtx.privileged === true || secCtx.runAsUser === 0 || podSec.runAsUser === 0) {
        addFinding(findings, rf, 'error', 'PRIVILEGED_OR_ROOT_CONTAINER', scope, `Container ${cs.name} runs as privileged or root (uid 0).`);
      }
      const limits = (cSpec.resources && cSpec.resources.limits) || {};
      if (!limits.memory && !limits.cpu) {
        addFinding(findings, rf, 'warning', 'MISSING_RESOURCE_LIMITS', scope, `Container ${cs.name} has no CPU or memory limits configured.`);
      }
      if (LOCAL_PATH_RE.test(raw)) {
        addFinding(findings, rf, 'warning', 'LOCAL_PATH_LEAK', scope, `Local workstation path embedded in container ${cs.name} env or volume.`);
      }
      if (SECRET_RE.test(raw)) {
        addFinding(findings, rf, 'error', 'EMBEDDED_SECRET', scope, `Hardcoded credential or API token detected in container ${cs.name} env.`);
      }

      const row = finalizeRow(
        idx,
        i + 1,
        'hotspot',
        waitingReason || termReason ? 'FAILING' : 'CONTAINER',
        `${podName} / ${cs.name}`,
        scope,
        `${stateLabel} · ${restarts} restarts · ${image}`,
        {
          Namespace: ns,
          Pod: podName,
          Container: cs.name,
          Phase: phase,
          State: stateLabel,
          Restarts: String(restarts),
          ExitCode: exitCode != null ? String(exitCode) : '-',
          Image: image,
          Node: node,
        },
        raw,
        rf,
      );
      rows.push(row);
      hotspots.push({
        index: idx,
        name: `${podName} / ${cs.name}`,
        scope,
        selfSize: `${restarts} restarts`,
        sharePct: stateLabel,
        risk: row.risk,
      });
      idx += 1;
    }

    const metaRow = finalizeRow(
      idx,
      i + 1,
      'runtime',
      'POD',
      podName,
      `${ns} · ${node}`,
      `${phase} · QoS ${status.qosClass || 'BestEffort'} · SA ${spec.serviceAccountName || 'default'}`,
      {
        Namespace: ns,
        Pod: podName,
        Phase: phase,
        Node: node,
        QoS: status.qosClass || 'BestEffort',
        ServiceAccount: spec.serviceAccountName || 'default',
      },
      JSON.stringify({ metadata: meta, status: { phase, qosClass: status.qosClass, podIP: status.podIP } }, null, 2),
      [],
    );
    rows.push(metaRow);
    runtime.push({ index: idx, badge: 'POD', name: podName, scope: `${ns} · ${node}`, value: `${phase} · QoS ${status.qosClass || 'BestEffort'}` });
    idx += 1;
  }

  return {
    meta: {
      format: formatLabel,
      duration: `${pods.length} pod${pods.length === 1 ? '' : 's'} · ${totalRestarts} total restarts`,
      totalRestarts,
      itemCount: pods.length,
    },
    totalLines: text.split(/\r?\n/).length,
    rows,
    hotspots,
    runtime,
    findings,
    stats: {
      rowCount: rows.length,
      hotspotCount: hotspots.length,
      runtimeCount: runtime.length,
      findingErrors: findings.filter((f) => f.severity === 'error').length,
      findingWarnings: findings.filter((f) => f.severity === 'warning').length,
    },
  };
}

function parseEventsJson(events, text) {
  const rows = [];
  const hotspots = [];
  const runtime = [];
  const findings = [];
  const reasonCounts = new Map();
  let totalCount = 0;
  let warnCount = 0;
  let idx = 0;

  for (let i = 0; i < events.length; i += 1) {
    const ev = events[i] || {};
    const type = ev.type || 'Normal';
    const reason = ev.reason || 'Event';
    const count = Number(ev.count) || 1;
    totalCount += count;
    if (/warning/i.test(type)) warnCount += 1;
    reasonCounts.set(reason, (reasonCounts.get(reason) || 0) + count);

    const inv = ev.involvedObject || {};
    const ns = (ev.metadata && ev.metadata.namespace) || inv.namespace || 'default';
    const obj = `${inv.kind || 'Object'}/${inv.name || (ev.metadata && ev.metadata.name) || 'unknown'}`;
    const msg = String(ev.message || '');
    const scope = `${ns} · ${obj}`;
    const raw = JSON.stringify(ev, null, 2);
    const rf = [];

    if (/CrashLoopBackOff|BackOff/i.test(reason) || /CrashLoopBackOff/i.test(msg)) {
      addFinding(findings, rf, 'error', 'CRASH_LOOP_BACKOFF', scope, `Repeated container restart backoff (${count}x): ${msg}`);
    } else if (/OOMKilling|OOMKilled/i.test(reason) || /OOMKilled/i.test(msg)) {
      addFinding(findings, rf, 'error', 'OOM_KILLED', scope, `Container killed by OOM (${count}x): ${msg}`);
    } else if (/FailedScheduling|Evicted|FailedMount|FailedAttachVolume/i.test(reason)) {
      addFinding(findings, rf, 'error', 'SCHEDULING_OR_VOLUME_FAILURE', scope, `${reason} (${count}x): ${msg}`);
    } else if (/warning/i.test(type)) {
      addFinding(findings, rf, 'warning', 'K8S_WARNING_EVENT', scope, `${reason} (${count}x): ${msg}`);
    }

    if (LOCAL_PATH_RE.test(msg)) {
      addFinding(findings, rf, 'warning', 'LOCAL_PATH_LEAK', scope, `Local workstation path in event message: ${msg}`);
    }
    if (SECRET_RE.test(msg)) {
      addFinding(findings, rf, 'error', 'EMBEDDED_SECRET', scope, 'Hardcoded credential or token leaked in Kubernetes event message.');
    }

    const row = finalizeRow(
      idx,
      i + 1,
      /warning/i.test(type) ? 'hotspot' : 'runtime',
      type.toUpperCase(),
      `${reason} (${obj})`,
      scope,
      `${count}x · ${msg.slice(0, 72)}`,
      {
        Type: type,
        Reason: reason,
        Count: String(count),
        Namespace: ns,
        Object: obj,
        LastSeen: ev.lastTimestamp || ev.eventTime || '-',
        Message: msg || '-',
      },
      raw,
      rf,
    );
    rows.push(row);
    if (/warning/i.test(type)) {
      hotspots.push({ index: idx, name: `${reason} (${obj})`, scope, selfSize: `${count}x`, sharePct: type, risk: row.risk });
    }
    idx += 1;
  }

  for (const [reason, cnt] of [...reasonCounts.entries()].sort((a, b) => b[1] - a[1])) {
    const row = finalizeRow(
      idx,
      1,
      'runtime',
      'REASON',
      reason,
      'Event Summary',
      `${cnt} occurrence${cnt === 1 ? '' : 's'}`,
      { Reason: reason, Count: String(cnt) },
      JSON.stringify({ reason, count: cnt }, null, 2),
      [],
    );
    rows.push(row);
    runtime.push({ index: idx, badge: 'REASON', name: reason, scope: 'Event Summary', value: `${cnt}x` });
    idx += 1;
  }

  return {
    meta: {
      format: 'Kubernetes Events JSON',
      duration: `${events.length} events · ${warnCount} warnings · ${totalCount} total hits`,
      totalRestarts: totalCount,
      itemCount: events.length,
    },
    totalLines: text.split(/\r?\n/).length,
    rows,
    hotspots,
    runtime,
    findings,
    stats: {
      rowCount: rows.length,
      hotspotCount: hotspots.length,
      runtimeCount: runtime.length,
      findingErrors: findings.filter((f) => f.severity === 'error').length,
      findingWarnings: findings.filter((f) => f.severity === 'warning').length,
    },
  };
}

function parseKubectlDescribe(text) {
  const lines = text.split(/\r?\n/);
  const rows = [];
  const hotspots = [];
  const runtime = [];
  const findings = [];
  let idx = 0;

  let podName = 'unknown';
  let ns = 'default';
  let status = 'Unknown';
  let inEvents = false;

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    const t = line.trim();
    if (/^Name:\s*/.test(line)) { podName = line.replace(/^Name:\s*/, '').trim(); continue; }
    if (/^Namespace:\s*/.test(line)) { ns = line.replace(/^Namespace:\s*/, '').trim(); continue; }
    if (/^Status:\s*/.test(line)) { status = line.replace(/^Status:\s*/, '').trim(); continue; }
    if (/^Events:\s*$/.test(line)) { inEvents = true; continue; }

    if (inEvents && /^(Normal|Warning)\s+/.test(t)) {
      const m = t.match(/^(Normal|Warning)\s+(\S+)\s+\S+(?:\s+\(x(\d+)[^)]*\))?\s+\S+\s+(.+)$/);
      const type = m ? m[1] : (t.startsWith('Warning') ? 'Warning' : 'Normal');
      const reason = m ? m[2] : 'Event';
      const cnt = m && m[3] ? Number(m[3]) : 1;
      const msg = m ? m[4] : t;
      const scope = `${ns}/${podName}`;
      const rf = [];

      if (/CrashLoopBackOff|BackOff/i.test(reason) || /CrashLoopBackOff/i.test(msg)) {
        addFinding(findings, rf, 'error', 'CRASH_LOOP_BACKOFF', scope, `${reason} (${cnt}x): ${msg}`);
      } else if (/OOMKill/i.test(reason) || /OOMKill/i.test(msg)) {
        addFinding(findings, rf, 'error', 'OOM_KILLED', scope, `${reason}: ${msg}`);
      } else if (/warning/i.test(type)) {
        addFinding(findings, rf, 'warning', 'K8S_WARNING_EVENT', scope, `${reason} (${cnt}x): ${msg}`);
      }
      if (LOCAL_PATH_RE.test(msg)) addFinding(findings, rf, 'warning', 'LOCAL_PATH_LEAK', scope, `Local path in describe output: ${msg}`);
      if (SECRET_RE.test(msg)) addFinding(findings, rf, 'error', 'EMBEDDED_SECRET', scope, 'Hardcoded credential in kubectl describe output.');

      const row = finalizeRow(
        idx,
        i + 1,
        type === 'Warning' ? 'hotspot' : 'runtime',
        type.toUpperCase(),
        `${reason} (${podName})`,
        scope,
        `${cnt}x · ${msg.slice(0, 72)}`,
        { Type: type, Reason: reason, Count: String(cnt), Pod: podName, Namespace: ns, Message: msg },
        line,
        rf,
      );
      rows.push(row);
      if (type === 'Warning') {
        hotspots.push({ index: idx, name: `${reason} (${podName})`, scope, selfSize: `${cnt}x`, sharePct: type, risk: row.risk });
      }
      idx += 1;
    }
  }

  if (SECRET_RE.test(text) && !findings.some((f) => f.rule === 'EMBEDDED_SECRET')) {
    addFinding(findings, null, 'error', 'EMBEDDED_SECRET', `${ns}/${podName}`, 'Hardcoded credential detected in kubectl describe Environment section.');
  }

  const metaRow = finalizeRow(
    idx,
    1,
    'runtime',
    'DESCRIBE',
    podName,
    ns,
    `Status: ${status}`,
    { Name: podName, Namespace: ns, Status: status },
    lines.slice(0, 12).join('\n'),
    [],
  );
  rows.push(metaRow);
  runtime.push({ index: idx, badge: 'DESCRIBE', name: podName, scope: ns, value: status });

  return {
    meta: {
      format: 'kubectl describe Output',
      duration: `${podName} (${ns}) · ${status} · ${hotspots.length} warnings`,
      totalRestarts: hotspots.length,
      itemCount: rows.length,
    },
    totalLines: lines.length,
    rows,
    hotspots,
    runtime,
    findings,
    stats: {
      rowCount: rows.length,
      hotspotCount: hotspots.length,
      runtimeCount: runtime.length,
      findingErrors: findings.filter((f) => f.severity === 'error').length,
      findingWarnings: findings.filter((f) => f.severity === 'warning').length,
    },
  };
}

function parseK8sEvents(bufOrText, fileName = '') {
  const text = Buffer.isBuffer(bufOrText) ? bufOrText.toString('utf8') : String(bufOrText || '');
  if (!text.trim()) throw new Error('Kubernetes events or status file is empty.');
  const lower = String(fileName || '').toLowerCase();
  if (lower.endsWith('.kubectl-describe.txt') || (!text.trim().startsWith('{') && !text.trim().startsWith('['))) {
    return parseKubectlDescribe(text);
  }
  let data;
  try {
    data = JSON.parse(text);
  } catch (e) {
    throw new Error(`Invalid JSON in Kubernetes dump: ${e.message}`);
  }
  const kind = String(data.kind || '');
  const items = Array.isArray(data.items) ? data.items : (Array.isArray(data) ? data : [data]);
  if (kind === 'EventList' || kind === 'Event' || (items[0] && (items[0].involvedObject || items[0].reason))) {
    return parseEventsJson(items, text);
  }
  return parsePodsJson(items, kind === 'PodList' || kind === 'Pod' ? 'Kubernetes Pod Status JSON' : 'Kubernetes Status JSON', text);
}

function buildAuditMarkdown(entries) {
  const lines = ['# Kubernetes Events & Pod Status Audit', '', `Files audited: ${entries.length}`, ''];
  for (const e of entries) {
    const p = e.parsed;
    lines.push(`## ${e.fileName}`);
    lines.push(`- Format: ${p.meta.format}`);
    lines.push(`- Summary: ${p.meta.duration}`);
    lines.push(`- Errors: ${p.stats.findingErrors} | Warnings: ${p.stats.findingWarnings}`);
    lines.push('');
    if (p.findings.length) {
      lines.push('| Severity | Rule | Scope | Message |');
      lines.push('| --- | --- | --- | --- |');
      for (const f of p.findings) {
        lines.push(`| ${f.severity.toUpperCase()} | \`${f.rule}\` | ${f.scope} | ${f.message.replace(/\|/g, '/')} |`);
      }
      lines.push('');
    } else {
      lines.push('No findings flagged.', '');
    }
  }
  return lines.join('\n');
}

function buildDiffMarkdown(leftName, left, rightName, right) {
  const lines = [
    '# Kubernetes Status Snapshot Diff',
    '',
    `| Metric | ${leftName} | ${rightName} | Delta |`,
    '| --- | ---: | ---: | ---: |',
    `| Entries | ${left.stats.rowCount} | ${right.stats.rowCount} | ${right.stats.rowCount - left.stats.rowCount} |`,
    `| Failing / Warnings | ${left.stats.hotspotCount} | ${right.stats.hotspotCount} | ${right.stats.hotspotCount - left.stats.hotspotCount} |`,
    `| Errors | ${left.stats.findingErrors} | ${right.stats.findingErrors} | ${right.stats.findingErrors - left.stats.findingErrors} |`,
    `| Warnings | ${left.stats.findingWarnings} | ${right.stats.findingWarnings} | ${right.stats.findingWarnings - left.stats.findingWarnings} |`,
    '',
  ];
  return lines.join('\n');
}

function buildInventoryMarkdown(parsed, fileName) {
  const lines = [
    `# Kubernetes Events & Status Inventory: ${fileName}`,
    '',
    `- Format: ${parsed.meta.format}`,
    `- Summary: ${parsed.meta.duration}`,
    '',
    '| # | Badge | Name | Scope | Value | Status |',
    '| ---: | --- | --- | --- | --- | --- |',
  ];
  for (const r of parsed.rows) {
    lines.push(`| ${r.index + 1} | ${r.badge} | ${r.name.replace(/\|/g, '/')} | ${r.scope.replace(/\|/g, '/')} | ${r.value.replace(/\|/g, '/')} | ${r.security} |`);
  }
  return lines.join('\n');
}

function buildInventoryCsv(parsed) {
  const header = 'index,line,name,scope,kind,badge,value,risk,security';
  const rows = parsed.rows.map((r) => [
    r.index,
    r.line,
    csvCell(r.name),
    csvCell(r.scope),
    csvCell(r.kind),
    csvCell(r.badge),
    csvCell(r.value),
    csvCell(r.risk),
    csvCell(r.security),
  ].join(','));
  return [header, ...rows].join('\n') + '\n';
}

module.exports = {
  parseK8sEvents,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryMarkdown,
  buildInventoryCsv,
};
