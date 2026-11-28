'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {
  parseK8sEvents,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryMarkdown,
  buildInventoryCsv,
} = require('../src/k8sevents');
const { K8sEventsViewModel } = require('../src/view');
const { editorHtml, csp } = require('../src/html');

const SAMPLE_DIR = path.join(__dirname, '..', 'samples');

test('parses .pod-status.json with CrashLoopBackOff, OOMKilled, ImagePullBackOff, root, missing limits, latest tag, local path and secret findings', () => {
  const buf = fs.readFileSync(path.join(SAMPLE_DIR, 'checkout.pod-status.json'));
  const parsed = parseK8sEvents(buf, 'checkout.pod-status.json');
  assert.equal(parsed.meta.format, 'Kubernetes Pod Status JSON');
  assert.equal(parsed.hotspots.length, 2);
  assert.ok(parsed.findings.some((f) => f.rule === 'CRASH_LOOP_BACKOFF' && f.severity === 'error'));
  assert.ok(parsed.findings.some((f) => f.rule === 'OOM_KILLED' && f.severity === 'error'));
  assert.ok(parsed.findings.some((f) => f.rule === 'IMAGE_PULL_BACKOFF' && f.severity === 'error'));
  assert.ok(parsed.findings.some((f) => f.rule === 'PRIVILEGED_OR_ROOT_CONTAINER' && f.severity === 'error'));
  assert.ok(parsed.findings.some((f) => f.rule === 'MISSING_RESOURCE_LIMITS' && f.severity === 'warning'));
  assert.ok(parsed.findings.some((f) => f.rule === 'MUTABLE_LATEST_IMAGE' && f.severity === 'warning'));
  assert.ok(parsed.findings.some((f) => f.rule === 'LOCAL_PATH_LEAK' && f.severity === 'warning'));
  assert.ok(parsed.findings.some((f) => f.rule === 'EMBEDDED_SECRET' && f.severity === 'error'));
});

test('parses .k8s-events.json with BackOff and FailedScheduling findings', () => {
  const buf = fs.readFileSync(path.join(SAMPLE_DIR, 'cluster.k8s-events.json'));
  const parsed = parseK8sEvents(buf, 'cluster.k8s-events.json');
  assert.equal(parsed.meta.format, 'Kubernetes Events JSON');
  assert.equal(parsed.hotspots.length, 2);
  assert.ok(parsed.findings.some((f) => f.rule === 'CRASH_LOOP_BACKOFF' && f.severity === 'error'));
  assert.ok(parsed.findings.some((f) => f.rule === 'SCHEDULING_OR_VOLUME_FAILURE' && f.severity === 'error'));
});

test('parses .kubectl-describe.txt with BackOff warning event', () => {
  const buf = fs.readFileSync(path.join(SAMPLE_DIR, 'worker.kubectl-describe.txt'));
  const parsed = parseK8sEvents(buf, 'worker.kubectl-describe.txt');
  assert.equal(parsed.meta.format, 'kubectl describe Output');
  assert.equal(parsed.hotspots.length, 1);
  assert.ok(parsed.findings.some((f) => f.rule === 'CRASH_LOOP_BACKOFF' && f.severity === 'error'));
});

test('view model filters by text, kind and findings and returns detail', () => {
  const buf = fs.readFileSync(path.join(SAMPLE_DIR, 'checkout.pod-status.json'));
  const parsed = parseK8sEvents(buf, 'checkout.pod-status.json');
  const vm = new K8sEventsViewModel(parsed, 'checkout.pod-status.json', buf.length);
  assert.equal(vm.count(), parsed.rows.length);
  assert.ok(vm.setFilter({ kind: 'findings' }) >= 2);
  assert.ok(vm.setFilter({ text: 'checkout' }) >= 1);
  const d = vm.detail(parsed.rows[0].index);
  assert.ok(d && d.attrs && d.raw);
});

test('builds audit, diff and CSV/Markdown inventories', () => {
  const a = parseK8sEvents(fs.readFileSync(path.join(SAMPLE_DIR, 'checkout.pod-status.json')), 'checkout.pod-status.json');
  const b = parseK8sEvents(fs.readFileSync(path.join(SAMPLE_DIR, 'cluster.k8s-events.json')), 'cluster.k8s-events.json');
  const audit = buildAuditMarkdown([{ fileName: 'checkout.pod-status.json', parsed: a }]);
  const diff = buildDiffMarkdown('checkout.pod-status.json', a, 'cluster.k8s-events.json', b);
  const invMd = buildInventoryMarkdown(a, 'checkout.pod-status.json');
  const invCsv = buildInventoryCsv(a);
  assert.ok(audit.includes('# Kubernetes Events & Pod Status Audit'));
  assert.ok(diff.includes('# Kubernetes Status Snapshot Diff'));
  assert.ok(invMd.includes('checkout-api'));
  assert.ok(invCsv.startsWith('index,line,name,scope,kind,badge,value,risk,security'));
});

test('editorHtml enforces strict CSP with nonce', () => {
  const html = editorHtml({ cspSource: 'vscode-webview://x', script: 's.js', styleUri: 's.css', title: 'checkout.pod-status.json', nonce: 'abc123' });
  assert.ok(html.includes(csp('vscode-webview://x', 'abc123')));
  assert.ok(html.includes('nonce="abc123"'));
});
