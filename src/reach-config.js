'use strict';
module.exports = {
  prefix: 'zovoK8sEvents',
  triesKey: 'zovoK8sEvents.proTrial',
  slot: '#protools',
  tools: [
    { id: 'auditK8sEvents', title: 'Audit Kubernetes events or pod status', command: 'zovoK8sEvents.auditK8sEvents' },
    { id: 'diffK8sEvents', title: 'Compare two Kubernetes status snapshots', command: 'zovoK8sEvents.diffK8sEvents' },
    { id: 'exportK8sEventsInventory', title: 'Export Kubernetes events inventory', command: 'zovoK8sEvents.exportK8sEventsInventory' },
  ],
};
