# Kubernetes Events & Pod Viewer for VS Code

Inspect `kubectl get events -o json` dumps, `kubectl get pods -o json` pod status snapshots, workload status JSON and `kubectl describe` text outputs locally with zero network calls. Runs 100% offline in Cursor, Windsurf, VSCodium, Trae, and VS Code.

Kubernetes event streams, pod status JSON dumps and `kubectl describe` transcripts show why workloads enter `CrashLoopBackOff`, `OOMKilled` or `ImagePullBackOff`, which containers run as root or lack memory limits, and whether credentials leaked into pod `env` or event messages. This extension parses all four formats statically in plain JavaScript without connecting to a cluster or running `kubectl`.

![Kubernetes Events & Pod Viewer showing CrashLoopBackOff, OOMKilled containers, restarts, metadata and findings](https://github.com/theluckystrike/zovo-k8s-events-status-viewer/raw/HEAD/images/screenshot.png)

## What it opens

- Kubernetes EventList and Event JSON dumps (`*.k8s-events.json`).
- Kubernetes PodList and Pod status JSON snapshots (`*.pod-status.json`).
- Kubernetes Deployment, StatefulSet and Node status JSON dumps (`*.k8s-status.json`).
- `kubectl describe pod/node/deployment` text transcripts (`*.kubectl-describe.txt`).

## The free part

- Summary bar shows dump dialect, failing pods or warning events, restart totals, cluster metadata and findings.
- Main table lists every parsed container, event or workload item with namespace, reason, restarts or count and status.
- Failing & Warnings view isolates `CrashLoopBackOff`, `OOMKilled`, `ImagePullBackOff`, `FailedScheduling` and high-restart containers.
- Cluster Meta view shows namespace, node, phase, QOS class, service account and event counts.
- Findings view flags `CrashLoopBackOff`, `OOMKilled` (exit 137), `ImagePullBackOff`, `FailedScheduling` / `Unhealthy` warnings, privileged or root containers, missing resource limits, `:latest` mutable images, local path leaks and hardcoded secrets in `env` or messages.

## The Pro tools, with 1 free try

Pro adds the audit, diff and export steps. Generate a Markdown Kubernetes incident and security audit for one file or a folder, compare two status snapshots in Markdown to catch new restarts and warning spikes, or export Markdown and CSV event, container and finding inventories locally. Your first try of each Pro tool is free. Zovo Pro is USD 19 once, and the team licence is USD 59.

## Why not plain text

Raw `kubectl get pods -o json` dumps and `kubectl get events -o json` bundles run to thousands of lines of nested `status.containerStatuses` and `managedFields` blocks that bury `OOMKilled` exits and `FailedScheduling` warnings. Opening them in a local table viewer surfaces failing pods, restart counts and secret leaks right away inside your editor.

## More tools by Zovo

See full docs and install options at [vscode.zovo.one/extensions/zovo-k8s-events-status-viewer/](https://vscode.zovo.one/extensions/zovo-k8s-events-status-viewer/), browse Open VSX builds at [vscode.zovo.one/open-vsx/](https://vscode.zovo.one/open-vsx/), check team licensing at [vscode.zovo.one/enterprise/](https://vscode.zovo.one/enterprise/), or view [Zovo Pro](https://vscode.zovo.one/pro/).

## Related Offline Zovo Tools

- [Kubernetes Manifest Viewer](https://open-vsx.org/extension/zovo/zovo-k8s-manifest-viewer)
- [Kubernetes RBAC Viewer](https://open-vsx.org/extension/zovo/zovo-k8s-rbac-viewer)
- [Helm Chart Viewer](https://open-vsx.org/extension/zovo/zovo-helm-chart-viewer)
