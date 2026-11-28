# Changelog

## 0.1.0 - 2026-11-28

- Initial release of Kubernetes Events & Pod Viewer (`zovo.zovo-k8s-events-status-viewer`).
- Offline parser and table viewer for `.k8s-events.json`, `.pod-status.json`, `.k8s-status.json` and `.kubectl-describe.txt` files.
- Flags `CrashLoopBackOff`, `OOMKilled`, `ImagePullBackOff`, `FailedScheduling`/`Unhealthy` warnings, root/privileged containers, missing resource limits, `:latest` tags, local path leaks and hardcoded secrets.
- Pro tools (1 free try each): Markdown incident audit, two-snapshot regression diff, and local Markdown + CSV inventory export.
