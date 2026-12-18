---
id: "frameworks/kubernetes-docker"
category: "framework"
title: "Kubernetes, Helm & Docker Container Runtime"
applies_to: ["Dockerfile", "docker-compose.yml", "Chart.yaml", "k8s/*.yaml", "kubernetes"]
stride_focus: ["Spoofing", "Tampering", "Information Disclosure", "Denial of Service", "Elevation of Privilege"]
---

# Kubernetes & Docker Security Overlay

## Entry Points & Attack Surface

- Container build & runtime definitions (`Dockerfile`, `docker-compose.yml`, multi-stage builds, base images, `ENTRYPOINT`/`CMD`).
- Kubernetes workload & cluster manifests (`Deployment`, `StatefulSet`, `CronJob`, `Ingress`, `Service`, `ConfigMap`, `Secret`, `ServiceAccount`, `Role`/`ClusterRole`, `NetworkPolicy`, Helm charts).
- Pod-to-pod internal network, mounted volumes (`hostPath`, projected service-account tokens), and cloud metadata endpoints (`169.254.169.254`).

## STRIDE Failure Modes

- **Spoofing:** Auto-mounted default `ServiceAccount` tokens (`automountServiceAccountToken` not set to `false`) usable by a compromised pod to impersonate the workload against the Kubernetes API; missing mTLS or `NetworkPolicy` allowing lateral pod-to-pod spoofing.
- **Tampering:** Unpinned base images (`FROM node:latest` without `@sha256:...` digest) enabling upstream tag hijacking; writable container root filesystem (`readOnlyRootFilesystem: false`) allowing runtime binary/script tampering; `curl ... | sh` during `docker build`.
- **Repudiation:** Ephemeral container stdout without centralized log shipping or immutable cluster audit logging (`UNCLEAR` if configured outside repo).
- **Information Disclosure:** Secrets baked into `Dockerfile` `ENV`/`ARG` layers or committed in plaintext Kubernetes `Secret` / `ConfigMap` manifests (remember `Secret` base64 is encoding, not encryption); SSRF from pods reaching cloud IMDS (`169.254.169.254`) when IMDSv2 hop-limit or `NetworkPolicy` egress block is absent.
- **Denial of Service:** Missing CPU/memory `resources.limits` and `requests` allowing a single pod to trigger node OOM kills (noisy neighbor); missing `livenessProbe`/`readinessProbe` or Pod Disruption Budgets.
- **Elevation of Privilege:** Running containers as `root` (missing `USER` in `Dockerfile` or `runAsNonRoot: true`); `privileged: true`, `allowPrivilegeEscalation: true`, `hostNetwork: true`, `hostPID: true`, `hostPath` mounts (especially `/var/run/docker.sock` -> instant host root!); overly broad RBAC (`ClusterRole` with `secrets`, `pods/exec`, or wildcard `*` verbs/resources).

## Dangerous Sinks & Grep Patterns

```text
privileged:\s*true|allowPrivilegeEscalation:\s*true
hostNetwork:\s*true|hostPID:\s*true|hostIPC:\s*true|hostPath:
docker\.sock|SYS_ADMIN|NET_ADMIN|ALL
FROM\s+\S+:latest\b|curl\s+.*\|\s*(ba)?sh
runAsUser:\s*0|automountServiceAccountToken:\s*true
ClusterRole|cluster-admin|verbs:.*\*|resources:.*secrets
```

- **`/var/run/docker.sock` mount or `privileged: true`**: Immediate container-to-host root escape.
- **`Dockerfile` without `USER` instruction**: Process runs as UID 0 (`root`) inside the container by default.
- **`ARG SECRET=...` in `Dockerfile`**: Persists in image layer history (`docker history`) even if unset later.

## Expected Secure Patterns

- Use minimal/distroless base images pinned by `@sha256:` digest, multi-stage builds, and a non-root `USER` in every `Dockerfile`.
- Set hardened `securityContext` on every Pod/Container: `runAsNonRoot: true`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities: { drop: ["ALL"] }`, and `seccompProfile: { type: RuntimeDefault }`.
- Set `automountServiceAccountToken: false` unless the pod explicitly talks to the Kubernetes API, and bind minimal namespace-scoped `Role`s.
- Define CPU/memory `requests` and `limits`, default-deny ingress/egress `NetworkPolicy` (blocking `169.254.169.254/32`), and inject secrets via External Secrets Operator / CSI driver / KMS rather than git-committed manifests.

## Verification Checks

- [ ] Every `Dockerfile` uses multi-stage builds where appropriate, runs as non-root (`USER`), and avoids baking secrets into `ENV`/`ARG`.
- [ ] Every Kubernetes workload sets `runAsNonRoot: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`, and avoids `privileged`, `hostNetwork`, `hostPID`, and `hostPath`.
- [ ] `automountServiceAccountToken: false` is set on workloads that do not call the Kubernetes API, and RBAC avoids wildcards or `cluster-admin`.
- [ ] Every container defines `resources.requests` and `resources.limits`.
- [ ] `NetworkPolicy` restricts ingress/egress (or mark `UNCLEAR` if cluster network policies live in an external infra repo).
