---
id: "domains/cicd-supply-chain"
category: "domain"
title: "CI/CD Pipelines & Software Supply Chain (STRIDE+)"
applies_to: [".github/workflows/*.yml", ".gitlab-ci.yml", "Jenkinsfile", "package-lock.json", "pnpm-lock.yaml", "Cargo.lock"]
stride_focus: ["Spoofing", "Tampering", "Repudiation", "Information Disclosure", "Elevation of Privilege"]
---

# CI/CD & Software Supply Chain Overlay (STRIDE+)

## Entry Points & Attack Surface

- Workflow triggers: `pull_request_target`, `workflow_run`, `issue_comment`, `issues`, `discussion`, `workflow_dispatch`, and fork pull requests.
- Untrusted GitHub context expressions (`github.event.issue.title`, `github.event.pull_request.title/body/head.ref`, `github.head_ref`, `github.event.comment.body`).
- Third-party Actions (`uses: owner/repo@ref`), self-hosted runners, build caches, container registries, package lockfiles, and install lifecycle scripts (`postinstall`, `setup.py`, `build.rs`).

## STRIDE Failure Modes

- **Spoofing:** Unverified release artifacts lacking provenance/SLSA attestations or signed tags; overly broad OIDC trust policies on cloud roles (e.g., AWS IAM `sub: repo:org/repo:*` allowing any branch/PR rather than restricting to `ref:refs/heads/main` or a protected `environment`).
- **Tampering:**
  - **`pull_request_target` + untrusted checkout ("pwn request")**: checking out `github.event.pull_request.head.sha` or `head.ref` inside a `pull_request_target` workflow runs attacker-controlled code (`npm install`, `pytest`, `Makefile`, `build.rs`) with write `GITHUB_TOKEN` and repository secrets!
  - **Workflow script injection**: interpolating `${{ github.event.pull_request.title }}` or `${{ github.head_ref }}` directly inside `run:` shell commands enables arbitrary command execution on the runner.
  - **Mutable third-party actions**: referencing `uses: some-org/action@v2` or `@main` instead of a full 40-char commit SHA lets a compromised upstream action hijack the pipeline and steal secrets.
  - **Cache poisoning**: PRs writing to shared GitHub Actions caches read by release/deploy workflows.
- **Repudiation:** Unsigned commits/releases, mutable deployment tags, or missing deployment protection rules / approval audit trails on production environments.
- **Information Disclosure:** Printing secrets in workflow logs, passing `${{ toJSON(secrets) }}` to untrusted steps, uploading `.env` or secret files via `actions/upload-artifact`, or running fork PRs on self-hosted runners with access to internal networks/IMDS.
- **Elevation of Privilege:** Default or top-level `permissions: write-all` on `GITHUB_TOKEN`; unapproved fork PRs executing on persistent self-hosted runners (leaving backdoors for subsequent main-branch builds); `npm install` instead of `npm ci` silently mutating dependency resolution.

## Dangerous Sinks & Grep Patterns

```text
pull_request_target|workflow_run
\$\{\{\s*github\.event\.(issue|pull_request|comment|review|commits|head_commit|discussion)
\$\{\{\s*github\.head_ref
permissions:\s*write-all|contents:\s*write|id-token:\s*write
uses:\s*[^@\s]+@(main|master|v\d+(?:\.\d+)*)\b
runs-on:\s*.*self-hosted
toJSON\(secrets\)|--ignore-scripts
```

- **`pull_request_target` + `actions/checkout` with `ref: ${{ github.event.pull_request.head.* }}`**: Critical RCE + secret exfiltration from fork PRs.
- **`run: echo "${{ github.event.pull_request.title }}"`**: Direct shell injection via PR title (`$(curl attacker.com)`).
- **Self-hosted runners on public repos**: Any internet user opening a PR can run arbitrary code inside your private network.

## Expected Secure Patterns

- Declare explicit least-privilege `permissions: { contents: read }` at workflow top level and grant narrower write permissions only to the specific job that needs them.
- Never check out untrusted PR head code inside `pull_request_target` (or never run build/test/install scripts on it); pass untrusted `${{ github.event.* }}` values via `env:` variables and double-quote `"$VAR"` in shell.
- Pin all third-party actions to full 40-character commit SHAs (`uses: actions/checkout@<40-hex-sha> # v4.x.x`) and use frozen lockfile installs (`npm ci`, `pnpm install --frozen-lockfile`, `uv sync --frozen`, `cargo build --locked`).
- Restrict cloud OIDC federated roles (`id-token: write`) to specific protected branches/environments (`environment: production`), never wildcard `*`, and never attach public repos to persistent self-hosted runners.

## Verification Checks

- [ ] Every workflow declares minimal `permissions:` (default `contents: read`); no `write-all`.
- [ ] No `pull_request_target` or `workflow_run` workflow checks out and executes untrusted PR code with secrets/write tokens.
- [ ] Zero `${{ github.event.* }}` or `${{ github.head_ref }}` expressions are interpolated directly inside `run:` blocks.
- [ ] Third-party actions are pinned to full commit SHAs (or risk is explicitly documented) and dependency installs use frozen lockfiles.
- [ ] Deployment jobs use protected environments with OIDC scoped to exact repo + branch/environment (mark external cloud IAM trust policy `UNCLEAR` if outside repo).
