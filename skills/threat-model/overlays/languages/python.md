---
id: "languages/python"
category: "language"
title: "Python (CPython / Asyncio / Web & ML Backends)"
applies_to: ["pyproject.toml", "requirements.txt", "Pipfile", "setup.py", "*.py"]
stride_focus: ["Spoofing", "Tampering", "Information Disclosure", "Denial of Service", "Elevation of Privilege"]
---

# Python Security Overlay

## Entry Points & Attack Surface

- HTTP request bodies, query params, multipart uploads, background task payloads (Celery/RQ/Dramatiq), CLI arguments, and ML model/checkpoint files.
- Dynamic serialization formats (`pickle`, `yaml.load`, `shelve`, `marshal`, `torch.load`) and Jinja2/format-string rendering.
- Subprocess execution, XML/archive parsing (`zipfile`, `tarfile`), and filesystem path manipulation.

## STRIDE Failure Modes

- **Spoofing:** Using `==` instead of `hmac.compare_digest` for signatures/tokens; generating session tokens or reset codes with `random` instead of `secrets`.
- **Tampering:** Arbitrary code execution via `pickle.loads`, `yaml.load` without `SafeLoader`, `eval`/`exec`, or unsafe `torch.load(..., weights_only=False)`; SQL injection via f-strings/`%`-formatting in `cursor.execute`; Server-Side Template Injection (SSTI) via `jinja2.Template(user_str).render()` or `str.format` attribute traversal.
- **Repudiation:** Relying on `assert` for authorization/validation checks (stripped completely when Python runs with `-O`), leaving neither enforcement nor audit trail.
- **Information Disclosure:** Returning Python tracebacks (`DEBUG=True`), leaking environment variables via format string injection (`{0.__class__.__init__.__globals__}`), or SSRF via `requests`/`httpx`/`urllib` following redirects to internal hosts.
- **Denial of Service:** XML entity expansion (XXE/billion laughs) in stdlib `xml.etree.ElementTree`/`minidom`; Zip Slip or decompression bombs via `tarfile.extractall`/`zipfile.extractall`; ReDoS in stdlib `re` on untrusted strings; blocking asyncio event loops with synchronous I/O.
- **Elevation of Privilege:** OS command injection via `subprocess.*(..., shell=True)` or `os.system`; `os.path.join(base, user_path)` discarding `base` whenever `user_path` starts with `/`.

## Dangerous Sinks & Grep Patterns

```text
pickle\.loads?|cPickle|shelve\.open|marshal\.loads|dill\.loads
yaml\.(load|unsafe_load)\(
subprocess\.(run|Popen|call|check_output).*shell\s*=\s*True|os\.system\(|os\.popen\(
eval\(|exec\(|__import__\(
cursor\.execute\(\s*f["']|\.raw\(\s*f["']|text\(\s*f["']
jinja2\.Template\(|autoescape\s*=\s*False|mark_safe\(
verify\s*=\s*False|ssl\._create_unverified_context
tarfile\.open|extractall\(|torch\.load\(
```

- **`os.path.join(base, user_input)`**: If `user_input` is `/etc/passwd`, `os.path.join` ignores `base` entirely.
- **`assert user.is_admin`**: Disabled under `python -O` / `PYTHONOPTIMIZE=1`.
- **`yaml.load(data)` / `pickle.loads(data)`**: Direct RCE when fed untrusted bytes (including Redis/Celery messages).

## Expected Secure Patterns

- Use `json` or Pydantic/dataclasses for serialization; use `yaml.safe_load`; pass `weights_only=True` or use `safetensors` for ML weights.
- Use `secrets.token_urlsafe` / `secrets.compare_digest` / `hmac.compare_digest` for all security-sensitive tokens and checks.
- Pass parameterized tuples/dicts to DB drivers (`cursor.execute("SELECT ... WHERE id = %s", (uid,))`) or SQLAlchemy `bindparam`.
- Use `subprocess.run(["cmd", arg], shell=False, check=True)` with validated arguments; never interpolate into shell strings.
- Validate paths using `Path(base).resolve()` and `target.resolve().is_relative_to(base_resolved)`.
- Use `defusedxml` for untrusted XML and `tarfile.extractall(..., filter="data")` (Python 3.12+) with size limits.

## Verification Checks

- [ ] No `pickle`, `marshal`, `shelve`, `yaml.load` (unsafe), `eval`, or `exec` reachable from network, queue, or file uploads.
- [ ] No `assert` statements used for authentication, authorization, or input validation.
- [ ] All `subprocess` invocations set `shell=False` and avoid user-controlled executable/flag injection.
- [ ] All outbound HTTP calls (`requests`, `httpx`, `aiohttp`) enforce TLS verification (`verify=True`), timeouts, and SSRF controls on user URLs.
- [ ] Archive extraction enforces path containment (`filter="data"`) and uncompressed size caps.
