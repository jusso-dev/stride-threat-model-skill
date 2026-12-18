---
id: "frameworks/fastapi-django"
category: "framework"
title: "FastAPI & Django (Python Web Frameworks)"
applies_to: ["fastapi", "django", "manage.py", "starlette"]
stride_focus: ["Spoofing", "Tampering", "Repudiation", "Information Disclosure", "Denial of Service", "Elevation of Privilege"]
---

# FastAPI & Django Security Overlay

## Entry Points & Attack Surface

- **FastAPI / Starlette:** Path operations (`@app.get/post`), `APIRouter`, `Depends(...)` dependency graphs, `WebSocket` routes, `UploadFile`, and auto-generated `/docs`, `/redoc`, `/openapi.json`.
- **Django / DRF:** `urlpatterns`, function/class-based views, DRF `ViewSet` / `Serializer`, Django Admin (`/admin/`), middleware stack (`MIDDLEWARE`), templates, and `MEDIA_ROOT` file uploads.

## STRIDE Failure Modes

- **Spoofing:** FastAPI `CORSMiddleware(allow_origins=["*"], allow_credentials=True)` or permissive `allow_origin_regex`; Django `ALLOWED_HOSTS = ["*"]` enabling Host header poisoning (password reset link hijacking); `@csrf_exempt` on session-authenticated Django views; `SESSION_COOKIE_SECURE = False` / `SESSION_COOKIE_HTTPONLY = False`.
- **Tampering:** Django ORM SQL injection via `.extra()`, `RawSQL()`, or `Model.objects.raw(f"...")`; mass assignment in DRF (`fields = "__all__"` without `read_only_fields`) or FastAPI unpacking `**payload.model_dump()` directly into SQLAlchemy models; XSS via `|safe` filter or `mark_safe()` in Django templates.
- **Repudiation:** Missing audit signals/logging on Django Admin mutations, superuser impersonation, or FastAPI privileged endpoints.
- **Information Disclosure:** Django `DEBUG = True` in production (leaks full `settings.py`, env vars, and SQL queries on any 500 error); FastAPI exposing `/docs` / `/openapi.json` publicly on internal admin APIs or returning ORM models without `response_model` filtering (leaking `hashed_password`, internal tokens); DRF `ModelViewSet` returning unfiltered `queryset = Model.objects.all()`.
- **Denial of Service:** Unbounded `UploadFile.read()` in FastAPI (loads entire upload into RAM); synchronous blocking calls inside `async def` FastAPI routes starving the Uvicorn event loop; missing DRF pagination (`PAGE_SIZE`) or throttling (`DEFAULT_THROTTLE_CLASSES`).
- **Elevation of Privilege:** FastAPI route missing `Depends(require_auth)` or `Depends(require_role(...))` on one endpoint in a router; DRF `permission_classes = [AllowAny]` or missing `has_object_permission` (note: DRF does NOT call `has_object_permission` on list/create views or when `get_object()` is bypassed).

## Dangerous Sinks & Grep Patterns

```text
DEBUG\s*=\s*True|ALLOWED_HOSTS\s*=\s*\[['"]\*['"]\]
@csrf_exempt|CsrfViewMiddleware
mark_safe\(|\|safe\b|autoescape\s+off
\.extra\(|RawSQL\(|\.objects\.raw\(
allow_origins\s*=\s*\[['"]\*['"]\]|allow_credentials\s*=\s*True
fields\s*=\s*['"]__all__['"]|AllowAny
\.read\(\)|FileResponse\(|StaticFiles\(
```

- **`DEBUG = True` in Django**: Full secret & environment variable disclosure on unhandled exceptions.
- **FastAPI `response_model` omitted**: Returning SQLAlchemy/ORM entities directly risks leaking sensitive columns.
- **DRF `queryset = Obj.objects.all()` without `get_queryset()` scoping**: Classic horizontal privilege escalation (BOLA/IDOR).

## Expected Secure Patterns

- **FastAPI:** Attach auth dependencies at the `APIRouter(dependencies=[Depends(get_current_user)])` level (fail-closed), enforce explicit Pydantic `response_model` DTOs, stream uploads with byte limits, and use `def` (threadpool) for sync DB/CPU work.
- **Django:** Enforce `DEBUG = False`, explicit `ALLOWED_HOSTS`, `SECURE_SSL_REDIRECT = True`, `SESSION_COOKIE_SECURE = True`, `CSRF_COOKIE_SECURE = True`, and `SECURE_HSTS_SECONDS`.
- **DRF:** Set `DEFAULT_PERMISSION_CLASSES = ['rest_framework.permissions.IsAuthenticated']`, scope every `get_queryset()` by `request.user` / tenant, explicitly list serializer `fields`, and configure `DEFAULT_THROTTLE_CLASSES` and pagination.

## Verification Checks

- [ ] Django production settings enforce `DEBUG = False`, explicit `ALLOWED_HOSTS`, and secure session/CSRF cookies.
- [ ] Every `@csrf_exempt` view is strictly token-authenticated (not cookie-session) or a signed webhook receiver.
- [ ] Every FastAPI router/endpoint enforces auth/role dependencies and declares an explicit `response_model` excluding secrets.
- [ ] Every DRF `ViewSet` scopes `get_queryset()` to the authenticated user/tenant and avoids `fields = "__all__"` on write serializers.
- [ ] Zero `.extra()`, `RawSQL`, or f-string `.raw()` calls with user-controlled input.
