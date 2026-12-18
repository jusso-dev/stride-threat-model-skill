import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { execFileSync } from 'node:child_process';
import { detectStack, OVERLAY_CATALOG } from '../skills/threat-model/scripts/detect-stack.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');
const FIXTURES_DIR = path.join(__dirname, 'fixtures');

test('detectStack identifies Next.js + AI + Multi-Tenant SaaS + Docker + CI fixture', () => {
  const result = detectStack(path.join(FIXTURES_DIR, 'nextjs-ai-saas'));

  assert.ok(result.detected.languages.includes('typescript'));
  assert.ok(result.detected.frameworks.includes('nextjs'));
  assert.ok(result.detected.frameworks.includes('kubernetes-docker'));
  assert.ok(result.detected.domains.includes('auth-oidc-jwt'));
  assert.ok(result.detected.domains.includes('multi-tenant-saas'));
  assert.ok(result.detected.domains.includes('ai-llm-mcp'));
  assert.ok(result.detected.domains.includes('cicd-supply-chain'));
  assert.ok(result.detected.domains.includes('api-rest-graphql'));
  assert.ok(result.detected.datastores.includes('prisma'));
  assert.ok(result.detected.datastores.includes('postgresql'));

  assert.ok(result.overlays.includes('overlays/languages/typescript.md'));
  assert.ok(result.overlays.includes('overlays/frameworks/nextjs.md'));
  assert.ok(result.overlays.includes('overlays/frameworks/kubernetes-docker.md'));
  assert.ok(result.overlays.includes('overlays/domains/ai-llm-mcp.md'));
  assert.ok(result.overlays.includes('overlays/domains/multi-tenant-saas.md'));
  assert.equal(result.overlays.length, result.overlayPaths.length);
  assert.ok(result.evidence['frameworks/nextjs']?.includes('package.json'));
});

test('detectStack identifies polyglot backend languages, frameworks, and JSONC wrangler config', () => {
  const result = detectStack(path.join(FIXTURES_DIR, 'polyglot-backend'));

  for (const lang of ['rust', 'go', 'python', 'csharp', 'java']) {
    assert.ok(result.detected.languages.includes(lang), `Expected language ${lang}`);
  }
  for (const fw of ['fastapi', 'aspnet-core', 'spring-boot', 'cloudflare-workers', 'aws-serverless', 'kubernetes-docker']) {
    assert.ok(result.detected.frameworks.includes(fw), `Expected framework ${fw}`);
  }
  assert.ok(result.detected.datastores.includes('cloudflare-d1'));
  assert.ok(result.detected.datastores.includes('cloudflare-kv'));
  assert.ok(result.overlays.includes('overlays/languages/rust.md'));
  assert.ok(result.overlays.includes('overlays/languages/go.md'));
  assert.ok(result.overlays.includes('overlays/languages/python.md'));
  assert.ok(result.overlays.includes('overlays/languages/csharp.md'));
  assert.ok(result.overlays.includes('overlays/languages/java.md'));
  assert.ok(result.overlays.includes('overlays/frameworks/cloudflare-workers.md'));
  assert.ok(result.overlays.includes('overlays/frameworks/spring-boot.md'));
  assert.ok(result.overlays.includes('overlays/frameworks/aspnet-core.md'));
  assert.ok(result.overlays.includes('overlays/frameworks/fastapi-django.md'));
  assert.ok(result.overlays.includes('overlays/frameworks/aws-serverless.md'));
});

test('detectStack ignores test fixtures when run on this skills repository itself', () => {
  const result = detectStack(REPO_ROOT);

  assert.ok(result.detected.languages.includes('javascript'));
  assert.ok(result.detected.domains.includes('cicd-supply-chain'));
  assert.ok(!result.detected.languages.includes('rust'), 'Should not detect fixture Rust files');
  assert.ok(!result.detected.languages.includes('java'), 'Should not detect fixture Java files');
  assert.ok(!result.detected.frameworks.includes('nextjs'), 'Should not detect fixture Next.js files');
});

test('detect-stack.mjs CLI outputs valid JSON with expected catalog overlays', () => {
  const scriptPath = path.join(REPO_ROOT, 'skills', 'threat-model', 'scripts', 'detect-stack.mjs');
  const stdout = execFileSync(process.execPath, [scriptPath, path.join(FIXTURES_DIR, 'nextjs-ai-saas')], {
    encoding: 'utf8',
  });
  const parsed = JSON.parse(stdout);
  assert.ok(Array.isArray(parsed.overlays));
  assert.ok(parsed.overlays.length > 0);
  const allCatalog = new Set([
    ...OVERLAY_CATALOG.languages,
    ...OVERLAY_CATALOG.frameworks,
    ...OVERLAY_CATALOG.domains,
  ]);
  for (const overlay of parsed.overlays) {
    assert.ok(allCatalog.has(overlay), `Returned unknown overlay ${overlay}`);
  }
});

test('detectStack throws cleanly on non-existent path', () => {
  assert.throws(() => detectStack(path.join(FIXTURES_DIR, 'does-not-exist')), /does not exist/i);
});
