import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { execFileSync } from 'node:child_process';
import { validateThreatModel } from '../skills/threat-model/scripts/validate-threat-model.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');
const TARGET_FIXTURE = path.join(__dirname, 'fixtures', 'nextjs-ai-saas');
const SAMPLE_DIR = path.join(__dirname, 'fixtures', 'sample-threat-models');

test('validateThreatModel passes valid threat model with matching companion JSON', () => {
  const result = validateThreatModel(
    path.join(SAMPLE_DIR, 'valid-threat-model.md'),
    TARGET_FIXTURE,
    { jsonPath: path.join(SAMPLE_DIR, 'valid-threat-model.json') }
  );

  assert.equal(result.ok, true, JSON.stringify(result.checks.filter((c) => c.status === 'FAIL'), null, 2));
  assert.equal(result.failCount, 0);
  assert.ok(result.checks.some((c) => c.rule === 'repo-path-exists' && c.status === 'PASS'));
  assert.ok(result.checks.some((c) => c.rule === 'mermaid-dfd-valid' && c.status === 'PASS'));
  assert.ok(result.checks.some((c) => c.rule === 'json-sync' && c.status === 'PASS'));
});

test('validateThreatModel catches missing sections, invalid Mermaid, missing STRIDE, and incomplete threats', () => {
  const result = validateThreatModel(
    path.join(SAMPLE_DIR, 'invalid-missing-sections.md'),
    TARGET_FIXTURE
  );

  assert.equal(result.ok, false);
  const failedRules = new Set(result.checks.filter((c) => c.status === 'FAIL').map((c) => c.rule));
  assert.ok(failedRules.has('required-section'));
  assert.ok(failedRules.has('mermaid-dfd-syntax'));
  assert.ok(failedRules.has('stride-coverage'));
  assert.ok(failedRules.has('stride-na-rationale'));
  assert.ok(failedRules.has('threat-field-boundary'));
  assert.ok(failedRules.has('threat-field-likelihood'));
  assert.ok(failedRules.has('threat-field-impact'));
  assert.ok(failedRules.has('threat-field-status'));
  assert.ok(failedRules.has('threat-field-evidence'));
  assert.ok(failedRules.has('threat-field-mitigation'));
});

test('validateThreatModel fails on hallucinated repo paths and duplicate Threat IDs', () => {
  const result = validateThreatModel(
    path.join(SAMPLE_DIR, 'invalid-bad-paths.md'),
    TARGET_FIXTURE
  );

  assert.equal(result.ok, false);
  const fails = result.checks.filter((c) => c.status === 'FAIL');
  assert.ok(
    fails.some((c) => c.rule === 'repo-path-exists' && c.message.includes('src/app/api/nonexistent/route.ts')),
    'Expected missing path failure'
  );
  assert.ok(
    fails.some((c) => c.rule === 'threat-id-unique' && c.message.includes('TM-001')),
    'Expected duplicate Threat ID failure'
  );
});

test('validate-threat-model.mjs CLI exits 0 on valid threat model and outputs JSON when requested', () => {
  const scriptPath = path.join(REPO_ROOT, 'skills', 'threat-model', 'scripts', 'validate-threat-model.mjs');
  const stdout = execFileSync(
    process.execPath,
    [
      scriptPath,
      path.join(SAMPLE_DIR, 'valid-threat-model.md'),
      TARGET_FIXTURE,
      '--json',
      path.join(SAMPLE_DIR, 'valid-threat-model.json'),
      '--format',
      'json',
    ],
    { encoding: 'utf8' }
  );
  const parsed = JSON.parse(stdout);
  assert.equal(parsed.ok, true);
  assert.equal(parsed.failCount, 0);
});
