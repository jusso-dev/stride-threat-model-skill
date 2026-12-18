import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { validateRepo, parseFrontmatter } from '../skills/threat-model/scripts/validate-repo.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');

test('parseFrontmatter parses scalar values and inline/block arrays', () => {
  const sample = `---
id: "languages/typescript"
category: language
applies_to: ["package.json", "tsconfig.json"]
stride_focus:
  - Spoofing
  - Tampering
---

# Body
`;
  const parsed = parseFrontmatter(sample);
  assert.equal(parsed.ok, true);
  assert.equal(parsed.data.id, 'languages/typescript');
  assert.equal(parsed.data.category, 'language');
  assert.deepEqual(parsed.data.applies_to, ['package.json', 'tsconfig.json']);
  assert.deepEqual(parsed.data.stride_focus, ['Spoofing', 'Tampering']);
});

test('validateRepo passes cleanly on this repository', () => {
  const result = validateRepo(REPO_ROOT);
  const fails = result.checks.filter((c) => c.status === 'FAIL');
  assert.equal(result.ok, true, `Unexpected FAIL checks:\n${JSON.stringify(fails, null, 2)}`);
  assert.equal(result.failCount, 0);
  assert.ok(result.checks.some((c) => c.rule === 'zero-deps' && c.status === 'PASS'));
  assert.ok(result.checks.some((c) => c.rule === 'internal-links' && c.status === 'PASS'));
});

test('validateRepo fails when an overlay is missing required sections or frontmatter', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tm-repo-lint-'));
  try {
    fs.mkdirSync(path.join(tmpDir, 'skills', 'threat-model', 'overlays', 'languages'), { recursive: true });
    fs.writeFileSync(
      path.join(tmpDir, 'skills', 'threat-model', 'SKILL.md'),
      '---\nname: wrong-name\n---\n# Body\n'
    );
    fs.writeFileSync(
      path.join(tmpDir, 'skills', 'threat-model', 'overlays', 'languages', 'typescript.md'),
      '---\nid: "languages/typescript"\ncategory: "language"\ntitle: "Broken"\napplies_to: ["ts"]\nstride_focus: ["Spoofing"]\n---\n\n## Entry Points & Attack Surface\nShort.\n'
    );

    const result = validateRepo(tmpDir);
    assert.equal(result.ok, false);
    const failedRules = new Set(result.checks.filter((c) => c.status === 'FAIL').map((c) => c.rule));
    assert.ok(failedRules.has('skill-frontmatter'));
    assert.ok(failedRules.has('skill-name'));
    assert.ok(failedRules.has('overlay-schema'));
    assert.ok(failedRules.has('catalog-missing-file'));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
