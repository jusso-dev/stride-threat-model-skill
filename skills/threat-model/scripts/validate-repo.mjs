#!/usr/bin/env node
/**
 * CI linter for the STRIDE Threat Model Agent Skills repository.
 * Zero external dependencies (Node 20+ ESM built-ins only).
 *
 * Usage:
 *   node skills/threat-model/scripts/validate-repo.mjs [repo-root] [--format json]
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { OVERLAY_CATALOG } from './detect-stack.mjs';

const __filename = fileURLToPath(import.meta.url);

const SKILL_REQUIRED_FRONTMATTER = ['name', 'description', 'argument-hint', 'version', 'license'];
const OVERLAY_REQUIRED_FRONTMATTER = ['id', 'category', 'title', 'applies_to', 'stride_focus'];
const OVERLAY_REQUIRED_SECTIONS = [
  'Entry Points & Attack Surface',
  'STRIDE Failure Modes',
  'Dangerous Sinks & Grep Patterns',
  'Expected Secure Patterns',
  'Verification Checks',
];

const DIR_TO_CATEGORY = {
  languages: 'language',
  frameworks: 'framework',
  domains: 'domain',
};

const BUDGETS = {
  skillMaxLines: 350,
  skillMaxBytes: 24000,
  overlayMaxLines: 200,
  overlayWarnLines: 185,
  overlayMaxBytes: 14000,
};

/**
 * Minimal, strict YAML frontmatter parser for flat scalars and simple lists
 * (both inline `[a, b]` and block `- item` forms, plus folded/quoted strings).
 */
export function parseFrontmatter(content) {
  const match = content.match(/^---\r?\n([\s\S]*?)\r?\n---(?:\r?\n|$)/);
  if (!match) return { ok: false, error: 'Missing YAML frontmatter delimited by ---' };

  const raw = match[1];
  const lines = raw.split(/\r?\n/);
  const data = {};
  let currentKey = null;

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (!line.trim() || line.trim().startsWith('#')) continue;

    // Block list item
    const listMatch = line.match(/^\s+-\s+(.+)$/);
    if (listMatch) {
      if (!currentKey) {
        return { ok: false, error: `Unexpected list item on line ${i + 2}: "${line}"` };
      }
      if (!Array.isArray(data[currentKey])) {
        data[currentKey] = [];
      }
      data[currentKey].push(unquote(listMatch[1].trim()));
      continue;
    }

    const kvMatch = line.match(/^([a-zA-Z0-9_-]+):\s*(.*)$/);
    if (!kvMatch) {
      return { ok: false, error: `Malformed frontmatter line ${i + 2}: "${line}"` };
    }

    const [, key, rawVal] = kvMatch;
    currentKey = key;
    const val = rawVal.trim();

    if (val === '') {
      data[key] = [];
    } else if (val.startsWith('[') && val.endsWith(']')) {
      const inner = val.slice(1, -1).trim();
      data[key] = inner
        ? inner.split(',').map((item) => unquote(item.trim())).filter(Boolean)
        : [];
    } else {
      data[key] = unquote(val);
    }
  }

  return { ok: true, data, body: content.slice(match[0].length) };
}

function unquote(str) {
  if ((str.startsWith('"') && str.endsWith('"')) || (str.startsWith("'") && str.endsWith("'"))) {
    return str.slice(1, -1);
  }
  return str;
}

function extractH2Sections(body) {
  const lines = body.split(/\r?\n/);
  const sections = [];
  let inFence = false;
  let current = null;

  for (const line of lines) {
    if (/^```/.test(line.trim())) inFence = !inFence;
    if (!inFence) {
      const m = line.match(/^##\s+(.+?)\s*$/);
      if (m) {
        if (current) sections.push(current);
        current = { heading: m[1].trim(), content: [] };
        continue;
      }
    }
    if (current) current.content.push(line);
  }
  if (current) sections.push(current);
  return sections;
}

function stripFencedCodeBlocks(markdown) {
  return markdown.replace(/```[\s\S]*?```/g, '');
}

function checkInternalLinks(absFile, repoRoot, checks) {
  const relFile = path.relative(repoRoot, absFile).split(path.sep).join('/');
  const raw = fs.readFileSync(absFile, 'utf8');
  const stripped = stripFencedCodeBlocks(raw);
  const linkRegex = /(?<!!)\[[^\]]+\]\(([^)\s]+)(?:\s+"[^"]*")?\)/g;

  let m;
  let checkedCount = 0;
  while ((m = linkRegex.exec(stripped)) !== null) {
    const target = m[1].trim();
    if (/^(https?:|mailto:|#|file:)/i.test(target)) continue;
    // Skip obvious placeholder template links like `<path>` or `path/to/...`
    if (target.includes('<') || target.includes('>') || target.startsWith('path/to/')) continue;

    const cleanTarget = target.split('#')[0].split('?')[0];
    if (!cleanTarget) continue;

    checkedCount += 1;
    const resolved = path.resolve(path.dirname(absFile), cleanTarget);
    if (!fs.existsSync(resolved)) {
      checks.push({
        status: 'FAIL',
        rule: 'internal-link',
        message: `${relFile}: Broken internal link "${target}".`,
      });
    }
  }
  return checkedCount;
}

function checkScriptZeroDeps(scriptsDir, repoRoot, checks) {
  const pkgPath = path.join(repoRoot, 'package.json');
  if (fs.existsSync(pkgPath)) {
    const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
    const depCount = pkg.dependencies ? Object.keys(pkg.dependencies).length : 0;
    if (depCount > 0) {
      checks.push({
        status: 'FAIL',
        rule: 'zero-deps',
        message: `package.json declares ${depCount} runtime dependency(ies); expected zero.`,
      });
    } else {
      checks.push({
        status: 'PASS',
        rule: 'zero-deps',
        message: 'package.json has zero runtime dependencies.',
      });
    }
  }

  const scriptFiles = fs.readdirSync(scriptsDir).filter((f) => f.endsWith('.mjs')).sort();
  for (const file of scriptFiles) {
    const abs = path.join(scriptsDir, file);
    const src = fs.readFileSync(abs, 'utf8');
    const importRegex = /(?:^|\n)\s*import\s+(?:[\s\S]*?\s+from\s+)?['"]([^'"]+)['"]/g;
    let m;
    let badImports = [];
    while ((m = importRegex.exec(src)) !== null) {
      const spec = m[1];
      if (!spec.startsWith('node:') && !spec.startsWith('./') && !spec.startsWith('../')) {
        badImports.push(spec);
      }
    }
    if (badImports.length > 0) {
      checks.push({
        status: 'FAIL',
        rule: 'zero-deps-imports',
        message: `scripts/${file} imports non-builtin module(s): ${badImports.join(', ')}.`,
      });
    } else {
      checks.push({
        status: 'PASS',
        rule: 'zero-deps-imports',
        message: `scripts/${file} uses only Node built-ins and relative imports.`,
      });
    }
  }
}

export function validateRepo(repoRoot = '.') {
  const absRoot = path.resolve(repoRoot);
  const skillDir = path.join(absRoot, 'skills', 'threat-model');
  const checks = [];
  const markdownFilesToLinkCheck = [];

  // 1. Validate SKILL.md
  const skillPath = path.join(skillDir, 'SKILL.md');
  if (!fs.existsSync(skillPath)) {
    checks.push({
      status: 'FAIL',
      rule: 'skill-exists',
      message: 'Missing skills/threat-model/SKILL.md.',
    });
  } else {
    markdownFilesToLinkCheck.push(skillPath);
    const content = fs.readFileSync(skillPath, 'utf8');
    const lineCount = content.split(/\r?\n/).length;
    const byteSize = Buffer.byteLength(content, 'utf8');

    const fm = parseFrontmatter(content);
    if (!fm.ok) {
      checks.push({ status: 'FAIL', rule: 'skill-frontmatter', message: `SKILL.md: ${fm.error}` });
    } else {
      for (const field of SKILL_REQUIRED_FRONTMATTER) {
        const val = fm.data[field];
        if (!val || (typeof val === 'string' && val.trim().length === 0)) {
          checks.push({
            status: 'FAIL',
            rule: 'skill-frontmatter',
            message: `SKILL.md: Missing required frontmatter field "${field}".`,
          });
        }
      }
      if (fm.data.name && fm.data.name !== 'threat-model') {
        checks.push({
          status: 'FAIL',
          rule: 'skill-name',
          message: `SKILL.md: Frontmatter name "${fm.data.name}" does not match folder name "threat-model".`,
        });
      }
      checks.push({
        status: 'PASS',
        rule: 'skill-frontmatter',
        message: `SKILL.md frontmatter valid (name=${fm.data.name}, version=${fm.data.version}).`,
      });
    }

    if (lineCount > BUDGETS.skillMaxLines || byteSize > BUDGETS.skillMaxBytes) {
      checks.push({
        status: 'FAIL',
        rule: 'skill-budget',
        message: `SKILL.md exceeds context budget: ${lineCount} lines / ${byteSize} bytes (max ${BUDGETS.skillMaxLines} lines / ${BUDGETS.skillMaxBytes} bytes).`,
      });
    } else {
      checks.push({
        status: 'PASS',
        rule: 'skill-budget',
        message: `SKILL.md within context budget (${lineCount} lines, ${byteSize} bytes).`,
      });
    }
  }

  // 2. Validate Overlays & Catalog Parity
  const expectedCatalog = new Set([
    ...OVERLAY_CATALOG.languages,
    ...OVERLAY_CATALOG.frameworks,
    ...OVERLAY_CATALOG.domains,
  ]);
  const diskOverlays = new Set();

  for (const [dirName, expectedCategory] of Object.entries(DIR_TO_CATEGORY)) {
    const dirAbs = path.join(skillDir, 'overlays', dirName);
    if (!fs.existsSync(dirAbs)) {
      checks.push({
        status: 'FAIL',
        rule: 'overlay-dir',
        message: `Missing overlay directory: skills/threat-model/overlays/${dirName}`,
      });
      continue;
    }

    const mdFiles = fs.readdirSync(dirAbs).filter((f) => f.endsWith('.md')).sort();
    for (const file of mdFiles) {
      const relOverlay = `overlays/${dirName}/${file}`;
      diskOverlays.add(relOverlay);
      const absOverlay = path.join(dirAbs, file);
      markdownFilesToLinkCheck.push(absOverlay);

      const content = fs.readFileSync(absOverlay, 'utf8');
      const lineCount = content.split(/\r?\n/).length;
      const byteSize = Buffer.byteLength(content, 'utf8');
      const slug = file.replace(/\.md$/, '');
      const expectedId = `${dirName}/${slug}`;

      // Frontmatter check
      const fm = parseFrontmatter(content);
      if (!fm.ok) {
        checks.push({
          status: 'FAIL',
          rule: 'overlay-frontmatter',
          message: `${relOverlay}: ${fm.error}`,
        });
        continue;
      }

      let fmValid = true;
      for (const field of OVERLAY_REQUIRED_FRONTMATTER) {
        const val = fm.data[field];
        const missing =
          val === undefined ||
          (typeof val === 'string' && val.trim() === '') ||
          (Array.isArray(val) && val.length === 0);
        if (missing) {
          fmValid = false;
          checks.push({
            status: 'FAIL',
            rule: 'overlay-frontmatter',
            message: `${relOverlay}: Missing required frontmatter field "${field}".`,
          });
        }
      }

      if (fm.data.id && fm.data.id !== expectedId) {
        fmValid = false;
        checks.push({
          status: 'FAIL',
          rule: 'overlay-id',
          message: `${relOverlay}: Frontmatter id "${fm.data.id}" must equal "${expectedId}".`,
        });
      }

      if (fm.data.category && fm.data.category !== expectedCategory) {
        fmValid = false;
        checks.push({
          status: 'FAIL',
          rule: 'overlay-category',
          message: `${relOverlay}: Frontmatter category "${fm.data.category}" must equal "${expectedCategory}".`,
        });
      }

      // Required H2 sections in order
      const sections = extractH2Sections(fm.body);
      const headings = sections.map((s) => s.heading);
      let sectionsValid = true;
      for (let idx = 0; idx < OVERLAY_REQUIRED_SECTIONS.length; idx += 1) {
        const reqHeading = OVERLAY_REQUIRED_SECTIONS[idx];
        const foundIdx = headings.indexOf(reqHeading);
        if (foundIdx === -1) {
          sectionsValid = false;
          checks.push({
            status: 'FAIL',
            rule: 'overlay-schema',
            message: `${relOverlay}: Missing required section "## ${reqHeading}".`,
          });
        } else {
          if (foundIdx !== idx) {
            sectionsValid = false;
            checks.push({
              status: 'FAIL',
              rule: 'overlay-section-order',
              message: `${relOverlay}: Section "## ${reqHeading}" is at position ${foundIdx + 1}, expected ${idx + 1}.`,
            });
          }
          const bodyText = sections[foundIdx].content.join('\n').trim();
          if (bodyText.length < 20) {
            sectionsValid = false;
            checks.push({
              status: 'FAIL',
              rule: 'overlay-section-empty',
              message: `${relOverlay}: Section "## ${reqHeading}" is too short or empty.`,
            });
          }
        }
      }

      // Size / token budget check
      if (lineCount > BUDGETS.overlayMaxLines || byteSize > BUDGETS.overlayMaxBytes) {
        checks.push({
          status: 'FAIL',
          rule: 'overlay-budget',
          message: `${relOverlay}: Exceeds budget (${lineCount} lines / ${byteSize} bytes; max ${BUDGETS.overlayMaxLines} lines / ${BUDGETS.overlayMaxBytes} bytes).`,
        });
      } else if (lineCount > BUDGETS.overlayWarnLines) {
        checks.push({
          status: 'WARN',
          rule: 'overlay-budget',
          message: `${relOverlay}: Approaching line budget (${lineCount}/${BUDGETS.overlayMaxLines} lines).`,
        });
      } else if (fmValid && sectionsValid) {
        checks.push({
          status: 'PASS',
          rule: 'overlay-valid',
          message: `${relOverlay}: Schema & budget valid (${lineCount} lines, ${byteSize} bytes).`,
        });
      }
    }
  }

  // Catalog parity checks
  for (const catOverlay of expectedCatalog) {
    if (!diskOverlays.has(catOverlay)) {
      checks.push({
        status: 'FAIL',
        rule: 'catalog-missing-file',
        message: `detect-stack.mjs references "${catOverlay}" which does not exist on disk.`,
      });
    }
  }
  for (const diskOverlay of diskOverlays) {
    if (!expectedCatalog.has(diskOverlay)) {
      checks.push({
        status: 'FAIL',
        rule: 'catalog-orphan-overlay',
        message: `Overlay "${diskOverlay}" exists on disk but is not registered in detect-stack.mjs OVERLAY_CATALOG.`,
      });
    }
  }

  // 3. Templates
  for (const tpl of ['THREAT_MODEL.template.md', 'OVERLAY.template.md']) {
    const absTpl = path.join(skillDir, 'templates', tpl);
    if (!fs.existsSync(absTpl)) {
      checks.push({
        status: 'FAIL',
        rule: 'template-exists',
        message: `Missing template: skills/threat-model/templates/${tpl}`,
      });
    } else {
      markdownFilesToLinkCheck.push(absTpl);
      checks.push({
        status: 'PASS',
        rule: 'template-exists',
        message: `Found template skills/threat-model/templates/${tpl}.`,
      });
    }
  }

  // 4. Root docs
  for (const doc of ['README.md', 'CONTRIBUTING.md']) {
    const absDoc = path.join(absRoot, doc);
    if (!fs.existsSync(absDoc)) {
      checks.push({
        status: 'FAIL',
        rule: 'doc-exists',
        message: `Missing required documentation file: ${doc}`,
      });
    } else {
      markdownFilesToLinkCheck.push(absDoc);
    }
  }

  // 5. Internal links across all markdown docs
  let totalLinksChecked = 0;
  for (const mdFile of markdownFilesToLinkCheck) {
    totalLinksChecked += checkInternalLinks(mdFile, absRoot, checks);
  }
  const brokenLinkFails = checks.filter((c) => c.rule === 'internal-link' && c.status === 'FAIL').length;
  if (brokenLinkFails === 0) {
    checks.push({
      status: 'PASS',
      rule: 'internal-links',
      message: `All ${totalLinksChecked} internal markdown link(s) resolved cleanly.`,
    });
  }

  // 6. Zero dependencies check
  const scriptsDir = path.join(skillDir, 'scripts');
  if (fs.existsSync(scriptsDir)) {
    checkScriptZeroDeps(scriptsDir, absRoot, checks);
  }

  const failCount = checks.filter((c) => c.status === 'FAIL').length;
  const warnCount = checks.filter((c) => c.status === 'WARN').length;
  const passCount = checks.filter((c) => c.status === 'PASS').length;

  return {
    ok: failCount === 0,
    failCount,
    warnCount,
    passCount,
    checks,
  };
}

function main() {
  const args = process.argv.slice(2);
  let format = 'text';
  const positional = [];

  for (let i = 0; i < args.length; i += 1) {
    if (args[i] === '--format' && args[i + 1]) {
      format = args[i + 1];
      i += 1;
    } else if (args[i] === '--help' || args[i] === '-h') {
      console.error('Usage: node validate-repo.mjs [repo-root] [--format json]');
      process.exit(0);
    } else {
      positional.push(args[i]);
    }
  }

  const targetRoot = positional[0] || '.';
  const result = validateRepo(targetRoot);

  if (format === 'json') {
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
  } else {
    for (const c of result.checks) {
      process.stdout.write(`[${c.status}] (${c.rule}) ${c.message}\n`);
    }
    process.stdout.write(
      `\nSummary: ${result.passCount} PASS, ${result.warnCount} WARN, ${result.failCount} FAIL\n`
    );
  }

  process.exit(result.ok ? 0 : 1);
}

if (process.argv[1] && path.resolve(process.argv[1]) === __filename) {
  main();
}
