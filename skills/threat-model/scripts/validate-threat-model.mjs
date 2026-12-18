#!/usr/bin/env node
/**
 * Hard quality-floor validator for THREAT_MODEL.md (and optional threat-model.json).
 * Zero external dependencies (Node 20+ ESM built-ins only).
 *
 * Usage:
 *   node skills/threat-model/scripts/validate-threat-model.mjs <threat-model.md> <repo-path> [--json <threat-model.json>] [--format json]
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);

const REQUIRED_SECTIONS = [
  { key: 'scope', label: 'Scope', pattern: /^(?:\d+\.\s*)?scope\b/i },
  { key: 'assets', label: 'Assets', pattern: /^(?:\d+\.\s*)?assets\b/i },
  { key: 'trust-boundaries', label: 'Trust Boundaries', pattern: /^(?:\d+\.\s*)?trust\s+boundaries\b/i },
  {
    key: 'dfd',
    label: 'Data Flow Diagram (Mermaid DFD)',
    pattern: /^(?:\d+\.\s*)?(?:data\s+flow\s+diagram|mermaid\s+dfd|dfd)\b/i,
  },
  { key: 'stride-matrix', label: 'STRIDE Matrix', pattern: /^(?:\d+\.\s*)?stride(?:\+)?\s+matrix\b/i },
  { key: 'threat-register', label: 'Threat Register', pattern: /^(?:\d+\.\s*)?threat\s+register\b/i },
  {
    key: 'assumptions',
    label: 'Assumptions & Out of Scope',
    pattern: /^(?:\d+\.\s*)?assumptions\s*(?:&|and)\s*out\s+of\s+scope\b/i,
  },
];

const STRIDE_CATEGORIES = [
  'Spoofing',
  'Tampering',
  'Repudiation',
  'Information Disclosure',
  'Denial of Service',
  'Elevation of Privilege',
];

const VALID_RATINGS = new Set(['low', 'medium', 'high', 'critical']);
const VALID_STATUSES = new Set(['open', 'mitigated', 'accepted', 'unclear']);

const FILE_EXTENSIONS = new Set([
  '.ts', '.tsx', '.mts', '.cts', '.js', '.jsx', '.mjs', '.cjs',
  '.py', '.pyi', '.go', '.rs', '.cs', '.csproj', '.sln', '.java', '.kt', '.kts',
  '.rb', '.php', '.c', '.cc', '.cpp', '.h', '.hpp', '.swift',
  '.sql', '.prisma', '.graphql', '.gql', '.proto',
  '.json', '.jsonc', '.yaml', '.yml', '.toml', '.xml', '.ini', '.cfg', '.conf', '.properties',
  '.tf', '.tfvars', '.hcl', '.sh', '.bash', '.zsh', '.ps1',
  '.md', '.txt', '.html', '.htm', '.css', '.scss', '.vue', '.svelte',
  '.gradle', '.lock', '.dockerfile',
]);

const KNOWN_ROOT_FILENAMES = new Set([
  'package.json',
  'tsconfig.json',
  'cargo.toml',
  'go.mod',
  'go.sum',
  'pyproject.toml',
  'requirements.txt',
  'pipfile',
  'setup.py',
  'pom.xml',
  'build.gradle',
  'build.gradle.kts',
  'dockerfile',
  'docker-compose.yml',
  'docker-compose.yaml',
  'compose.yml',
  'compose.yaml',
  'wrangler.toml',
  'wrangler.json',
  'wrangler.jsonc',
  'serverless.yml',
  'serverless.yaml',
  'samconfig.toml',
  'cdk.json',
  'manage.py',
  'makefile',
  'jenkinsfile',
  '.gitlab-ci.yml',
  'chart.yaml',
]);

function parseH2Sections(markdown) {
  const lines = markdown.split(/\r?\n/);
  const sections = [];
  let inFence = false;
  let current = null;

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (/^```/.test(line.trim())) {
      inFence = !inFence;
    }
    if (!inFence) {
      const m = line.match(/^##\s+(.+?)\s*$/);
      if (m) {
        if (current) {
          current.endLine = i;
          sections.push(current);
        }
        current = {
          heading: m[1].trim(),
          startLine: i + 1,
          endLine: lines.length,
          lines: [],
        };
        continue;
      }
    }
    if (current) {
      current.lines.push(line);
    }
  }
  if (current) {
    sections.push(current);
  }
  return sections;
}

function extractMermaidBlocks(markdown) {
  const blocks = [];
  const regex = /```mermaid[^\n]*\r?\n([\s\S]*?)```/gi;
  let match;
  while ((match = regex.exec(markdown)) !== null) {
    blocks.push(match[1]);
  }
  return blocks;
}

function validateMermaidBlocks(blocks, checks) {
  if (blocks.length === 0) {
    checks.push({
      status: 'FAIL',
      rule: 'mermaid-dfd-present',
      message: 'No ```mermaid fenced block found in document.',
    });
    return;
  }

  let validDfdFound = false;

  blocks.forEach((block, idx) => {
    const rawLines = block.split(/\r?\n/).map((l) => l.trim()).filter((l) => l.length > 0);
    const codeLines = rawLines.filter((l) => !l.startsWith('%%'));

    if (codeLines.length === 0) {
      checks.push({
        status: 'FAIL',
        rule: 'mermaid-dfd-syntax',
        message: `Mermaid block #${idx + 1} is empty.`,
      });
      return;
    }

    const header = codeLines[0];
    const validHeader = /^(flowchart|graph|sequenceDiagram|C4Context|C4Container|C4Component|stateDiagram(?:-v2)?)\b/.test(header);
    if (!validHeader) {
      checks.push({
        status: 'FAIL',
        rule: 'mermaid-dfd-syntax',
        message: `Mermaid block #${idx + 1} has invalid diagram header: "${header}".`,
      });
      return;
    }

    let subgraphDepth = 0;
    let subgraphCount = 0;
    let unbalanced = false;
    let hasEdge = false;

    for (const line of codeLines.slice(1)) {
      if (/^subgraph\b/.test(line)) {
        subgraphDepth += 1;
        subgraphCount += 1;
      } else if (/^end\s*$/.test(line)) {
        subgraphDepth -= 1;
        if (subgraphDepth < 0) {
          unbalanced = true;
        }
      }
      if (/(-->|-\.->|==>|---|--[^>]*-->|<-->|->>|-->>)/.test(line)) {
        hasEdge = true;
      }
    }

    if (unbalanced || subgraphDepth !== 0) {
      checks.push({
        status: 'FAIL',
        rule: 'mermaid-dfd-syntax',
        message: `Mermaid block #${idx + 1} has unbalanced subgraph/end blocks (remaining depth: ${subgraphDepth}).`,
      });
      return;
    }

    if (!hasEdge) {
      checks.push({
        status: 'FAIL',
        rule: 'mermaid-dfd-edges',
        message: `Mermaid block #${idx + 1} contains no data flow edges.`,
      });
      return;
    }

    if (subgraphCount === 0 && /^(flowchart|graph)\b/.test(header)) {
      checks.push({
        status: 'WARN',
        rule: 'mermaid-dfd-boundaries',
        message: `Mermaid block #${idx + 1} has no subgraph blocks representing trust boundaries.`,
      });
    }

    validDfdFound = true;
  });

  if (validDfdFound) {
    checks.push({
      status: 'PASS',
      rule: 'mermaid-dfd-valid',
      message: `Validated ${blocks.length} Mermaid diagram block(s).`,
    });
  }
}

function validateStrideMatrix(section, checks) {
  if (!section) return { matrixThreatIds: new Set() };

  const body = section.lines.join('\n');
  const lines = section.lines;
  const matrixThreatIds = new Set();

  for (const m of body.matchAll(/\b(TM-\d{3,})\b/g)) {
    matrixThreatIds.add(m[1]);
  }

  for (const category of STRIDE_CATEGORIES) {
    const escaped = category.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const regex = new RegExp(`\\b${escaped}\\b`, 'i');
    const matchingLines = lines.filter((l) => regex.test(l));

    if (matchingLines.length === 0) {
      checks.push({
        status: 'FAIL',
        rule: 'stride-coverage',
        message: `STRIDE category "${category}" is missing from the STRIDE Matrix.`,
      });
      continue;
    }

    // Inspect matching table rows or bullet entries
    const combined = matchingLines.join(' ');
    const hasThreatId = /\bTM-\d{3,}\b/.test(combined);
    const hasNa = /\bN\/A\b|\bnot applicable\b/i.test(combined);

    if (!hasThreatId && !hasNa) {
      checks.push({
        status: 'FAIL',
        rule: 'stride-coverage',
        message: `STRIDE category "${category}" has neither a Threat ID (TM-NNN) nor an explicit N/A rationale.`,
      });
      continue;
    }

    if (!hasThreatId && hasNa) {
      // Ensure rationale text exists beyond just the category name and "N/A"
      const stripped = combined
        .replace(/\|/g, ' ')
        .replace(new RegExp(escaped, 'gi'), '')
        .replace(/\bN\/A\b|\bnot applicable\b/gi, '')
        .replace(/[*_`—–-]/g, ' ')
        .trim();
      if (stripped.length < 15) {
        checks.push({
          status: 'FAIL',
          rule: 'stride-na-rationale',
          message: `STRIDE category "${category}" is marked N/A without an adequate rationale.`,
        });
        continue;
      }
    }

    checks.push({
      status: 'PASS',
      rule: 'stride-coverage',
      message: `STRIDE category "${category}" explicitly evaluated.`,
    });
  }

  return { matrixThreatIds };
}

function extractField(blockLines, fieldPatterns) {
  for (let i = 0; i < blockLines.length; i += 1) {
    const line = blockLines[i];
    for (const pat of fieldPatterns) {
      const m = line.match(pat);
      if (m) {
        let value = (m[1] || '').trim();
        // If empty on same line, collect indented continuation bullets
        if (!value) {
          const cont = [];
          for (let j = i + 1; j < blockLines.length; j += 1) {
            if (/^\s*[-*]\s+\*\*/.test(blockLines[j]) || /^###\s+/.test(blockLines[j])) break;
            if (blockLines[j].trim()) cont.push(blockLines[j].trim());
          }
          value = cont.join(' ');
        }
        return value;
      }
    }
  }
  return '';
}

function parseThreatRegister(section, checks) {
  if (!section) return { threats: [] };

  const lines = section.lines;
  const entries = [];
  let current = null;
  let inFence = false;

  for (const line of lines) {
    if (/^```/.test(line.trim())) inFence = !inFence;
    if (!inFence) {
      const h3 = line.match(/^###\s+(TM-\d{3,})\b[:\s—–-]*(.*)$/);
      if (h3) {
        if (current) entries.push(current);
        current = {
          id: h3[1].trim(),
          title: h3[2].trim(),
          lines: [],
        };
        continue;
      }
    }
    if (current) current.lines.push(line);
  }
  if (current) entries.push(current);

  if (entries.length === 0) {
    checks.push({
      status: 'FAIL',
      rule: 'threat-register-entries',
      message: 'Threat Register contains no `### TM-NNN` threat entries.',
    });
    return { threats: [] };
  }

  const seenIds = new Set();
  const parsedThreats = [];

  for (const entry of entries) {
    if (seenIds.has(entry.id)) {
      checks.push({
        status: 'FAIL',
        rule: 'threat-id-unique',
        message: `Duplicate Threat ID "${entry.id}" in Threat Register.`,
      });
    }
    seenIds.add(entry.id);

    const stride = extractField(entry.lines, [
      /^\s*[-*]?\s*\*\*STRIDE(?:\s+Category)?\s*:?\*\*:?\s*(.+)$/i,
      /^\s*[-*]?\s*\*\*Category\s*:?\*\*:?\s*(.+)$/i,
    ]);
    const boundary = extractField(entry.lines, [
      /^\s*[-*]?\s*\*\*Trust\s+Boundar(?:y|ies)\s*:?\*\*:?\s*(.+)$/i,
    ]);
    const likelihood = extractField(entry.lines, [
      /^\s*[-*]?\s*\*\*Likelihood\s*:?\*\*:?\s*(.+)$/i,
    ]);
    const impact = extractField(entry.lines, [
      /^\s*[-*]?\s*\*\*Impact\s*:?\*\*:?\s*(.+)$/i,
    ]);
    const ratingCombined = extractField(entry.lines, [
      /^\s*[-*]?\s*\*\*Likelihood\s*\/\s*Impact\s*:?\*\*:?\s*(.+)$/i,
      /^\s*[-*]?\s*\*\*Risk(?:\s+Rating)?\s*:?\*\*:?\s*(.+)$/i,
    ]);
    const status = extractField(entry.lines, [
      /^\s*[-*]?\s*\*\*Status\s*:?\*\*:?\s*(.+)$/i,
    ]);
    const evidence = extractField(entry.lines, [
      /^\s*[-*]?\s*\*\*Evidence(?:\s*&\s*Code\s+Paths)?\s*:?\*\*:?\s*(.*)$/i,
    ]);
    const mitigation = extractField(entry.lines, [
      /^\s*[-*]?\s*\*\*Mitigation(?:s)?\s*:?\*\*:?\s*(.*)$/i,
    ]);

    let resolvedLikelihood = likelihood;
    let resolvedImpact = impact;
    if ((!resolvedLikelihood || !resolvedImpact) && ratingCombined) {
      const parts = ratingCombined.split(/[\/|,]/).map((s) => s.trim());
      if (parts.length >= 2) {
        resolvedLikelihood = resolvedLikelihood || parts[0].replace(/^likelihood\s*:\s*/i, '');
        resolvedImpact = resolvedImpact || parts[1].replace(/^impact\s*:\s*/i, '');
      }
    }

    const cleanToken = (s) => s.replace(/[`*]/g, '').trim().split(/\s+/)[0]?.toLowerCase() || '';

    const hasValidStride = STRIDE_CATEGORIES.some((cat) =>
      new RegExp(`\\b${cat.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\b`, 'i').test(stride)
    );
    if (!hasValidStride) {
      checks.push({
        status: 'FAIL',
        rule: 'threat-field-stride',
        message: `${entry.id}: Missing or invalid STRIDE category ("${stride || 'empty'}").`,
      });
    }

    if (!boundary) {
      checks.push({
        status: 'FAIL',
        rule: 'threat-field-boundary',
        message: `${entry.id}: Missing Trust Boundary field.`,
      });
    }

    const normLikelihood = cleanToken(resolvedLikelihood);
    const normImpact = cleanToken(resolvedImpact);
    if (!VALID_RATINGS.has(normLikelihood)) {
      checks.push({
        status: 'FAIL',
        rule: 'threat-field-likelihood',
        message: `${entry.id}: Invalid or missing Likelihood ("${resolvedLikelihood || 'empty'}"). Expected low|medium|high|critical.`,
      });
    }
    if (!VALID_RATINGS.has(normImpact)) {
      checks.push({
        status: 'FAIL',
        rule: 'threat-field-impact',
        message: `${entry.id}: Invalid or missing Impact ("${resolvedImpact || 'empty'}"). Expected low|medium|high|critical.`,
      });
    }

    const normStatus = cleanToken(status);
    if (!VALID_STATUSES.has(normStatus)) {
      checks.push({
        status: 'FAIL',
        rule: 'threat-field-status',
        message: `${entry.id}: Invalid or missing Status ("${status || 'empty'}"). Expected open|mitigated|accepted|unclear.`,
      });
    }

    if (!evidence || evidence.length < 4) {
      checks.push({
        status: 'FAIL',
        rule: 'threat-field-evidence',
        message: `${entry.id}: Missing Evidence (cite real repo paths/symbols or mark UNCLEAR).`,
      });
    }

    if (!mitigation || mitigation.length < 10) {
      checks.push({
        status: 'FAIL',
        rule: 'threat-field-mitigation',
        message: `${entry.id}: Missing concrete Mitigation.`,
      });
    }

    parsedThreats.push({
      id: entry.id,
      title: entry.title,
      stride,
      trustBoundary: boundary,
      likelihood: normLikelihood,
      impact: normImpact,
      status: normStatus,
      evidence,
      mitigation,
    });
  }

  checks.push({
    status: 'PASS',
    rule: 'threat-register-count',
    message: `Parsed ${parsedThreats.length} threat entry(ies) in Threat Register.`,
  });

  return { threats: parsedThreats };
}

function stripFencedCodeBlocks(markdown) {
  return markdown.replace(/```[\s\S]*?```/g, '');
}

function normalizeCandidatePath(raw) {
  let cleaned = raw.trim();
  // Strip line/column/fragment suffixes like :42, :10-25, #L10-L20
  cleaned = cleaned.replace(/#L?\d+(?:-L?\d+)?$/i, '');
  cleaned = cleaned.replace(/:\d+(?:-\d+)?(?::\d+)?$/, '');
  cleaned = cleaned.replace(/^\.\//, '');
  return cleaned;
}

function isLikelyRepoFilePath(candidate) {
  if (!candidate) return false;
  if (/^(https?:|mailto:|file:|data:|#)/i.test(candidate)) return false;
  if (/^[@/$~-]/.test(candidate)) return false;
  if (/[\s()*={}<>|"'`?\\]/.test(candidate)) return false;
  if (candidate.includes('..')) return false;
  if (candidate.startsWith('node:')) return false;

  const lower = candidate.toLowerCase();
  if (lower === 'threat_model.md' || lower === 'threat-model.json') return false;

  if (KNOWN_ROOT_FILENAMES.has(lower)) return true;

  if (!candidate.includes('/')) return false;

  const base = path.posix.basename(lower);
  if (KNOWN_ROOT_FILENAMES.has(base)) return true;

  const ext = path.posix.extname(base);
  return FILE_EXTENSIONS.has(ext);
}

function extractReferencedRepoPaths(markdown) {
  const withoutFences = stripFencedCodeBlocks(markdown);
  const paths = new Set();

  // 1. Markdown links: [text](target)
  const linkRegex = /\[[^\]]+\]\(([^)\s]+)(?:\s+"[^"]*")?\)/g;
  let m;
  while ((m = linkRegex.exec(withoutFences)) !== null) {
    const rawTarget = m[1];
    if (/^(https?:|mailto:|#|file:)/i.test(rawTarget)) continue;
    const normalized = normalizeCandidatePath(rawTarget);
    if (normalized && !normalized.startsWith('/')) {
      const lower = normalized.toLowerCase();
      if (lower !== 'threat_model.md' && lower !== 'threat-model.json') {
        paths.add(normalized);
      }
    }
  }

  // 2. Backticked file paths: `src/app/api/chat/route.ts:12`
  const codeRegex = /`([^`\r\n]+)`/g;
  while ((m = codeRegex.exec(withoutFences)) !== null) {
    const token = m[1].trim();
    const normalized = normalizeCandidatePath(token);
    if (isLikelyRepoFilePath(normalized)) {
      paths.add(normalized);
    }
  }

  return [...paths].sort();
}

function validateReferencedPaths(markdown, repoPath, checks) {
  const referenced = extractReferencedRepoPaths(markdown);
  if (referenced.length === 0) {
    checks.push({
      status: 'WARN',
      rule: 'repo-paths-cited',
      message: 'No repository file paths were cited in the threat model.',
    });
    return;
  }

  const missing = [];
  for (const relPath of referenced) {
    const abs = path.resolve(repoPath, relPath);
    if (!fs.existsSync(abs)) {
      missing.push(relPath);
    }
  }

  if (missing.length > 0) {
    for (const relPath of missing) {
      checks.push({
        status: 'FAIL',
        rule: 'repo-path-exists',
        message: `Referenced repo path does not exist on disk: "${relPath}".`,
      });
    }
  } else {
    checks.push({
      status: 'PASS',
      rule: 'repo-path-exists',
      message: `All ${referenced.length} referenced repository file path(s) exist on disk.`,
    });
  }
}

function validateCompanionJson(jsonPath, threats, checks) {
  let parsed;
  try {
    parsed = JSON.parse(fs.readFileSync(jsonPath, 'utf8'));
  } catch (err) {
    checks.push({
      status: 'FAIL',
      rule: 'json-parse',
      message: `Companion JSON "${jsonPath}" is invalid JSON: ${err.message}`,
    });
    return;
  }

  if (!parsed || typeof parsed !== 'object' || !Array.isArray(parsed.threats)) {
    checks.push({
      status: 'FAIL',
      rule: 'json-schema',
      message: `Companion JSON "${jsonPath}" must contain a top-level "threats" array.`,
    });
    return;
  }

  const mdIds = new Set(threats.map((t) => t.id));
  const jsonIds = new Set();

  for (const item of parsed.threats) {
    if (!item || typeof item.id !== 'string' || !/^TM-\d{3,}$/.test(item.id)) {
      checks.push({
        status: 'FAIL',
        rule: 'json-threat-id',
        message: `Companion JSON contains threat with invalid ID: ${JSON.stringify(item?.id)}`,
      });
      continue;
    }
    jsonIds.add(item.id);
    for (const reqField of ['stride', 'trustBoundary', 'likelihood', 'impact', 'status', 'mitigation']) {
      if (!item[reqField]) {
        checks.push({
          status: 'FAIL',
          rule: 'json-threat-field',
          message: `Companion JSON threat ${item.id} is missing required field "${reqField}".`,
        });
      }
    }
  }

  for (const id of mdIds) {
    if (!jsonIds.has(id)) {
      checks.push({
        status: 'FAIL',
        rule: 'json-sync',
        message: `Threat ${id} exists in THREAT_MODEL.md but is missing from companion JSON.`,
      });
    }
  }
  for (const id of jsonIds) {
    if (!mdIds.has(id)) {
      checks.push({
        status: 'FAIL',
        rule: 'json-sync',
        message: `Threat ${id} exists in companion JSON but is missing from THREAT_MODEL.md.`,
      });
    }
  }

  if (mdIds.size === jsonIds.size && [...mdIds].every((id) => jsonIds.has(id))) {
    checks.push({
      status: 'PASS',
      rule: 'json-sync',
      message: `Companion JSON matches all ${mdIds.size} Threat ID(s) in Markdown.`,
    });
  }
}

export function validateThreatModel(markdownPath, repoPath, options = {}) {
  const absMd = path.resolve(markdownPath);
  const absRepo = path.resolve(repoPath);
  const checks = [];

  if (!fs.existsSync(absMd) || !fs.statSync(absMd).isFile()) {
    checks.push({
      status: 'FAIL',
      rule: 'file-exists',
      message: `Threat model file not found: ${absMd}`,
    });
    return { ok: false, failCount: 1, warnCount: 0, passCount: 0, checks };
  }

  if (!fs.existsSync(absRepo) || !fs.statSync(absRepo).isDirectory()) {
    checks.push({
      status: 'FAIL',
      rule: 'repo-exists',
      message: `Repository path not found or not a directory: ${absRepo}`,
    });
    return { ok: false, failCount: 1, warnCount: 0, passCount: 0, checks };
  }

  const markdown = fs.readFileSync(absMd, 'utf8');
  const sections = parseH2Sections(markdown);

  // 1. Required sections
  const matchedSections = new Map();
  for (const req of REQUIRED_SECTIONS) {
    const found = sections.find((s) => req.pattern.test(s.heading));
    if (!found) {
      checks.push({
        status: 'FAIL',
        rule: 'required-section',
        message: `Missing required H2 section: "${req.label}".`,
      });
    } else {
      matchedSections.set(req.key, found);
      checks.push({
        status: 'PASS',
        rule: 'required-section',
        message: `Found required section "${found.heading}".`,
      });
    }
  }

  // 2. Mermaid DFD
  const mermaidBlocks = extractMermaidBlocks(markdown);
  validateMermaidBlocks(mermaidBlocks, checks);

  // 3. STRIDE Matrix
  const { matrixThreatIds } = validateStrideMatrix(matchedSections.get('stride-matrix'), checks);

  // 4. Threat Register
  const { threats } = parseThreatRegister(matchedSections.get('threat-register'), checks);

  // Cross-check STRIDE Matrix IDs against Threat Register
  const registerIds = new Set(threats.map((t) => t.id));
  for (const id of matrixThreatIds) {
    if (!registerIds.has(id)) {
      checks.push({
        status: 'FAIL',
        rule: 'matrix-id-exists',
        message: `STRIDE Matrix references "${id}" which does not exist in Threat Register.`,
      });
    }
  }

  // 5. Referenced repo file paths exist
  validateReferencedPaths(markdown, absRepo, checks);

  // 6. Optional companion JSON
  const explicitJson = options.jsonPath ? path.resolve(options.jsonPath) : null;
  const defaultJson = path.join(path.dirname(absMd), 'threat-model.json');
  const targetJson = explicitJson || (options.checkSiblingJson && fs.existsSync(defaultJson) ? defaultJson : null);
  if (targetJson) {
    validateCompanionJson(targetJson, threats, checks);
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
  let jsonPath = null;
  let format = 'text';
  const positional = [];

  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    if (arg === '--json' && args[i + 1]) {
      jsonPath = args[i + 1];
      i += 1;
    } else if (arg === '--format' && args[i + 1]) {
      format = args[i + 1];
      i += 1;
    } else if (arg === '--help' || arg === '-h') {
      console.error('Usage: node validate-threat-model.mjs <threat-model.md> <repo-path> [--json <threat-model.json>] [--format json]');
      process.exit(0);
    } else {
      positional.push(arg);
    }
  }

  const [mdPath, repoPath] = positional;
  if (!mdPath || !repoPath) {
    console.error('Usage: node validate-threat-model.mjs <threat-model.md> <repo-path> [--json <threat-model.json>] [--format json]');
    process.exit(1);
  }

  const result = validateThreatModel(mdPath, repoPath, {
    jsonPath,
    checkSiblingJson: true,
  });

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
