#!/usr/bin/env node
/**
 * Deterministic repository stack detector for the STRIDE Threat Model skill.
 * Zero external dependencies (Node 20+ ESM built-ins only).
 *
 * Usage:
 *   node skills/threat-model/scripts/detect-stack.mjs <repo-path> [--include-fixtures]
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const SKILL_ROOT = path.resolve(__dirname, '..');

export const OVERLAY_CATALOG = Object.freeze({
  languages: [
    'overlays/languages/typescript.md',
    'overlays/languages/python.md',
    'overlays/languages/go.md',
    'overlays/languages/rust.md',
    'overlays/languages/csharp.md',
    'overlays/languages/java.md',
  ],
  frameworks: [
    'overlays/frameworks/nextjs.md',
    'overlays/frameworks/express-fastify-hono.md',
    'overlays/frameworks/fastapi-django.md',
    'overlays/frameworks/aspnet-core.md',
    'overlays/frameworks/spring-boot.md',
    'overlays/frameworks/cloudflare-workers.md',
    'overlays/frameworks/aws-serverless.md',
    'overlays/frameworks/kubernetes-docker.md',
  ],
  domains: [
    'overlays/domains/auth-oidc-jwt.md',
    'overlays/domains/multi-tenant-saas.md',
    'overlays/domains/ai-llm-mcp.md',
    'overlays/domains/cicd-supply-chain.md',
    'overlays/domains/api-rest-graphql.md',
  ],
});

const SKIP_DIRS = new Set([
  '.git',
  'node_modules',
  'dist',
  'build',
  '.next',
  '.nuxt',
  '.output',
  '.svelte-kit',
  'target',
  'vendor',
  '.venv',
  'venv',
  '__pycache__',
  '.mypy_cache',
  '.pytest_cache',
  'bin',
  'obj',
  '.terraform',
  '.idea',
  '.vscode',
  'coverage',
  '.turbo',
  '.cache',
  'out',
]);

const FIXTURE_DIR_NAMES = new Set(['fixtures', '__fixtures__', 'testdata']);

const MAX_FILES = 6000;
const MAX_DEPTH = 10;
const MAX_READ_BYTES = 128 * 1024;

function toPosix(filePath) {
  return filePath.split(path.sep).join('/');
}

function safeReadText(absPath, maxBytes = MAX_READ_BYTES) {
  try {
    const stat = fs.statSync(absPath);
    if (!stat.isFile() || stat.size === 0) return '';
    const bytesToRead = Math.min(stat.size, maxBytes);
    const fd = fs.openSync(absPath, 'r');
    try {
      const buf = Buffer.alloc(bytesToRead);
      fs.readSync(fd, buf, 0, bytesToRead, 0);
      return buf.toString('utf8');
    } finally {
      fs.closeSync(fd);
    }
  } catch {
    return '';
  }
}

function stripJsonComments(raw) {
  let out = '';
  let inString = false;
  let escaped = false;
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i];
    const next = raw[i + 1];
    if (inString) {
      out += ch;
      if (escaped) {
        escaped = false;
      } else if (ch === '\\') {
        escaped = true;
      } else if (ch === '"') {
        inString = false;
      }
      continue;
    }
    if (ch === '"') {
      inString = true;
      out += ch;
      continue;
    }
    if (ch === '/' && next === '/') {
      while (i < raw.length && raw[i] !== '\n') i += 1;
      out += '\n';
      continue;
    }
    if (ch === '/' && next === '*') {
      i += 2;
      while (i < raw.length && !(raw[i] === '*' && raw[i + 1] === '/')) i += 1;
      i += 1;
      continue;
    }
    out += ch;
  }
  return out.replace(/,\s*([}\]])/g, '$1');
}

function safeParseJson(raw) {
  try {
    return JSON.parse(stripJsonComments(raw));
  } catch {
    return null;
  }
}

function walkRepo(rootPath, { includeFixtures = false } = {}) {
  const files = [];
  const stack = [{ dir: rootPath, rel: '', depth: 0 }];

  while (stack.length > 0 && files.length < MAX_FILES) {
    const { dir, rel, depth } = stack.pop();
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      continue;
    }

    entries.sort((a, b) => a.name.localeCompare(b.name));

    for (const entry of entries) {
      if (files.length >= MAX_FILES) break;
      const entryRel = rel ? `${rel}/${entry.name}` : entry.name;
      const entryAbs = path.join(dir, entry.name);

      if (entry.isSymbolicLink()) continue;

      if (entry.isDirectory()) {
        if (SKIP_DIRS.has(entry.name)) continue;
        if (!includeFixtures && FIXTURE_DIR_NAMES.has(entry.name)) continue;
        if (depth < MAX_DEPTH) {
          stack.push({ dir: entryAbs, rel: entryRel, depth: depth + 1 });
        }
      } else if (entry.isFile()) {
        files.push({ rel: toPosix(entryRel), abs: entryAbs, name: entry.name });
      }
    }
  }

  return files;
}

function createEvidenceTracker() {
  const map = new Map();
  return {
    add(key, fileRel) {
      if (!map.has(key)) map.set(key, new Set());
      map.get(key).add(fileRel);
    },
    has(key) {
      return map.has(key) && map.get(key).size > 0;
    },
    toJSON() {
      const out = {};
      for (const [k, v] of [...map.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
        out[k] = [...v].sort();
      }
      return out;
    },
  };
}

function addSignal(set, value) {
  if (value) set.add(value);
}

function collectPackageJsonDeps(pkg) {
  if (!pkg || typeof pkg !== 'object') return new Set();
  const names = new Set();
  for (const field of ['dependencies', 'devDependencies', 'peerDependencies', 'optionalDependencies']) {
    const block = pkg[field];
    if (block && typeof block === 'object') {
      for (const dep of Object.keys(block)) {
        names.add(dep.toLowerCase());
      }
    }
  }
  return names;
}

export function detectStack(repoPath, options = {}) {
  const absRepo = path.resolve(repoPath);
  if (!fs.existsSync(absRepo) || !fs.statSync(absRepo).isDirectory()) {
    throw new Error(`Repository path does not exist or is not a directory: ${absRepo}`);
  }

  const files = walkRepo(absRepo, options);
  const evidence = createEvidenceTracker();

  const languages = new Set();
  const frameworks = new Set();
  const domains = new Set();
  const datastores = new Set();
  const auth = new Set();
  const iac = new Set();
  const ai = new Set();
  const overlays = new Set();

  const addOverlay = (relOverlay, evidenceFile) => {
    overlays.add(relOverlay);
    const key = relOverlay.replace(/^overlays\//, '').replace(/\.md$/, '');
    if (evidenceFile) evidence.add(key, evidenceFile);
  };

  let hasRestSurface = false;

  for (const file of files) {
    const lowerName = file.name.toLowerCase();
    const lowerRel = file.rel.toLowerCase();
    const ext = path.extname(lowerName);

    // --- Language signals by extension / manifest ---
    if (
      lowerName === 'tsconfig.json' ||
      lowerName.startsWith('tsconfig.') ||
      ext === '.ts' ||
      ext === '.tsx' ||
      ext === '.mts' ||
      ext === '.cts' ||
      lowerName === 'deno.json' ||
      lowerName === 'deno.jsonc'
    ) {
      addSignal(languages, 'typescript');
      addOverlay('overlays/languages/typescript.md', file.rel);
    }

    if (
      lowerName === 'package.json' ||
      ext === '.js' ||
      ext === '.jsx' ||
      ext === '.mjs' ||
      ext === '.cjs'
    ) {
      addSignal(languages, 'javascript');
      // TypeScript overlay covers JS/TS Node runtimes when JS/TS code or package.json is present
      if (lowerName === 'package.json' || ext === '.mjs' || ext === '.js' || ext === '.jsx') {
        addOverlay('overlays/languages/typescript.md', file.rel);
      }
    }

    if (
      lowerName === 'pyproject.toml' ||
      lowerName === 'setup.py' ||
      lowerName === 'pipfile' ||
      /^requirements.*\.txt$/.test(lowerName) ||
      ext === '.py'
    ) {
      addSignal(languages, 'python');
      addOverlay('overlays/languages/python.md', file.rel);
    }

    if (lowerName === 'go.mod' || ext === '.go') {
      addSignal(languages, 'go');
      addOverlay('overlays/languages/go.md', file.rel);
    }

    if (lowerName === 'cargo.toml' || ext === '.rs') {
      addSignal(languages, 'rust');
      addOverlay('overlays/languages/rust.md', file.rel);
    }

    if (ext === '.csproj' || ext === '.sln' || ext === '.cs') {
      addSignal(languages, 'csharp');
      addOverlay('overlays/languages/csharp.md', file.rel);
    }

    if (
      lowerName === 'pom.xml' ||
      lowerName === 'build.gradle' ||
      lowerName === 'build.gradle.kts' ||
      ext === '.java'
    ) {
      addSignal(languages, 'java');
      addOverlay('overlays/languages/java.md', file.rel);
    }

    // --- Framework & Platform config files ---
    if (/^next\.config\.(js|mjs|cjs|ts)$/.test(lowerName)) {
      addSignal(frameworks, 'nextjs');
      addOverlay('overlays/frameworks/nextjs.md', file.rel);
      hasRestSurface = true;
    }

    if (lowerName === 'manage.py') {
      addSignal(frameworks, 'django');
      addOverlay('overlays/frameworks/fastapi-django.md', file.rel);
      hasRestSurface = true;
    }

    if (
      lowerName === 'wrangler.toml' ||
      lowerName === 'wrangler.json' ||
      lowerName === 'wrangler.jsonc'
    ) {
      addSignal(frameworks, 'cloudflare-workers');
      addSignal(iac, 'cloudflare-wrangler');
      addOverlay('overlays/frameworks/cloudflare-workers.md', file.rel);
      const text = safeReadText(file.abs);
      if (/d1_databases/i.test(text)) addSignal(datastores, 'cloudflare-d1');
      if (/kv_namespaces/i.test(text)) addSignal(datastores, 'cloudflare-kv');
      if (/r2_buckets/i.test(text)) addSignal(datastores, 'cloudflare-r2');
      if (/durable_objects/i.test(text)) addSignal(datastores, 'cloudflare-durable-objects');
      if (/\bai\b\s*[:=]/i.test(text)) {
        addSignal(ai, 'cloudflare-workers-ai');
        addSignal(domains, 'ai-llm-mcp');
        addOverlay('overlays/domains/ai-llm-mcp.md', file.rel);
      }
      hasRestSurface = true;
    }

    if (
      lowerName === 'serverless.yml' ||
      lowerName === 'serverless.yaml' ||
      lowerName === 'samconfig.toml' ||
      lowerName === 'cdk.json' ||
      /^sst\.config\.(ts|js|mjs)$/.test(lowerName)
    ) {
      addSignal(frameworks, 'aws-serverless');
      addSignal(iac, lowerName === 'cdk.json' ? 'aws-cdk' : 'aws-serverless');
      addOverlay('overlays/frameworks/aws-serverless.md', file.rel);
    }

    if (
      lowerName === 'dockerfile' ||
      lowerName.startsWith('dockerfile.') ||
      lowerName.endsWith('.dockerfile') ||
      /^(docker-)?compose(\..+)?\.ya?ml$/.test(lowerName) ||
      lowerName === 'chart.yaml' ||
      lowerName === 'helmfile.yaml'
    ) {
      addSignal(frameworks, 'kubernetes-docker');
      addSignal(iac, lowerName.includes('chart') || lowerName.includes('helm') ? 'helm' : 'docker');
      addOverlay('overlays/frameworks/kubernetes-docker.md', file.rel);
    }

    // --- CI/CD & Supply Chain signals ---
    if (
      lowerRel.startsWith('.github/workflows/') &&
      (ext === '.yml' || ext === '.yaml')
    ) {
      addSignal(domains, 'cicd-supply-chain');
      addSignal(iac, 'github-actions');
      addOverlay('overlays/domains/cicd-supply-chain.md', file.rel);
    }

    if (
      lowerName === '.gitlab-ci.yml' ||
      lowerName === 'jenkinsfile' ||
      lowerRel === '.circleci/config.yml' ||
      lowerName === 'azure-pipelines.yml' ||
      lowerName === 'bitbucket-pipelines.yml'
    ) {
      addSignal(domains, 'cicd-supply-chain');
      addSignal(iac, 'ci-pipeline');
      addOverlay('overlays/domains/cicd-supply-chain.md', file.rel);
    }

    // --- API / Schema / Datastore files ---
    if (ext === '.graphql' || ext === '.gql' || ext === '.proto') {
      addSignal(domains, 'api-rest-graphql');
      addOverlay('overlays/domains/api-rest-graphql.md', file.rel);
    }

    if (/^(openapi|swagger)(\..+)?\.(ya?ml|json)$/.test(lowerName)) {
      addSignal(domains, 'api-rest-graphql');
      addOverlay('overlays/domains/api-rest-graphql.md', file.rel);
    }

    if (lowerName === 'schema.prisma' || ext === '.prisma') {
      addSignal(datastores, 'prisma');
      const text = safeReadText(file.abs);
      if (/postgresql/i.test(text)) addSignal(datastores, 'postgresql');
      if (/mysql/i.test(text)) addSignal(datastores, 'mysql');
      if (/sqlite/i.test(text)) addSignal(datastores, 'sqlite');
      if (/mongodb/i.test(text)) addSignal(datastores, 'mongodb');
      if (/\b(tenantId|tenant_id|organizationId|organization_id|orgId|org_id|workspaceId|workspace_id)\b/.test(text)) {
        addSignal(domains, 'multi-tenant-saas');
        addOverlay('overlays/domains/multi-tenant-saas.md', file.rel);
      }
    }

    if (ext === '.sql') {
      const text = safeReadText(file.abs);
      if (/ENABLE\s+ROW\s+LEVEL\s+SECURITY|CREATE\s+POLICY|\btenant_id\b|\borganization_id\b/i.test(text)) {
        addSignal(domains, 'multi-tenant-saas');
        addOverlay('overlays/domains/multi-tenant-saas.md', file.rel);
      }
    }

    if (ext === '.tf') {
      addSignal(iac, 'terraform');
      const text = safeReadText(file.abs);
      if (/aws_lambda_function|aws_apigateway|aws_iam_role|aws_dynamodb_table|aws_s3_bucket/i.test(text)) {
        addSignal(frameworks, 'aws-serverless');
        addOverlay('overlays/frameworks/aws-serverless.md', file.rel);
      }
      if (/kubernetes_|helm_release|aws_eks_cluster/i.test(text)) {
        addSignal(frameworks, 'kubernetes-docker');
        addOverlay('overlays/frameworks/kubernetes-docker.md', file.rel);
      }
    }

    if (ext === '.yml' || ext === '.yaml') {
      if (!lowerRel.startsWith('.github/')) {
        const text = safeReadText(file.abs, 32 * 1024);
        if (/^apiVersion:\s*.+/m.test(text) && /^kind:\s*(Deployment|StatefulSet|DaemonSet|Pod|Ingress|Service|ClusterRole|Role|CronJob|Job)\b/m.test(text)) {
          addSignal(frameworks, 'kubernetes-docker');
          addSignal(iac, 'kubernetes');
          addOverlay('overlays/frameworks/kubernetes-docker.md', file.rel);
        }
        if (/AWSTemplateFormatVersion|AWS::Serverless::|AWS::Lambda::Function/.test(text)) {
          addSignal(frameworks, 'aws-serverless');
          addSignal(iac, 'aws-sam-cloudformation');
          addOverlay('overlays/frameworks/aws-serverless.md', file.rel);
        }
      }
    }

    // --- Manifest Deep Inspection ---
    if (lowerName === 'package.json') {
      const pkg = safeParseJson(safeReadText(file.abs));
      const deps = collectPackageJsonDeps(pkg);

      if (deps.has('typescript') || deps.has('ts-node') || deps.has('tsx')) {
        addSignal(languages, 'typescript');
        addOverlay('overlays/languages/typescript.md', file.rel);
      }
      if (deps.has('next')) {
        addSignal(frameworks, 'nextjs');
        addOverlay('overlays/frameworks/nextjs.md', file.rel);
        hasRestSurface = true;
      }
      if (deps.has('express') || deps.has('fastify') || deps.has('hono') || deps.has('@nestjs/core')) {
        for (const fw of ['express', 'fastify', 'hono']) {
          if (deps.has(fw)) addSignal(frameworks, fw);
        }
        if (deps.has('@nestjs/core')) addSignal(frameworks, 'nestjs');
        addOverlay('overlays/frameworks/express-fastify-hono.md', file.rel);
        hasRestSurface = true;
      }
      if (deps.has('wrangler') || deps.has('@cloudflare/workers-types') || deps.has('@cloudflare/next-on-pages') || deps.has('@opennextjs/cloudflare')) {
        addSignal(frameworks, 'cloudflare-workers');
        addOverlay('overlays/frameworks/cloudflare-workers.md', file.rel);
      }
      if (
        deps.has('aws-cdk-lib') ||
        deps.has('serverless') ||
        deps.has('sst') ||
        [...deps].some((d) => d.startsWith('@aws-sdk/') || d === 'aws-lambda' || d === '@types/aws-lambda')
      ) {
        addSignal(frameworks, 'aws-serverless');
        addOverlay('overlays/frameworks/aws-serverless.md', file.rel);
      }

      // Auth
      for (const dep of deps) {
        if (
          [
            'next-auth',
            'jsonwebtoken',
            'jose',
            'passport',
            'openid-client',
            'jwks-rsa',
            'better-auth',
            'lucia',
            'auth0',
            '@auth0/nextjs-auth0',
            '@clerk/nextjs',
            '@clerk/backend',
            '@supabase/supabase-js',
            'firebase-admin',
          ].includes(dep) ||
          dep.startsWith('@auth/') ||
          dep.startsWith('@clerk/') ||
          dep.startsWith('passport-')
        ) {
          addSignal(auth, dep);
          addSignal(domains, 'auth-oidc-jwt');
          addOverlay('overlays/domains/auth-oidc-jwt.md', file.rel);
        }
      }

      // AI / LLM / MCP
      for (const dep of deps) {
        if (
          [
            'openai',
            '@anthropic-ai/sdk',
            '@google/genai',
            '@google/generative-ai',
            'ai',
            'langchain',
            'llamaindex',
            '@modelcontextprotocol/sdk',
            'ollama',
            '@aws-sdk/client-bedrock-runtime',
          ].includes(dep) ||
          dep.startsWith('@ai-sdk/') ||
          dep.startsWith('@langchain/')
        ) {
          addSignal(ai, dep);
          addSignal(domains, 'ai-llm-mcp');
          addOverlay('overlays/domains/ai-llm-mcp.md', file.rel);
        }
      }

      // Multi-tenant / SaaS billing
      if (deps.has('stripe') || deps.has('@stripe/stripe-js') || deps.has('@clerk/nextjs') || deps.has('@workos-inc/node')) {
        addSignal(domains, 'multi-tenant-saas');
        addOverlay('overlays/domains/multi-tenant-saas.md', file.rel);
      }

      // API (GraphQL / tRPC / OpenAPI)
      for (const dep of deps) {
        if (
          dep === 'graphql' ||
          dep === 'apollo-server' ||
          dep === 'graphql-yoga' ||
          dep.startsWith('@apollo/') ||
          dep.startsWith('@trpc/') ||
          dep === 'swagger-ui-express' ||
          dep === '@fastify/swagger'
        ) {
          addSignal(domains, 'api-rest-graphql');
          addOverlay('overlays/domains/api-rest-graphql.md', file.rel);
        }
      }

      // Datastores
      for (const [dep, store] of [
        ['prisma', 'prisma'],
        ['@prisma/client', 'prisma'],
        ['drizzle-orm', 'drizzle'],
        ['pg', 'postgresql'],
        ['postgres', 'postgresql'],
        ['mysql2', 'mysql'],
        ['mongodb', 'mongodb'],
        ['mongoose', 'mongodb'],
        ['ioredis', 'redis'],
        ['redis', 'redis'],
        ['better-sqlite3', 'sqlite'],
        ['@aws-sdk/client-dynamodb', 'dynamodb'],
      ]) {
        if (deps.has(dep)) addSignal(datastores, store);
      }
    }

    if (lowerName === 'pyproject.toml' || /^requirements.*\.txt$/.test(lowerName) || lowerName === 'pipfile') {
      const text = safeReadText(file.abs).toLowerCase();
      if (/\bfastapi\b/.test(text)) {
        addSignal(frameworks, 'fastapi');
        addOverlay('overlays/frameworks/fastapi-django.md', file.rel);
        hasRestSurface = true;
      }
      if (/\bdjango\b/.test(text)) {
        addSignal(frameworks, 'django');
        addOverlay('overlays/frameworks/fastapi-django.md', file.rel);
        hasRestSurface = true;
      }
      if (/\bboto3\b|\bmangum\b|\baws-lambda-powertools\b/.test(text)) {
        addSignal(frameworks, 'aws-serverless');
        addOverlay('overlays/frameworks/aws-serverless.md', file.rel);
      }
      if (/\b(pyjwt|python-jose|authlib|djangorestframework-simplejwt|django-allauth|fastapi-users)\b/.test(text)) {
        addSignal(auth, 'python-auth');
        addSignal(domains, 'auth-oidc-jwt');
        addOverlay('overlays/domains/auth-oidc-jwt.md', file.rel);
      }
      if (/\b(openai|anthropic|google-genai|langchain|llama-index|mcp|fastmcp|litellm|vllm|transformers)\b/.test(text)) {
        addSignal(ai, 'python-llm');
        addSignal(domains, 'ai-llm-mcp');
        addOverlay('overlays/domains/ai-llm-mcp.md', file.rel);
      }
      if (/\b(strawberry-graphql|graphene|ariadne)\b/.test(text)) {
        addSignal(domains, 'api-rest-graphql');
        addOverlay('overlays/domains/api-rest-graphql.md', file.rel);
      }
      if (/\b(sqlalchemy|psycopg|asyncpg)\b/.test(text)) addSignal(datastores, 'postgresql');
      if (/\bredis\b/.test(text)) addSignal(datastores, 'redis');
      if (/\bpymongo\b|\bmotor\b/.test(text)) addSignal(datastores, 'mongodb');
    }

    if (lowerName === 'go.mod') {
      const text = safeReadText(file.abs).toLowerCase();
      if (/golang-jwt|coreos\/go-oidc|oauth2/.test(text)) {
        addSignal(auth, 'go-auth');
        addSignal(domains, 'auth-oidc-jwt');
        addOverlay('overlays/domains/auth-oidc-jwt.md', file.rel);
      }
      if (/aws-lambda-go|aws-sdk-go/.test(text)) {
        addSignal(frameworks, 'aws-serverless');
        addOverlay('overlays/frameworks/aws-serverless.md', file.rel);
      }
      if (/gqlgen|graphql-go|gin-gonic|labstack\/echo|gofiber|go-chi/.test(text)) {
        hasRestSurface = true;
        addSignal(domains, 'api-rest-graphql');
        addOverlay('overlays/domains/api-rest-graphql.md', file.rel);
      }
      if (/openai-go|anthropic-sdk-go|mcp-go|langchaingo/.test(text)) {
        addSignal(ai, 'go-llm');
        addSignal(domains, 'ai-llm-mcp');
        addOverlay('overlays/domains/ai-llm-mcp.md', file.rel);
      }
      if (/pgx|lib\/pq|gorm\.io/.test(text)) addSignal(datastores, 'postgresql');
      if (/go-redis/.test(text)) addSignal(datastores, 'redis');
    }

    if (lowerName === 'cargo.toml') {
      const text = safeReadText(file.abs).toLowerCase();
      if (/\b(axum|actix-web|rocket|warp|async-graphql)\b/.test(text)) {
        hasRestSurface = true;
        addSignal(domains, 'api-rest-graphql');
        addOverlay('overlays/domains/api-rest-graphql.md', file.rel);
      }
      if (/\b(jsonwebtoken|openidconnect|oauth2)\b/.test(text)) {
        addSignal(auth, 'rust-auth');
        addSignal(domains, 'auth-oidc-jwt');
        addOverlay('overlays/domains/auth-oidc-jwt.md', file.rel);
      }
      if (/\b(lambda_runtime|lambda_http|aws-sdk-)\b/.test(text)) {
        addSignal(frameworks, 'aws-serverless');
        addOverlay('overlays/frameworks/aws-serverless.md', file.rel);
      }
      if (/\b(worker)\b/.test(text) && /workers-rs|cloudflare/.test(text)) {
        addSignal(frameworks, 'cloudflare-workers');
        addOverlay('overlays/frameworks/cloudflare-workers.md', file.rel);
      }
      if (/\b(async-openai|rmcp|rig-core)\b/.test(text)) {
        addSignal(ai, 'rust-llm');
        addSignal(domains, 'ai-llm-mcp');
        addOverlay('overlays/domains/ai-llm-mcp.md', file.rel);
      }
      if (/\b(sqlx|diesel|sea-orm|tokio-postgres)\b/.test(text)) addSignal(datastores, 'postgresql');
      if (/\bredis\b/.test(text)) addSignal(datastores, 'redis');
    }

    if (ext === '.csproj') {
      const text = safeReadText(file.abs);
      if (/Microsoft\.NET\.Sdk\.Web|Microsoft\.AspNetCore/i.test(text)) {
        addSignal(frameworks, 'aspnet-core');
        addOverlay('overlays/frameworks/aspnet-core.md', file.rel);
        hasRestSurface = true;
      }
      if (/Authentication\.JwtBearer|Authentication\.OpenIdConnect|Microsoft\.Identity\.Web/i.test(text)) {
        addSignal(auth, 'aspnet-identity-jwt');
        addSignal(domains, 'auth-oidc-jwt');
        addOverlay('overlays/domains/auth-oidc-jwt.md', file.rel);
      }
      if (/Amazon\.Lambda|AWSSDK\./i.test(text)) {
        addSignal(frameworks, 'aws-serverless');
        addOverlay('overlays/frameworks/aws-serverless.md', file.rel);
      }
      if (/Microsoft\.SemanticKernel|OpenAI|ModelContextProtocol/i.test(text)) {
        addSignal(ai, 'dotnet-llm');
        addSignal(domains, 'ai-llm-mcp');
        addOverlay('overlays/domains/ai-llm-mcp.md', file.rel);
      }
      if (/HotChocolate|Swashbuckle|NSwag/i.test(text)) {
        addSignal(domains, 'api-rest-graphql');
        addOverlay('overlays/domains/api-rest-graphql.md', file.rel);
      }
      if (/EntityFrameworkCore|Npgsql|Dapper/i.test(text)) addSignal(datastores, 'sql-efcore');
    }

    if (lowerName === 'pom.xml' || lowerName === 'build.gradle' || lowerName === 'build.gradle.kts') {
      const text = safeReadText(file.abs);
      if (/org\.springframework\.boot|spring-boot-starter/i.test(text)) {
        addSignal(frameworks, 'spring-boot');
        addOverlay('overlays/frameworks/spring-boot.md', file.rel);
        hasRestSurface = true;
      }
      if (/spring-boot-starter-security|spring-boot-starter-oauth2|jjwt|java-jwt|keycloak/i.test(text)) {
        addSignal(auth, 'spring-security-oidc');
        addSignal(domains, 'auth-oidc-jwt');
        addOverlay('overlays/domains/auth-oidc-jwt.md', file.rel);
      }
      if (/aws-lambda-java|software\.amazon\.awssdk/i.test(text)) {
        addSignal(frameworks, 'aws-serverless');
        addOverlay('overlays/frameworks/aws-serverless.md', file.rel);
      }
      if (/spring-ai|langchain4j|openai-java/i.test(text)) {
        addSignal(ai, 'java-llm');
        addSignal(domains, 'ai-llm-mcp');
        addOverlay('overlays/domains/ai-llm-mcp.md', file.rel);
      }
      if (/spring-boot-starter-graphql|graphql-java|springdoc-openapi/i.test(text)) {
        addSignal(domains, 'api-rest-graphql');
        addOverlay('overlays/domains/api-rest-graphql.md', file.rel);
      }
      if (/postgresql|hibernate|spring-boot-starter-data-jpa/i.test(text)) addSignal(datastores, 'jpa-sql');
      if (/spring-boot-starter-data-redis|lettuce|jedis/i.test(text)) addSignal(datastores, 'redis');
    }

    // Light code scan for AI/MCP/multi-tenant cues in route/API files
    if (
      (ext === '.ts' || ext === '.tsx' || ext === '.js' || ext === '.py' || ext === '.go' || ext === '.cs' || ext === '.java') &&
      /(route|api|handler|controller|middleware|auth|agent|mcp|llm|chat|tenant)/i.test(file.rel)
    ) {
      const snippet = safeReadText(file.abs, 16 * 1024);
      if (/\b(tenantId|tenant_id|organizationId|organization_id|workspaceId)\b/.test(snippet)) {
        addSignal(domains, 'multi-tenant-saas');
        addOverlay('overlays/domains/multi-tenant-saas.md', file.rel);
      }
      if (/\b(createOpenAI|new OpenAI|new Anthropic|streamText|generateText|McpServer|FastMCP)\b/.test(snippet)) {
        addSignal(ai, 'llm-client-usage');
        addSignal(domains, 'ai-llm-mcp');
        addOverlay('overlays/domains/ai-llm-mcp.md', file.rel);
      }
      if (/\b(jwtVerify|jsonwebtoken|verifyIdToken|getServerSession|OAuth2PasswordBearer|JwtBearerDefaults)\b/.test(snippet)) {
        addSignal(auth, 'jwt-session-usage');
        addSignal(domains, 'auth-oidc-jwt');
        addOverlay('overlays/domains/auth-oidc-jwt.md', file.rel);
      }
    }
  }

  // If any web/API framework was detected, include REST/GraphQL API overlay
  if (hasRestSurface && !overlays.has('overlays/domains/api-rest-graphql.md')) {
    addSignal(domains, 'api-rest-graphql');
    addOverlay('overlays/domains/api-rest-graphql.md', '(inferred from web/API framework)');
  }

  const orderedOverlays = [
    ...OVERLAY_CATALOG.languages,
    ...OVERLAY_CATALOG.frameworks,
    ...OVERLAY_CATALOG.domains,
  ].filter((o) => overlays.has(o));

  return {
    repoPath: absRepo,
    scannedFiles: files.length,
    detected: {
      languages: [...languages].sort(),
      frameworks: [...frameworks].sort(),
      domains: [...domains].sort(),
      datastores: [...datastores].sort(),
      auth: [...auth].sort(),
      iac: [...iac].sort(),
      ai: [...ai].sort(),
    },
    overlays: orderedOverlays,
    overlayPaths: orderedOverlays.map((rel) => path.join(SKILL_ROOT, rel)),
    evidence: evidence.toJSON(),
  };
}

function main() {
  const args = process.argv.slice(2);
  const includeFixtures = args.includes('--include-fixtures');
  const positional = args.filter((a) => !a.startsWith('--'));
  const targetRepo = positional[0];

  if (!targetRepo || args.includes('--help') || args.includes('-h')) {
    console.error('Usage: node detect-stack.mjs <repo-path> [--include-fixtures]');
    process.exit(targetRepo ? 0 : 1);
  }

  try {
    const result = detectStack(targetRepo, { includeFixtures });
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
  } catch (err) {
    console.error(`Error: ${err.message}`);
    process.exit(1);
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === __filename) {
  main();
}
