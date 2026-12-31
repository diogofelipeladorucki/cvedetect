import fs from 'node:fs';
import path from 'node:path';
import type { Subproject } from './types.js';

const IGNORED_DIRS = new Set([
  '.git',
  'node_modules',
  'vendor',
  'dist',
  'build',
  '.next',
  '.nuxt',
  'out',
  'target',
  '__pycache__',
  '.venv',
  'venv',
  'storage',
  'coverage',
  '.idea',
  '.vscode',
  '.dart_tool',
  '.gradle',
  'apk',
]);

const MANIFEST_FILES = new Set([
  'composer.json',
  'composer.lock',
  'package.json',
  'package-lock.json',
  'pnpm-lock.yaml',
  'yarn.lock',
  'pubspec.yaml',
  'pubspec.lock',
  'requirements.txt',
  'pyproject.toml',
  'poetry.lock',
  'go.mod',
  'Cargo.toml',
  'pom.xml',
  'build.gradle',
  'Gemfile',
  'Dockerfile',
  'docker-compose.yml',
  'docker-compose.yaml',
]);

const STATIC_HTML_IGNORE_NAMES = new Set(['public', 'web', 'src', 'resources', 'assets', 'docs', 'template', 'templates']);

function readJsonSafe(filePath: string): Record<string, any> | null {
  try {
    return JSON.parse(fs.readFileSync(filePath, 'utf8'));
  } catch {
    return null;
  }
}

function inferStacks(dirPath: string, manifests: string[]): string[] {
  const stacks = new Set<string>();

  if (manifests.includes('composer.json') || manifests.includes('composer.lock')) {
    const composer = readJsonSafe(path.join(dirPath, 'composer.json'));
    const allDeps = { ...(composer?.require ?? {}), ...(composer?.['require-dev'] ?? {}) };
    if (allDeps['laravel/framework']) {
      stacks.add('Laravel');
    } else if (allDeps['symfony/framework-bundle']) {
      stacks.add('Symfony');
    } else {
      stacks.add('PHP');
    }
  }

  if (
    manifests.includes('package.json') ||
    manifests.includes('package-lock.json') ||
    manifests.includes('pnpm-lock.yaml') ||
    manifests.includes('yarn.lock')
  ) {
    const pkg = readJsonSafe(path.join(dirPath, 'package.json'));
    const allDeps = { ...(pkg?.dependencies ?? {}), ...(pkg?.devDependencies ?? {}) };
    if (allDeps['next']) stacks.add('Next.js');
    else if (allDeps['react']) stacks.add('React');
    else if (allDeps['vue']) stacks.add('Vue');
    else if (allDeps['@angular/core']) stacks.add('Angular');
    else if (allDeps['express'] || allDeps['fastify'] || allDeps['@nestjs/core']) stacks.add('Node.js API');
    else stacks.add('Node.js');
  }

  if (manifests.includes('pubspec.yaml') || manifests.includes('pubspec.lock')) {
    try {
      const pubspec = fs.readFileSync(path.join(dirPath, 'pubspec.yaml'), 'utf8');
      if (/^\s*flutter\s*:/m.test(pubspec) || /sdk:\s*flutter/i.test(pubspec)) {
        stacks.add('Flutter');
      } else {
        stacks.add('Dart');
      }
    } catch {
      stacks.add('Dart');
    }
  }
  if (manifests.includes('index.html') && stacks.size === 0) {
    stacks.add('HTML/JS');
  }
  if (manifests.includes('requirements.txt') || manifests.includes('pyproject.toml') || manifests.includes('poetry.lock')) {
    stacks.add('Python');
  }
  if (manifests.includes('go.mod')) stacks.add('Go');
  if (manifests.includes('Cargo.toml')) stacks.add('Rust');
  if (manifests.includes('pom.xml') || manifests.includes('build.gradle')) stacks.add('Java');
  if (manifests.includes('Gemfile')) stacks.add('Ruby');
  if (manifests.includes('Dockerfile') || manifests.includes('docker-compose.yml') || manifests.includes('docker-compose.yaml')) {
    stacks.add('Docker');
  }

  return Array.from(stacks);
}

export function detectSubprojects(rootDir: string, maxDepth = 4): Subproject[] {
  const results: Subproject[] = [];

  function walk(currentDir: string, depth: number) {
    if (depth > maxDepth) return;
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(currentDir, { withFileTypes: true });
    } catch {
      return;
    }

    const manifests = entries
      .filter((e) => e.isFile() && MANIFEST_FILES.has(e.name))
      .map((e) => e.name);

    const hasIndexHtml =
      manifests.length === 0 &&
      entries.some((e) => e.isFile() && e.name === 'index.html') &&
      !STATIC_HTML_IGNORE_NAMES.has(path.basename(currentDir).toLowerCase());

    if (hasIndexHtml) {
      manifests.push('index.html');
    }

    if (manifests.length > 0) {
      const relPath = path.relative(rootDir, currentDir).replace(/\\/g, '/') || '.';
      const stacks = inferStacks(currentDir, manifests);
      results.push({
        path: relPath,
        name: relPath === '.' ? path.basename(rootDir) : relPath,
        stacks,
        manifests,
      });

      // Avoid treating internal web/public folders of a leaf framework project as separate subprojects
      if (manifests.includes('pubspec.yaml') || manifests.includes('composer.json')) {
        return;
      }
    }

    for (const entry of entries) {
      if (entry.isDirectory() && !IGNORED_DIRS.has(entry.name)) {
        walk(path.join(currentDir, entry.name), depth + 1);
      }
    }
  }

  walk(rootDir, 0);

  // Sort root first, then alphabetically
  return results.sort((a, b) => {
    if (a.path === '.') return -1;
    if (b.path === '.') return 1;
    return a.path.localeCompare(b.path);
  });
}

export function mapFileToSubproject(filePath: string, subprojects: Subproject[]): string {
  const normalized = filePath.replace(/\\/g, '/').replace(/^\.\//, '');
  let best = '.';
  for (const sp of subprojects) {
    if (sp.path === '.') continue;
    if (normalized === sp.path || normalized.startsWith(`${sp.path}/`)) {
      if (best === '.' || sp.path.length > best.length) {
        best = sp.path;
      }
    }
  }
  return best;
}
