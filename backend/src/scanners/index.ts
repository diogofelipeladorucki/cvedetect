import crypto from 'node:crypto';
import { execFile } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { config } from '../config.js';
import { mapFileToSubproject } from '../detector.js';
import type { FindingInput, ScannerResult, Severity, Subproject, ToolStatus } from '../types.js';

const execFileAsync = promisify(execFile);

const SKIP_DIRS = [
  'node_modules',
  'vendor',
  '.git',
  'dist',
  'build',
  '.next',
  '.nuxt',
  'storage',
  'coverage',
  '__pycache__',
  '.venv',
  'venv',
  '.dart_tool',
  '.gradle',
  'apk',
  'ios/Pods',
  'android/.gradle',
];

function isTrivyDbFresh(): boolean {
  try {
    const metaPath = path.join(os.homedir(), '.cache', 'trivy', 'db', 'metadata.json');
    if (!fs.existsSync(metaPath)) return false;
    const meta = JSON.parse(fs.readFileSync(metaPath, 'utf8'));
    if (!meta?.NextUpdate) return false;
    return Date.now() < Date.parse(meta.NextUpdate);
  } catch {
    return false;
  }
}

function makeFingerprint(parts: Array<string | number | null | undefined>): string {
  return crypto
    .createHash('sha256')
    .update(parts.map((p) => String(p ?? '')).join('|'))
    .digest('hex')
    .slice(0, 32);
}

function normalizeSeverity(raw?: string): Severity {
  const s = (raw ?? '').toUpperCase();
  if (s === 'CRITICAL') return 'CRITICAL';
  if (s === 'HIGH' || s === 'ERROR') return 'HIGH';
  if (s === 'MEDIUM' || s === 'WARNING' || s === 'MODERATE') return 'MEDIUM';
  if (s === 'LOW') return 'LOW';
  return 'INFO';
}

function toRelPath(targetDir: string, filePath: string): string {
  if (!filePath) return '.';
  if (path.isAbsolute(filePath)) {
    return path.relative(targetDir, filePath).replace(/\\/g, '/') || '.';
  }
  return filePath.replace(/\\/g, '/').replace(/^\.\//, '') || '.';
}

function buildPackageRecommendation(
  target: string,
  pkgName: string,
  fixedVersion: string | null,
  subproject: string
): string {
  const t = target.toLowerCase();
  const dirHint = subproject === '.' ? '' : `cd ${subproject} && `;

  if (!fixedVersion) {
    return `Nenhuma versão corrigida publicada ainda para ${pkgName}. Avalie mitigações, alternativas ou monitore atualizações.`;
  }

  const firstFixed = fixedVersion.split(',')[0].trim();

  if (t.includes('composer')) {
    return `${dirHint}composer require ${pkgName}:^${firstFixed} --with-all-dependencies`;
  }
  if (t.includes('pnpm-lock')) {
    return `${dirHint}pnpm up ${pkgName}@^${firstFixed}`;
  }
  if (t.includes('yarn.lock')) {
    return `${dirHint}yarn upgrade ${pkgName}@^${firstFixed}`;
  }
  if (t.includes('package-lock') || t.includes('package.json')) {
    return `${dirHint}npm install ${pkgName}@${firstFixed}`;
  }
  if (t.includes('requirements') || t.includes('poetry') || t.includes('pipfile')) {
    return `${dirHint}pip install "${pkgName}>=${firstFixed}"`;
  }
  if (t.includes('go.mod') || t.includes('go.sum')) {
    const ver = firstFixed.startsWith('v') ? firstFixed : `v${firstFixed}`;
    return `${dirHint}go get ${pkgName}@${ver} && go mod tidy`;
  }
  if (t.includes('pubspec')) {
    return `${dirHint}flutter pub upgrade ${pkgName}`;
  }
  if (t.includes('cargo.lock') || t.includes('cargo.toml')) {
    return `${dirHint}cargo update -p ${pkgName}`;
  }
  return `Atualize ${pkgName} para a versão ${firstFixed} ou superior.`;
}

async function checkTool(name: string, cmd: string, args: string[], license: string): Promise<ToolStatus> {
  try {
    const { stdout, stderr } = await execFileAsync(cmd, args, { timeout: 5000 });
    const firstLine = `${stdout}\n${stderr}`.trim().split('\n')[0] ?? 'installed';
    return { name, license, available: true, version: firstLine.trim().slice(0, 80) };
  } catch {
    return { name, license, available: false, version: 'não disponível' };
  }
}

export async function getToolsStatus(): Promise<ToolStatus[]> {
  return Promise.all([
    checkTool('Trivy', 'trivy', ['--version'], 'Apache-2.0'),
    checkTool('Gitleaks', 'gitleaks', ['version'], 'MIT'),
    checkTool('Opengrep', 'opengrep', ['--version'], 'LGPL-2.1'),
  ]);
}

async function runTrivyTarget(
  rootDir: string,
  scanDir: string,
  subprojects: Subproject[],
  scanners: 'vuln' | 'misconfig'
): Promise<FindingInput[]> {
  const outFile = path.join(os.tmpdir(), `trivy-${crypto.randomUUID()}.json`);
  try {
    const skipArgs = SKIP_DIRS.flatMap((d) => ['--skip-dirs', `**/${d}`]);
    const dbArgs = isTrivyDbFresh() ? ['--skip-db-update', '--skip-check-update'] : [];
    await execFileAsync(
      'trivy',
      [
        'fs',
        '--scanners',
        scanners,
        '--format',
        'json',
        '--output',
        outFile,
        '--quiet',
        '--no-progress',
        '--timeout',
        '3m',
        ...dbArgs,
        ...skipArgs,
        scanDir,
      ],
      { timeout: 200_000, maxBuffer: 50 * 1024 * 1024 }
    );

    if (!fs.existsSync(outFile)) return [];
    const raw = JSON.parse(fs.readFileSync(outFile, 'utf8'));
    const findings: FindingInput[] = [];

    for (const res of raw.Results ?? []) {
      const targetPath = path.isAbsolute(res.Target ?? '')
        ? res.Target
        : path.join(scanDir, res.Target ?? '.');
      const relTarget = toRelPath(rootDir, targetPath);
      const subproject = mapFileToSubproject(relTarget, subprojects);

      for (const v of res.Vulnerabilities ?? []) {
        const ruleId = v.VulnerabilityID ?? 'UNKNOWN-CVE';
        const pkgName = v.PkgName ?? null;
        const installedVersion = v.InstalledVersion ?? null;
        const fixedVersion = v.FixedVersion ?? null;
        findings.push({
          subproject,
          category: 'cve',
          severity: normalizeSeverity(v.Severity),
          scanner: 'trivy',
          ruleId,
          title: v.Title || `${ruleId} em ${pkgName ?? 'dependência'}`,
          description: v.Description || 'Vulnerabilidade conhecida em dependência do projeto.',
          filePath: relTarget,
          lineNumber: null,
          packageName: pkgName,
          installedVersion,
          fixedVersion,
          recommendation: buildPackageRecommendation(relTarget, pkgName ?? 'pacote', fixedVersion, subproject),
          referenceUrl: v.PrimaryURL ?? (Array.isArray(v.References) ? v.References[0] : null) ?? null,
          fingerprint: makeFingerprint(['trivy', 'cve', relTarget, ruleId, pkgName, installedVersion]),
        });
      }

      for (const m of res.Misconfigurations ?? []) {
        const ruleId = m.ID ?? m.AVDID ?? 'MISCONFIG';
        const line = m.CauseMetadata?.StartLine ?? null;
        findings.push({
          subproject,
          category: 'iac',
          severity: normalizeSeverity(m.Severity),
          scanner: 'trivy',
          ruleId,
          title: m.Title || ruleId,
          description: m.Description || m.Message || 'Configuração insegura detectada.',
          filePath: relTarget,
          lineNumber: typeof line === 'number' ? line : null,
          packageName: null,
          installedVersion: null,
          fixedVersion: null,
          recommendation: m.Resolution || 'Revise e endureça a configuração conforme boas práticas de segurança.',
          referenceUrl: m.PrimaryURL ?? null,
          fingerprint: makeFingerprint(['trivy', 'iac', relTarget, ruleId, line]),
        });
      }
    }

    return findings;
  } finally {
    fs.rmSync(outFile, { force: true });
  }
}

async function runTrivy(
  targetDir: string,
  subprojects: Subproject[]
): Promise<{ findings: FindingInput[]; result: ScannerResult }> {
  const start = Date.now();
  try {
    // Only scan subprojects that actually have dependency/IaC manifests to avoid
    // walking huge data/apk/build folders over Windows bind mounts.
    const vulnTargets = subprojects.filter((sp) =>
      sp.manifests.some((m) =>
        [
          'composer.lock',
          'package-lock.json',
          'pnpm-lock.yaml',
          'yarn.lock',
          'pubspec.lock',
          'requirements.txt',
          'poetry.lock',
          'go.mod',
          'Cargo.toml',
          'pom.xml',
          'build.gradle',
          'Gemfile',
        ].includes(m)
      )
    );

    const misconfigTargets = subprojects.filter((sp) =>
      sp.manifests.some((m) => ['Dockerfile', 'docker-compose.yml', 'docker-compose.yaml'].includes(m))
    );

    const seen = new Set<string>();
    const allFindings: FindingInput[] = [];

    const pushUnique = (items: FindingInput[]) => {
      for (const item of items) {
        if (!seen.has(item.fingerprint)) {
          seen.add(item.fingerprint);
          allFindings.push(item);
        }
      }
    };

    if (vulnTargets.length === 0) {
      pushUnique(await runTrivyTarget(targetDir, targetDir, subprojects, 'vuln'));
    } else {
      for (const sp of vulnTargets) {
        const spDir = sp.path === '.' ? targetDir : path.join(targetDir, sp.path);
        pushUnique(await runTrivyTarget(targetDir, spDir, subprojects, 'vuln'));
      }
    }

    for (const sp of misconfigTargets) {
      const spDir = sp.path === '.' ? targetDir : path.join(targetDir, sp.path);
      pushUnique(await runTrivyTarget(targetDir, spDir, subprojects, 'misconfig'));
    }

    return {
      findings: allFindings,
      result: { scanner: 'trivy', ok: true, durationMs: Date.now() - start, count: allFindings.length },
    };
  } catch (err: any) {
    return {
      findings: [],
      result: {
        scanner: 'trivy',
        ok: false,
        durationMs: Date.now() - start,
        count: 0,
        error: String(err?.stderr || err?.message || err).slice(0, 400),
      },
    };
  }
}

async function runGitleaks(
  targetDir: string,
  subprojects: Subproject[]
): Promise<{ findings: FindingInput[]; result: ScannerResult }> {
  const start = Date.now();
  const outFile = path.join(os.tmpdir(), `gitleaks-${crypto.randomUUID()}.json`);
  try {
    try {
      await execFileAsync(
        'gitleaks',
        [
          'dir',
          targetDir,
          '--report-format',
          'json',
          '--report-path',
          outFile,
          '--no-banner',
          '--redact',
          '--exit-code',
          '0',
        ],
        { timeout: 180_000, maxBuffer: 20 * 1024 * 1024 }
      );
    } catch (innerErr: any) {
      // Fallback for older gitleaks versions that use `detect --no-git`
      if (!fs.existsSync(outFile)) {
        await execFileAsync(
          'gitleaks',
          [
            'detect',
            '--no-git',
            '--source',
            targetDir,
            '--report-format',
            'json',
            '--report-path',
            outFile,
            '--no-banner',
            '--redact',
            '--exit-code',
            '0',
          ],
          { timeout: 180_000, maxBuffer: 20 * 1024 * 1024 }
        );
      } else {
        throw innerErr;
      }
    }

    if (!fs.existsSync(outFile)) {
      return {
        findings: [],
        result: { scanner: 'gitleaks', ok: true, durationMs: Date.now() - start, count: 0 },
      };
    }

    const content = fs.readFileSync(outFile, 'utf8').trim();
    const raw = content ? JSON.parse(content) : [];
    const findings: FindingInput[] = [];

    for (const item of Array.isArray(raw) ? raw : []) {
      const relFile = toRelPath(targetDir, item.File ?? '.');
      if (SKIP_DIRS.some((d) => relFile.split('/').includes(d))) continue;
      const subproject = mapFileToSubproject(relFile, subprojects);
      const ruleId = item.RuleID ?? 'secret-detected';
      const line = typeof item.StartLine === 'number' ? item.StartLine : null;

      findings.push({
        subproject,
        category: 'secret',
        severity: 'CRITICAL',
        scanner: 'gitleaks',
        ruleId,
        title: item.Description || `Segredo exposto (${ruleId})`,
        description: `Possível credencial ou chave secreta detectada em ${relFile}${line ? `:${line}` : ''} (valor ocultado por segurança).`,
        filePath: relFile,
        lineNumber: line,
        packageName: null,
        installedVersion: null,
        fixedVersion: null,
        recommendation:
          'Revogue/rotacione imediatamente essa chave, remova do código e carregue via variável de ambiente (.env fora do git).',
        referenceUrl: null,
        fingerprint: makeFingerprint(['gitleaks', relFile, ruleId, line]),
      });
    }

    return {
      findings,
      result: { scanner: 'gitleaks', ok: true, durationMs: Date.now() - start, count: findings.length },
    };
  } catch (err: any) {
    return {
      findings: [],
      result: {
        scanner: 'gitleaks',
        ok: false,
        durationMs: Date.now() - start,
        count: 0,
        error: String(err?.stderr || err?.message || err).slice(0, 400),
      },
    };
  } finally {
    fs.rmSync(outFile, { force: true });
  }
}

async function runOpengrep(
  targetDir: string,
  subprojects: Subproject[]
): Promise<{ findings: FindingInput[]; result: ScannerResult }> {
  const start = Date.now();
  try {
    if (!fs.existsSync(config.rulesDir)) {
      return {
        findings: [],
        result: {
          scanner: 'opengrep',
          ok: false,
          durationMs: Date.now() - start,
          count: 0,
          error: `Diretório de regras não encontrado: ${config.rulesDir}`,
        },
      };
    }

    const excludeArgs = SKIP_DIRS.flatMap((d) => ['--exclude', d]);
    const { stdout } = await execFileAsync(
      'opengrep',
      [
        'scan',
        '--config',
        config.rulesDir,
        '--json',
        '--quiet',
        ...excludeArgs,
        targetDir,
      ],
      { timeout: 240_000, maxBuffer: 50 * 1024 * 1024 }
    );

    const raw = stdout.trim() ? JSON.parse(stdout) : { results: [] };
    const findings: FindingInput[] = [];

    for (const r of raw.results ?? []) {
      const relFile = toRelPath(targetDir, r.path ?? '.');
      const subproject = mapFileToSubproject(relFile, subprojects);
      const rawRuleId = r.check_id ?? 'sast-rule';
      const ruleId = rawRuleId.split('.').pop() || rawRuleId;
      const line = typeof r.start?.line === 'number' ? r.start.line : null;
      const meta = r.extra?.metadata ?? {};

      findings.push({
        subproject,
        category: 'sast',
        severity: normalizeSeverity(r.extra?.severity),
        scanner: 'opengrep',
        ruleId,
        title: r.extra?.message || ruleId,
        description: `${r.extra?.message ?? 'Falha de segurança detectada no código.'}${meta.cwe ? ` (${meta.cwe})` : ''}`,
        filePath: relFile,
        lineNumber: line,
        packageName: null,
        installedVersion: null,
        fixedVersion: null,
        recommendation: meta.fix || 'Revise o trecho de código apontado e aplique sanitização/validação adequada.',
        referenceUrl: null,
        fingerprint: makeFingerprint(['opengrep', relFile, ruleId, line]),
      });
    }

    return {
      findings,
      result: { scanner: 'opengrep', ok: true, durationMs: Date.now() - start, count: findings.length },
    };
  } catch (err: any) {
    return {
      findings: [],
      result: {
        scanner: 'opengrep',
        ok: false,
        durationMs: Date.now() - start,
        count: 0,
        error: String(err?.stderr || err?.message || err).slice(0, 400),
      },
    };
  }
}

export async function runAllScanners(
  targetDir: string,
  subprojects: Subproject[]
): Promise<{ findings: FindingInput[]; scanners: ScannerResult[] }> {
  const [trivy, gitleaks, opengrep] = await Promise.all([
    runTrivy(targetDir, subprojects),
    runGitleaks(targetDir, subprojects),
    runOpengrep(targetDir, subprojects),
  ]);

  return {
    findings: [...trivy.findings, ...gitleaks.findings, ...opengrep.findings],
    scanners: [trivy.result, gitleaks.result, opengrep.result],
  };
}
