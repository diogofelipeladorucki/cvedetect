import fs from 'node:fs';
import path from 'node:path';
import cors from '@fastify/cors';
import fastifyStatic from '@fastify/static';
import Fastify from 'fastify';
import { config, resolveSafeProjectPath } from './config.js';
import { db } from './db.js';
import { detectSubprojects } from './detector.js';
import { getToolsStatus, runAllScanners } from './scanners/index.js';
import type { FindingStatus, Subproject } from './types.js';

const app = Fastify({ logger: true });

function recomputeScanSummary(scanId: number) {
  const rows = db
    .prepare('SELECT severity, category, subproject, status FROM findings WHERE scan_id = ?')
    .all(scanId) as Array<{ severity: string; category: string; subproject: string; status: string }>;

  const summary = {
    total: 0,
    totalAll: rows.length,
    ignored: 0,
    resolved: 0,
    bySeverity: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 } as Record<string, number>,
    byCategory: { cve: 0, sast: 0, secret: 0, iac: 0 } as Record<string, number>,
    bySubproject: {} as Record<string, number>,
  };

  for (const r of rows) {
    if (r.status === 'ignored') {
      summary.ignored++;
      continue;
    }
    if (r.status === 'resolved') {
      summary.resolved++;
      continue;
    }
    summary.total++;
    summary.bySeverity[r.severity] = (summary.bySeverity[r.severity] ?? 0) + 1;
    summary.byCategory[r.category] = (summary.byCategory[r.category] ?? 0) + 1;
    summary.bySubproject[r.subproject] = (summary.bySubproject[r.subproject] ?? 0) + 1;
  }

  db.prepare('UPDATE scans SET summary_json = ? WHERE id = ?').run(JSON.stringify(summary), scanId);
  return summary;
}

// Recover any scans left in 'running' state after a container restart/crash
db.prepare(
  "UPDATE scans SET status = 'failed', finished_at = datetime('now'), error = 'Interrompido por reinício do servidor.' WHERE status = 'running'"
).run();

// Recalculate existing completed scans so KPI cards immediately reflect ignored/resolved items
for (const s of db.prepare("SELECT id FROM scans WHERE status = 'completed'").all() as Array<{ id: number }>) {
  recomputeScanSummary(s.id);
}

await app.register(cors, { origin: true });

// Health & installed open-source tools
app.get('/api/health', async () => {
  const tools = await getToolsStatus();
  return {
    status: 'ok',
    projectsRoot: config.projectsRoot,
    tools,
  };
});

// Safe local directory browser restricted to PROJECTS_ROOT
app.get<{ Querystring: { path?: string } }>('/api/fs', async (req, reply) => {
  const requested = req.query.path ? req.query.path : '.';
  const resolved = resolveSafeProjectPath(requested);
  if (!resolved) {
    return reply.code(400).send({ error: 'Caminho fora do diretório permitido.' });
  }
  if (!fs.existsSync(resolved) || !fs.statSync(resolved).isDirectory()) {
    return reply.code(404).send({ error: 'Diretório não encontrado.' });
  }

  const relCurrent = path.relative(config.projectsRoot, resolved).replace(/\\/g, '/') || '.';
  const parentDir = relCurrent === '.' ? null : (path.dirname(relCurrent).replace(/\\/g, '/') || '.');

  let entries: Array<{ name: string; path: string; hasManifest: boolean }> = [];
  try {
    const dirItems = fs.readdirSync(resolved, { withFileTypes: true });
    entries = dirItems
      .filter((d) => d.isDirectory() && !d.name.startsWith('.') && d.name !== 'node_modules' && d.name !== 'vendor')
      .map((d) => {
        const full = path.join(resolved, d.name);
        const rel = path.relative(config.projectsRoot, full).replace(/\\/g, '/');
        let hasManifest = false;
        try {
          const inner = fs.readdirSync(full);
          hasManifest = inner.some((f) =>
            ['composer.json', 'package.json', 'pyproject.toml', 'requirements.txt', 'go.mod', 'Dockerfile'].includes(f)
          );
        } catch {
          // ignore unreadable subdir
        }
        return { name: d.name, path: rel, hasManifest };
      })
      .sort((a, b) => a.name.localeCompare(b.name));
  } catch (err: any) {
    return reply.code(500).send({ error: `Erro ao ler diretório: ${err.message}` });
  }

  return {
    root: config.projectsRoot,
    current: relCurrent,
    parent: parentDir,
    entries,
  };
});

// List projects with latest scan summary
app.get('/api/projects', async () => {
  const rows = db
    .prepare(
      `SELECT p.*,
        (SELECT s.id FROM scans s WHERE s.project_id = p.id ORDER BY s.id DESC LIMIT 1) AS latest_scan_id,
        (SELECT s.status FROM scans s WHERE s.project_id = p.id ORDER BY s.id DESC LIMIT 1) AS latest_scan_status,
        (SELECT s.summary_json FROM scans s WHERE s.project_id = p.id ORDER BY s.id DESC LIMIT 1) AS latest_summary_json
       FROM projects p
       ORDER BY p.id DESC`
    )
    .all() as any[];

  return rows.map((r) => ({
    id: r.id,
    name: r.name,
    path: r.path,
    isMonorepo: Boolean(r.is_monorepo),
    subprojects: JSON.parse(r.subprojects_json || '[]') as Subproject[],
    createdAt: r.created_at,
    lastScannedAt: r.last_scanned_at,
    latestScanId: r.latest_scan_id,
    latestScanStatus: r.latest_scan_status,
    latestSummary: JSON.parse(r.latest_summary_json || '{}'),
  }));
});

// Add a local folder project
app.post<{ Body: { path: string; name?: string } }>('/api/projects', async (req, reply) => {
  const rawPath = (req.body?.path ?? '').trim();
  if (!rawPath) {
    return reply.code(400).send({ error: 'Informe o caminho da pasta do projeto.' });
  }

  const resolved = resolveSafeProjectPath(rawPath);
  if (!resolved) {
    return reply.code(400).send({ error: `Caminho fora de ${config.projectsRoot}.` });
  }
  if (!fs.existsSync(resolved) || !fs.statSync(resolved).isDirectory()) {
    return reply.code(404).send({ error: 'Pasta não encontrada dentro do volume /projects.' });
  }

  const relPath = path.relative(config.projectsRoot, resolved).replace(/\\/g, '/') || '.';
  const name = req.body?.name?.trim() || (relPath === '.' ? path.basename(resolved) : path.basename(relPath));
  const subprojects = detectSubprojects(resolved);
  const isMonorepo = subprojects.length > 1 ? 1 : 0;

  const existing = db.prepare('SELECT id FROM projects WHERE path = ?').get(relPath) as any;
  if (existing) {
    db.prepare(
      'UPDATE projects SET name = ?, is_monorepo = ?, subprojects_json = ? WHERE id = ?'
    ).run(name, isMonorepo, JSON.stringify(subprojects), existing.id);
    return reply.code(200).send({
      id: existing.id,
      name,
      path: relPath,
      isMonorepo: Boolean(isMonorepo),
      subprojects,
    });
  }

  const info = db
    .prepare('INSERT INTO projects (name, path, is_monorepo, subprojects_json) VALUES (?, ?, ?, ?)')
    .run(name, relPath, isMonorepo, JSON.stringify(subprojects));

  return reply.code(201).send({
    id: Number(info.lastInsertRowid),
    name,
    path: relPath,
    isMonorepo: Boolean(isMonorepo),
    subprojects,
  });
});

// Get single project details + scan history
app.get<{ Params: { id: string } }>('/api/projects/:id', async (req, reply) => {
  const id = Number(req.params.id);
  const p = db.prepare('SELECT * FROM projects WHERE id = ?').get(id) as any;
  if (!p) return reply.code(404).send({ error: 'Projeto não encontrado.' });

  const scans = db
    .prepare('SELECT * FROM scans WHERE project_id = ? ORDER BY id DESC LIMIT 20')
    .all(id) as any[];

  return {
    id: p.id,
    name: p.name,
    path: p.path,
    isMonorepo: Boolean(p.is_monorepo),
    subprojects: JSON.parse(p.subprojects_json || '[]'),
    createdAt: p.created_at,
    lastScannedAt: p.last_scanned_at,
    scans: scans.map((s) => ({
      id: s.id,
      status: s.status,
      startedAt: s.started_at,
      finishedAt: s.finished_at,
      durationMs: s.duration_ms,
      summary: JSON.parse(s.summary_json || '{}'),
      scanners: JSON.parse(s.scanners_json || '[]'),
      error: s.error,
    })),
  };
});

// Delete project
app.delete<{ Params: { id: string } }>('/api/projects/:id', async (req, reply) => {
  const id = Number(req.params.id);
  const result = db.prepare('DELETE FROM projects WHERE id = ?').run(id);
  if (result.changes === 0) return reply.code(404).send({ error: 'Projeto não encontrado.' });
  return { ok: true };
});

// Trigger async scan
app.post<{ Params: { id: string } }>('/api/projects/:id/scan', async (req, reply) => {
  const projectId = Number(req.params.id);
  const project = db.prepare('SELECT * FROM projects WHERE id = ?').get(projectId) as any;
  if (!project) return reply.code(404).send({ error: 'Projeto não encontrado.' });

  const resolved = resolveSafeProjectPath(project.path);
  if (!resolved || !fs.existsSync(resolved)) {
    return reply.code(404).send({ error: 'Pasta do projeto não encontrada.' });
  }

  const scanInfo = db
    .prepare("INSERT INTO scans (project_id, status) VALUES (?, 'running')")
    .run(projectId);
  const scanId = Number(scanInfo.lastInsertRowid);

  // Fire-and-forget async scan in background
  (async () => {
    const start = Date.now();
    try {
      const subprojects = detectSubprojects(resolved);
      const isMonorepo = subprojects.length > 1 ? 1 : 0;
      db.prepare('UPDATE projects SET is_monorepo = ?, subprojects_json = ? WHERE id = ?').run(
        isMonorepo,
        JSON.stringify(subprojects),
        projectId
      );

      // Carry over previous statuses (ignored/resolved) by fingerprint
      const prevRows = db
        .prepare("SELECT fingerprint, status FROM findings WHERE project_id = ? AND status != 'open'")
        .all(projectId) as Array<{ fingerprint: string; status: string }>;
      const prevStatusMap = new Map<string, string>();
      for (const pr of prevRows) {
        prevStatusMap.set(pr.fingerprint, pr.status);
      }

      const { findings, scanners } = await runAllScanners(resolved, subprojects);

      const insertStmt = db.prepare(`
        INSERT INTO findings (
          project_id, scan_id, subproject, category, severity, scanner, rule_id,
          title, description, file_path, line_number, package_name, installed_version,
          fixed_version, recommendation, reference_url, fingerprint, status
        ) VALUES (
          @project_id, @scan_id, @subproject, @category, @severity, @scanner, @rule_id,
          @title, @description, @file_path, @line_number, @package_name, @installed_version,
          @fixed_version, @recommendation, @reference_url, @fingerprint, @status
        )
      `);

      const tx = db.transaction(() => {
        for (const f of findings) {
          const status = prevStatusMap.get(f.fingerprint) ?? 'open';
          insertStmt.run({
            project_id: projectId,
            scan_id: scanId,
            subproject: f.subproject,
            category: f.category,
            severity: f.severity,
            scanner: f.scanner,
            rule_id: f.ruleId,
            title: f.title,
            description: f.description,
            file_path: f.filePath,
            line_number: f.lineNumber,
            package_name: f.packageName,
            installed_version: f.installedVersion,
            fixed_version: f.fixedVersion,
            recommendation: f.recommendation,
            reference_url: f.referenceUrl,
            fingerprint: f.fingerprint,
            status,
          });
        }
      });
      tx();

      const summary = recomputeScanSummary(scanId);

      const durationMs = Date.now() - start;
      db.prepare(
        "UPDATE scans SET status = 'completed', finished_at = datetime('now'), duration_ms = ?, summary_json = ?, scanners_json = ? WHERE id = ?"
      ).run(durationMs, JSON.stringify(summary), JSON.stringify(scanners), scanId);
      db.prepare("UPDATE projects SET last_scanned_at = datetime('now') WHERE id = ?").run(projectId);
    } catch (err: any) {
      db.prepare(
        "UPDATE scans SET status = 'failed', finished_at = datetime('now'), duration_ms = ?, error = ? WHERE id = ?"
      ).run(Date.now() - start, String(err?.message || err), scanId);
    }
  })();

  return reply.code(202).send({ scanId, status: 'running' });
});

// Get scan status
app.get<{ Params: { scanId: string } }>('/api/scans/:scanId', async (req, reply) => {
  const s = db.prepare('SELECT * FROM scans WHERE id = ?').get(Number(req.params.scanId)) as any;
  if (!s) return reply.code(404).send({ error: 'Scan não encontrado.' });
  return {
    id: s.id,
    projectId: s.project_id,
    status: s.status,
    startedAt: s.started_at,
    finishedAt: s.finished_at,
    durationMs: s.duration_ms,
    summary: JSON.parse(s.summary_json || '{}'),
    scanners: JSON.parse(s.scanners_json || '[]'),
    error: s.error,
  };
});

// Query findings with filters
app.get<{
  Querystring: {
    projectId?: string;
    scanId?: string;
    subproject?: string;
    category?: string;
    severity?: string;
    status?: string;
    q?: string;
  };
}>('/api/findings', async (req) => {
  const clauses: string[] = [];
  const params: Record<string, any> = {};

  if (req.query.projectId) {
    clauses.push('project_id = @projectId');
    params.projectId = Number(req.query.projectId);
  }
  if (req.query.scanId) {
    clauses.push('scan_id = @scanId');
    params.scanId = Number(req.query.scanId);
  } else if (req.query.projectId) {
    // Default to latest completed scan of that project
    clauses.push(
      "scan_id = (SELECT id FROM scans WHERE project_id = @projectId AND status = 'completed' ORDER BY id DESC LIMIT 1)"
    );
  }
  if (req.query.subproject) {
    clauses.push('subproject = @subproject');
    params.subproject = req.query.subproject;
  }
  if (req.query.category) {
    clauses.push('category = @category');
    params.category = req.query.category;
  }
  if (req.query.severity) {
    clauses.push('severity = @severity');
    params.severity = req.query.severity;
  }
  if (req.query.status) {
    clauses.push('status = @status');
    params.status = req.query.status;
  }
  if (req.query.q) {
    clauses.push('(title LIKE @q OR rule_id LIKE @q OR file_path LIKE @q OR package_name LIKE @q OR description LIKE @q)');
    params.q = `%${req.query.q}%`;
  }

  const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
  const rows = db
    .prepare(
      `SELECT * FROM findings ${where}
       ORDER BY CASE severity
         WHEN 'CRITICAL' THEN 1
         WHEN 'HIGH' THEN 2
         WHEN 'MEDIUM' THEN 3
         WHEN 'LOW' THEN 4
         ELSE 5
       END, id DESC
       LIMIT 1000`
    )
    .all(params) as any[];

  return rows.map((r) => ({
    id: r.id,
    projectId: r.project_id,
    scanId: r.scan_id,
    subproject: r.subproject,
    category: r.category,
    severity: r.severity,
    scanner: r.scanner,
    ruleId: r.rule_id,
    title: r.title,
    description: r.description,
    filePath: r.file_path,
    lineNumber: r.line_number,
    packageName: r.package_name,
    installedVersion: r.installed_version,
    fixedVersion: r.fixed_version,
    recommendation: r.recommendation,
    referenceUrl: r.reference_url,
    status: r.status,
  }));
});

// Update finding status
app.patch<{ Params: { id: string }; Body: { status: FindingStatus } }>(
  '/api/findings/:id',
  async (req, reply) => {
    const id = Number(req.params.id);
    const status = req.body?.status;
    if (!['open', 'ignored', 'resolved'].includes(status)) {
      return reply.code(400).send({ error: 'Status inválido.' });
    }
    const existing = db.prepare('SELECT scan_id FROM findings WHERE id = ?').get(id) as
      | { scan_id: number }
      | undefined;
    if (!existing) return reply.code(404).send({ error: 'Finding não encontrado.' });
    db.prepare('UPDATE findings SET status = ? WHERE id = ?').run(status, id);
    const summary = recomputeScanSummary(existing.scan_id);
    return { ok: true, status, summary };
  }
);

// Serve static frontend build in production
if (fs.existsSync(config.frontendDist)) {
  await app.register(fastifyStatic, {
    root: config.frontendDist,
    prefix: '/',
  });

  app.setNotFoundHandler((req, reply) => {
    if (req.url.startsWith('/api/')) {
      return reply.code(404).send({ error: 'Endpoint não encontrado.' });
    }
    return reply.sendFile('index.html');
  });
}

await app.listen({ port: config.port, host: config.host });
console.log(`CVE Detect rodando em http://${config.host}:${config.port}`);
