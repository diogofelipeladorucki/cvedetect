import path from 'node:path';

export const config = {
  port: Number(process.env.PORT ?? 3000),
  host: process.env.HOST ?? '0.0.0.0',
  projectsRoot: path.resolve(process.env.PROJECTS_ROOT ?? '/projects'),
  dataDir: path.resolve(process.env.DATA_DIR ?? '/app/data'),
  rulesDir: path.resolve(process.env.RULES_DIR ?? '/app/rules'),
  frontendDist: path.resolve(process.env.FRONTEND_DIST ?? path.join(process.cwd(), 'frontend', 'dist')),
};

export function resolveSafeProjectPath(inputPath: string): string | null {
  const candidate = path.isAbsolute(inputPath)
    ? path.resolve(inputPath)
    : path.resolve(config.projectsRoot, inputPath);

  const rel = path.relative(config.projectsRoot, candidate);
  if (rel.startsWith('..') || path.isAbsolute(rel)) {
    return null;
  }
  return candidate;
}
