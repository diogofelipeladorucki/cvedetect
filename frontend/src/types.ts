export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';
export type FindingCategory = 'cve' | 'sast' | 'secret' | 'iac';
export type FindingStatus = 'open' | 'ignored' | 'resolved';

export interface ToolStatus {
  name: string;
  license: string;
  available: boolean;
  version: string;
}

export interface Subproject {
  path: string;
  name: string;
  stacks: string[];
  manifests: string[];
}

export interface ScanSummary {
  total?: number;
  totalAll?: number;
  ignored?: number;
  resolved?: number;
  bySeverity?: Record<string, number>;
  byCategory?: Record<string, number>;
  bySubproject?: Record<string, number>;
}

export interface ScannerResult {
  scanner: string;
  ok: boolean;
  durationMs: number;
  count: number;
  error?: string;
}

export interface Scan {
  id: number;
  status: 'running' | 'completed' | 'failed';
  startedAt: string;
  finishedAt: string | null;
  durationMs: number | null;
  summary: ScanSummary;
  scanners: ScannerResult[];
  error: string | null;
}

export interface Project {
  id: number;
  name: string;
  path: string;
  isMonorepo: boolean;
  subprojects: Subproject[];
  createdAt: string;
  lastScannedAt: string | null;
  latestScanId?: number | null;
  latestScanStatus?: string | null;
  latestSummary?: ScanSummary;
  scans?: Scan[];
}

export interface Finding {
  id: number;
  projectId: number;
  scanId: number;
  subproject: string;
  category: FindingCategory;
  severity: Severity;
  scanner: string;
  ruleId: string;
  title: string;
  description: string;
  filePath: string;
  lineNumber: number | null;
  packageName: string | null;
  installedVersion: string | null;
  fixedVersion: string | null;
  recommendation: string;
  referenceUrl: string | null;
  status: FindingStatus;
}

export interface FsResponse {
  root: string;
  current: string;
  parent: string | null;
  entries: Array<{ name: string; path: string; hasManifest: boolean }>;
}
