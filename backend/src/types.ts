export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';
export type FindingCategory = 'cve' | 'sast' | 'secret' | 'iac';
export type FindingStatus = 'open' | 'ignored' | 'resolved';

export interface Subproject {
  path: string; // "." for root, or relative like "apps/web"
  name: string;
  stacks: string[];
  manifests: string[];
}

export interface FindingInput {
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
  fingerprint: string;
}

export interface ScannerResult {
  scanner: string;
  ok: boolean;
  durationMs: number;
  count: number;
  error?: string;
}

export interface ToolStatus {
  name: string;
  license: string;
  available: boolean;
  version: string;
}
