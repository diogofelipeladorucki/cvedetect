import React, { useEffect, useState, useCallback } from 'react';
import {
  ShieldAlert,
  ShieldCheck,
  FolderOpen,
  FolderPlus,
  Play,
  Trash2,
  Search,
  ChevronRight,
  ChevronDown,
  Copy,
  Check,
  ExternalLink,
  Bug,
  KeyRound,
  FileCode2,
  ServerCrash,
  Layers,
  Loader2,
  ArrowUp,
  X,
  CheckCircle2,
  EyeOff,
  RotateCcw,
} from 'lucide-react';
import type {
  Finding,
  FindingCategory,
  FindingStatus,
  FsResponse,
  Project,
  Severity,
  ToolStatus,
} from './types';

const SEVERITY_STYLES: Record<Severity, string> = {
  CRITICAL: 'bg-red-500/15 text-red-400 border-red-500/30',
  HIGH: 'bg-orange-500/15 text-orange-400 border-orange-500/30',
  MEDIUM: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
  LOW: 'bg-sky-500/15 text-sky-300 border-sky-500/30',
  INFO: 'bg-slate-500/15 text-slate-300 border-slate-500/30',
};

const CATEGORY_META: Record<FindingCategory, { label: string; icon: React.ReactNode }> = {
  cve: { label: 'CVE', icon: <Bug className="w-3.5 h-3.5" /> },
  sast: { label: 'SAST', icon: <FileCode2 className="w-3.5 h-3.5" /> },
  secret: { label: 'Segredo', icon: <KeyRound className="w-3.5 h-3.5" /> },
  iac: { label: 'IaC/Docker', icon: <ServerCrash className="w-3.5 h-3.5" /> },
};

function FolderPickerModal({
  onClose,
  onSelect,
}: {
  onClose: () => void;
  onSelect: (path: string, name?: string) => Promise<void>;
}) {
  const [fsData, setFsData] = useState<FsResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const loadDir = useCallback(async (dirPath: string) => {
    setLoading(true);
    setError(null);
    try {
      const res = await fetch(`/api/fs?path=${encodeURIComponent(dirPath)}`);
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Erro ao abrir pasta.');
      setFsData(data);
    } catch (e: any) {
      setError(e.message);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadDir('.');
  }, [loadDir]);

  const handleChoose = async (targetPath: string) => {
    setSubmitting(true);
    setError(null);
    try {
      await onSelect(targetPath);
      onClose();
    } catch (e: any) {
      setError(e.message);
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 backdrop-blur-sm p-4">
      <div className="w-full max-w-xl rounded-2xl border border-slate-800 bg-slate-900 shadow-2xl overflow-hidden">
        <div className="flex items-center justify-between px-5 py-4 border-b border-slate-800">
          <div className="flex items-center gap-2.5">
            <FolderOpen className="w-5 h-5 text-emerald-400" />
            <h2 className="font-semibold text-slate-100">Selecionar pasta do projeto</h2>
          </div>
          <button onClick={onClose} className="text-slate-400 hover:text-white p-1 rounded-lg">
            <X className="w-5 h-5" />
          </button>
        </div>

        <div className="px-5 py-3 bg-slate-950/60 border-b border-slate-800 flex items-center gap-2">
          <button
            disabled={!fsData?.parent || loading}
            onClick={() => fsData?.parent && loadDir(fsData.parent)}
            className="p-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 disabled:opacity-40 text-slate-200"
            title="Subir nível"
          >
            <ArrowUp className="w-4 h-4" />
          </button>
          <code className="text-xs text-slate-300 truncate flex-1 font-mono">
            {fsData ? `${fsData.root}/${fsData.current === '.' ? '' : fsData.current}` : '...'}
          </code>
          {fsData && fsData.current !== '.' && (
            <button
              disabled={submitting}
              onClick={() => handleChoose(fsData.current)}
              className="px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-medium disabled:opacity-50"
            >
              Adicionar esta pasta
            </button>
          )}
        </div>

        <div className="max-h-80 overflow-y-auto p-3 space-y-1">
          {error && (
            <div className="p-3 rounded-lg bg-red-500/10 border border-red-500/30 text-red-300 text-sm mb-2">
              {error}
            </div>
          )}
          {loading ? (
            <div className="py-12 flex items-center justify-center text-slate-400 gap-2">
              <Loader2 className="w-5 h-5 animate-spin" />
              <span>Carregando pastas...</span>
            </div>
          ) : fsData?.entries.length === 0 ? (
            <div className="py-10 text-center text-slate-400 text-sm">
              Nenhuma subpasta encontrada aqui.
            </div>
          ) : (
            fsData?.entries.map((entry) => (
              <div
                key={entry.path}
                className="flex items-center justify-between gap-2 px-3 py-2 rounded-lg hover:bg-slate-800/80 group transition"
              >
                <button
                  onClick={() => loadDir(entry.path)}
                  className="flex items-center gap-2.5 flex-1 text-left min-w-0"
                >
                  <FolderOpen className="w-4 h-4 text-sky-400 shrink-0" />
                  <span className="text-sm text-slate-200 truncate">{entry.name}</span>
                  {entry.hasManifest && (
                    <span className="text-[10px] px-1.5 py-0.5 rounded bg-emerald-500/15 text-emerald-300 border border-emerald-500/30 shrink-0">
                      projeto
                    </span>
                  )}
                </button>
                <button
                  disabled={submitting}
                  onClick={() => handleChoose(entry.path)}
                  className="opacity-0 group-hover:opacity-100 focus:opacity-100 px-2.5 py-1 rounded-md bg-emerald-600/90 hover:bg-emerald-500 text-white text-xs font-medium transition shrink-0"
                >
                  Selecionar
                </button>
              </div>
            ))
          )}
        </div>
      </div>
    </div>
  );
}

export default function App() {
  const [tools, setTools] = useState<ToolStatus[]>([]);
  const [projects, setProjects] = useState<Project[]>([]);
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [selectedProject, setSelectedProject] = useState<Project | null>(null);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [expandedId, setExpandedId] = useState<number | null>(null);
  const [copiedId, setCopiedId] = useState<number | null>(null);
  const [showPicker, setShowPicker] = useState(false);
  const [scanningId, setScanningId] = useState<number | null>(null);
  const [loadingFindings, setLoadingFindings] = useState(false);

  // Filters
  const [searchQ, setSearchQ] = useState('');
  const [subprojectFilter, setSubprojectFilter] = useState('');
  const [categoryFilter, setCategoryFilter] = useState('');
  const [severityFilter, setSeverityFilter] = useState('');
  const [statusFilter, setStatusFilter] = useState('open');

  const fetchHealth = useCallback(async () => {
    const res = await fetch('/api/health');
    if (res.ok) {
      const data = await res.json();
      setTools(data.tools ?? []);
    }
  }, []);

  const fetchProjects = useCallback(async () => {
    const res = await fetch('/api/projects');
    if (res.ok) {
      const data: Project[] = await res.json();
      setProjects(data);
      setSelectedId((curr) => curr ?? (data.length > 0 ? data[0].id : null));
    }
  }, []);

  const fetchProjectDetails = useCallback(async (id: number) => {
    const res = await fetch(`/api/projects/${id}`);
    if (res.ok) {
      const data: Project = await res.json();
      setSelectedProject(data);
      const latest = data.scans?.[0];
      setScanningId(latest && latest.status === 'running' ? latest.id : null);
    }
  }, []);

  const fetchFindings = useCallback(async () => {
    if (!selectedId) {
      setFindings([]);
      return;
    }
    setLoadingFindings(true);
    const params = new URLSearchParams({ projectId: String(selectedId) });
    if (subprojectFilter) params.set('subproject', subprojectFilter);
    if (categoryFilter) params.set('category', categoryFilter);
    if (severityFilter) params.set('severity', severityFilter);
    if (statusFilter) params.set('status', statusFilter);
    if (searchQ.trim()) params.set('q', searchQ.trim());

    const res = await fetch(`/api/findings?${params.toString()}`);
    if (res.ok) {
      setFindings(await res.json());
    }
    setLoadingFindings(false);
  }, [selectedId, subprojectFilter, categoryFilter, severityFilter, statusFilter, searchQ]);

  useEffect(() => {
    fetchHealth();
    fetchProjects();
  }, [fetchHealth, fetchProjects]);

  useEffect(() => {
    if (selectedId) {
      fetchProjectDetails(selectedId);
    } else {
      setSelectedProject(null);
    }
  }, [selectedId, fetchProjectDetails]);

  useEffect(() => {
    fetchFindings();
  }, [fetchFindings]);

  // Poll running scan
  useEffect(() => {
    if (!scanningId || !selectedId) return;
    const timer = setInterval(async () => {
      const res = await fetch(`/api/scans/${scanningId}`);
      if (!res.ok) return;
      const scan = await res.json();
      if (scan.status !== 'running') {
        setScanningId(null);
        await fetchProjects();
        await fetchProjectDetails(selectedId);
        await fetchFindings();
      }
    }, 2000);
    return () => clearInterval(timer);
  }, [scanningId, selectedId, fetchProjects, fetchProjectDetails, fetchFindings]);

  const handleAddProject = async (folderPath: string) => {
    const res = await fetch('/api/projects', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ path: folderPath }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Erro ao adicionar pasta.');
    await fetchProjects();
    setSelectedId(data.id);
    setSubprojectFilter('');
  };

  const handleDeleteProject = async (id: number) => {
    if (!confirm('Remover este projeto e seu histórico de scans?')) return;
    await fetch(`/api/projects/${id}`, { method: 'DELETE' });
    const next = projects.filter((p) => p.id !== id);
    setProjects(next);
    if (selectedId === id) {
      setSelectedId(next[0]?.id ?? null);
    }
  };

  const handleScanNow = async (projectId: number) => {
    const res = await fetch(`/api/projects/${projectId}/scan`, { method: 'POST' });
    if (res.ok) {
      const data = await res.json();
      setScanningId(data.scanId);
    }
  };

  const handleUpdateStatus = async (findingId: number, status: FindingStatus) => {
    const res = await fetch(`/api/findings/${findingId}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ status }),
    });
    if (res.ok) {
      setFindings((prev) =>
        statusFilter && status !== statusFilter
          ? prev.filter((f) => f.id !== findingId)
          : prev.map((f) => (f.id === findingId ? { ...f, status } : f))
      );
      if (selectedId) {
        await fetchProjects();
        await fetchProjectDetails(selectedId);
      }
    }
  };

  const handleCopy = async (id: number, text: string) => {
    await navigator.clipboard.writeText(text);
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 1800);
  };

  const latestScan = selectedProject?.scans?.find((s) => s.status === 'completed');
  const summary = latestScan?.summary ?? {};

  return (
    <div className="min-h-screen flex bg-slate-950 text-slate-100">
      {/* Sidebar */}
      <aside className="w-72 shrink-0 border-r border-slate-800/80 bg-slate-900/50 flex flex-col">
        <div className="p-5 border-b border-slate-800/80">
          <div className="flex items-center gap-2.5">
            <div className="p-2 rounded-xl bg-emerald-500/15 text-emerald-400 border border-emerald-500/30">
              <ShieldAlert className="w-5 h-5" />
            </div>
            <div>
              <h1 className="font-bold text-base tracking-tight text-white">CVE Detect</h1>
              <p className="text-[11px] text-slate-400">100% Local · Open-Source</p>
            </div>
          </div>

          <button
            onClick={() => setShowPicker(true)}
            className="mt-4 w-full flex items-center justify-center gap-2 px-3 py-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white text-sm font-medium transition shadow-sm"
          >
            <FolderPlus className="w-4 h-4" />
            Adicionar pasta
          </button>
        </div>

        <div className="flex-1 overflow-y-auto p-3 space-y-1.5">
          <div className="px-2 py-1 text-[11px] uppercase tracking-wider text-slate-500 font-semibold">
            Projetos ({projects.length})
          </div>
          {projects.length === 0 ? (
            <p className="px-2 py-4 text-xs text-slate-500 leading-relaxed">
              Nenhuma pasta adicionada ainda. Clique em <strong>Adicionar pasta</strong> para escanear um projeto ou monorepo.
            </p>
          ) : (
            projects.map((p) => {
              const active = p.id === selectedId;
              const crit = p.latestSummary?.bySeverity?.CRITICAL ?? 0;
              const high = p.latestSummary?.bySeverity?.HIGH ?? 0;
              return (
                <div
                  key={p.id}
                  onClick={() => {
                    setSelectedId(p.id);
                    setSubprojectFilter('');
                  }}
                  className={`group rounded-xl p-3 cursor-pointer border transition ${
                    active
                      ? 'bg-slate-800/90 border-slate-700'
                      : 'bg-transparent border-transparent hover:bg-slate-800/40'
                  }`}
                >
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <div className="font-medium text-sm text-slate-100 truncate">{p.name}</div>
                      <div className="text-[11px] text-slate-400 truncate font-mono mt-0.5">{p.path}</div>
                    </div>
                    <button
                      onClick={(e) => {
                        e.stopPropagation();
                        handleDeleteProject(p.id);
                      }}
                      className="opacity-0 group-hover:opacity-100 text-slate-500 hover:text-red-400 p-1 rounded"
                      title="Remover projeto"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </div>
                  <div className="flex items-center gap-1.5 mt-2 flex-wrap">
                    <span className="text-[10px] px-1.5 py-0.5 rounded bg-slate-700/70 text-slate-300">
                      {p.isMonorepo ? `Monorepo · ${p.subprojects.length}` : 'Repo único'}
                    </span>
                    {crit > 0 && (
                      <span className="text-[10px] px-1.5 py-0.5 rounded bg-red-500/20 text-red-300 font-medium">
                        {crit} CRIT
                      </span>
                    )}
                    {high > 0 && (
                      <span className="text-[10px] px-1.5 py-0.5 rounded bg-orange-500/20 text-orange-300 font-medium">
                        {high} HIGH
                      </span>
                    )}
                  </div>
                </div>
              );
            })
          )}
        </div>

        {/* Scanner engines status */}
        <div className="p-4 border-t border-slate-800/80 space-y-2 bg-slate-950/40">
          <div className="text-[10px] uppercase tracking-wider text-slate-500 font-semibold">
            Motores Open-Source
          </div>
          {tools.map((t) => (
            <div key={t.name} className="flex items-center justify-between text-xs">
              <div className="flex items-center gap-2 min-w-0">
                <span
                  className={`w-2 h-2 rounded-full shrink-0 ${
                    t.available ? 'bg-emerald-400' : 'bg-red-400'
                  }`}
                />
                <span className="text-slate-200 font-medium">{t.name}</span>
              </div>
              <span className="text-[10px] text-slate-500 font-mono">{t.license}</span>
            </div>
          ))}
        </div>
      </aside>

      {/* Main Content */}
      <main className="flex-1 overflow-y-auto">
        {!selectedProject ? (
          <div className="h-full flex flex-col items-center justify-center p-8 text-center">
            <div className="p-4 rounded-2xl bg-slate-900 border border-slate-800 mb-4">
              <ShieldCheck className="w-10 h-10 text-emerald-400" />
            </div>
            <h2 className="text-xl font-semibold text-white">Pronto para auditar seus projetos</h2>
            <p className="text-sm text-slate-400 max-w-md mt-2">
              Selecione uma pasta local (monorepo ou projeto único) para detectar <strong>CVEs</strong>,{' '}
              <strong>falhas no código (SAST)</strong>, <strong>segredos vazados</strong> e{' '}
              <strong>erros de Dockerfile/IaC</strong> — tudo 100% open-source.
            </p>
            <button
              onClick={() => setShowPicker(true)}
              className="mt-6 flex items-center gap-2 px-4 py-2.5 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white text-sm font-medium transition"
            >
              <FolderPlus className="w-4 h-4" />
              Adicionar primeira pasta
            </button>
          </div>
        ) : (
          <div className="max-w-6xl mx-auto p-6 space-y-6">
            {/* Header */}
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
              <div>
                <div className="flex items-center gap-2.5 flex-wrap">
                  <h2 className="text-2xl font-bold text-white">{selectedProject.name}</h2>
                  <span className="text-xs px-2 py-0.5 rounded-full bg-slate-800 text-slate-300 border border-slate-700 inline-flex items-center gap-1">
                    <Layers className="w-3 h-3" />
                    {selectedProject.isMonorepo
                      ? `Monorepo (${selectedProject.subprojects.length} subprojetos)`
                      : 'Repositório único'}
                  </span>
                </div>
                <p className="text-xs text-slate-400 font-mono mt-1">/projects/{selectedProject.path}</p>
                {selectedProject.subprojects.length > 0 && (
                  <div className="flex flex-wrap gap-1.5 mt-3">
                    {selectedProject.subprojects.map((sp) => (
                      <button
                        key={sp.path}
                        onClick={() =>
                          setSubprojectFilter((curr) => (curr === sp.path ? '' : sp.path))
                        }
                        className={`text-[11px] px-2.5 py-1 rounded-lg border transition ${
                          subprojectFilter === sp.path
                            ? 'bg-emerald-500/20 border-emerald-500/40 text-emerald-300'
                            : 'bg-slate-900 border-slate-800 text-slate-300 hover:border-slate-700'
                        }`}
                      >
                        <span className="font-mono">{sp.path === '.' ? 'raiz' : sp.path}</span>
                        {sp.stacks.length > 0 && (
                          <span className="text-slate-500 ml-1.5">{sp.stacks.join(', ')}</span>
                        )}
                      </button>
                    ))}
                  </div>
                )}
              </div>

              <button
                disabled={Boolean(scanningId)}
                onClick={() => handleScanNow(selectedProject.id)}
                className="flex items-center justify-center gap-2 px-4 py-2.5 rounded-xl bg-emerald-600 hover:bg-emerald-500 disabled:bg-slate-800 disabled:text-slate-400 text-white text-sm font-medium transition shrink-0"
              >
                {scanningId ? (
                  <>
                    <Loader2 className="w-4 h-4 animate-spin" />
                    Escaneando...
                  </>
                ) : (
                  <>
                    <Play className="w-4 h-4" />
                    Escanear agora
                  </>
                )}
              </button>
            </div>

            {/* KPI Summary Cards */}
            <div className="grid grid-cols-2 md:grid-cols-5 gap-3">
              <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
                <div className="text-xs text-slate-400">Abertos (último scan)</div>
                <div className="text-2xl font-bold text-white mt-1">{summary.total ?? 0}</div>
                {((summary.ignored ?? 0) > 0 || (summary.resolved ?? 0) > 0) && (
                  <div className="text-[10px] text-slate-500 mt-1">
                    {summary.ignored ? `${summary.ignored} ignorado(s)` : ''}
                    {summary.ignored && summary.resolved ? ' · ' : ''}
                    {summary.resolved ? `${summary.resolved} resolvido(s)` : ''}
                  </div>
                )}
              </div>
              <div className="rounded-xl border border-red-500/25 bg-red-500/5 p-4">
                <div className="text-xs text-red-300">CRITICAL</div>
                <div className="text-2xl font-bold text-red-400 mt-1">
                  {summary.bySeverity?.CRITICAL ?? 0}
                </div>
              </div>
              <div className="rounded-xl border border-orange-500/25 bg-orange-500/5 p-4">
                <div className="text-xs text-orange-300">HIGH</div>
                <div className="text-2xl font-bold text-orange-400 mt-1">
                  {summary.bySeverity?.HIGH ?? 0}
                </div>
              </div>
              <div className="rounded-xl border border-amber-500/25 bg-amber-500/5 p-4">
                <div className="text-xs text-amber-200">MEDIUM</div>
                <div className="text-2xl font-bold text-amber-300 mt-1">
                  {summary.bySeverity?.MEDIUM ?? 0}
                </div>
              </div>
              <div className="rounded-xl border border-sky-500/25 bg-sky-500/5 p-4">
                <div className="text-xs text-sky-200">LOW</div>
                <div className="text-2xl font-bold text-sky-300 mt-1">
                  {summary.bySeverity?.LOW ?? 0}
                </div>
              </div>
            </div>

            {/* Scanners status bar for latest scan */}
            {latestScan && latestScan.scanners.length > 0 && (
              <div className="flex flex-wrap items-center gap-2 text-xs">
                <span className="text-slate-500">Última execução:</span>
                {latestScan.scanners.map((sc) => (
                  <span
                    key={sc.scanner}
                    title={sc.error || `${sc.count} achado(s)`}
                    className={`px-2.5 py-1 rounded-lg border font-mono ${
                      sc.ok
                        ? 'bg-slate-900 border-slate-800 text-slate-300'
                        : 'bg-red-500/10 border-red-500/30 text-red-300'
                    }`}
                  >
                    {sc.scanner}: {sc.ok ? `${sc.count} (${(sc.durationMs / 1000).toFixed(1)}s)` : 'erro'}
                  </span>
                ))}
              </div>
            )}

            {/* Filters */}
            <div className="flex flex-wrap items-center gap-2.5">
              <div className="relative flex-1 min-w-[200px]">
                <Search className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
                <input
                  value={searchQ}
                  onChange={(e) => setSearchQ(e.target.value)}
                  placeholder="Buscar CVE, pacote, regra ou arquivo..."
                  className="w-full pl-9 pr-3 py-2 rounded-xl bg-slate-900 border border-slate-800 text-sm text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-emerald-500/60"
                />
              </div>
              <select
                value={categoryFilter}
                onChange={(e) => setCategoryFilter(e.target.value)}
                className="px-3 py-2 rounded-xl bg-slate-900 border border-slate-800 text-sm text-slate-200"
              >
                <option value="">Todas categorias</option>
                <option value="cve">CVE (Dependências)</option>
                <option value="sast">SAST (Código)</option>
                <option value="secret">Segredos</option>
                <option value="iac">IaC / Docker</option>
              </select>
              <select
                value={severityFilter}
                onChange={(e) => setSeverityFilter(e.target.value)}
                className="px-3 py-2 rounded-xl bg-slate-900 border border-slate-800 text-sm text-slate-200"
              >
                <option value="">Todas severidades</option>
                <option value="CRITICAL">CRITICAL</option>
                <option value="HIGH">HIGH</option>
                <option value="MEDIUM">MEDIUM</option>
                <option value="LOW">LOW</option>
                <option value="INFO">INFO</option>
              </select>
              <select
                value={statusFilter}
                onChange={(e) => setStatusFilter(e.target.value)}
                className="px-3 py-2 rounded-xl bg-slate-900 border border-slate-800 text-sm text-slate-200"
              >
                <option value="open">Abertos</option>
                <option value="resolved">Resolvidos</option>
                <option value="ignored">Ignorados</option>
                <option value="">Todos status</option>
              </select>
            </div>

            {/* Findings List */}
            <div className="space-y-2.5 pb-10">
              {loadingFindings ? (
                <div className="py-12 flex items-center justify-center text-slate-400 gap-2">
                  <Loader2 className="w-5 h-5 animate-spin" />
                  <span>Carregando achados...</span>
                </div>
              ) : findings.length === 0 ? (
                <div className="rounded-2xl border border-dashed border-slate-800 bg-slate-900/30 p-12 text-center">
                  <ShieldCheck className="w-8 h-8 text-emerald-400 mx-auto mb-2" />
                  <p className="text-sm text-slate-300 font-medium">
                    {latestScan
                      ? 'Nenhum achado encontrado com os filtros atuais.'
                      : 'Clique em "Escanear agora" para iniciar a análise completa.'}
                  </p>
                </div>
              ) : (
                findings.map((f) => {
                  const expanded = expandedId === f.id;
                  const cat = CATEGORY_META[f.category];
                  return (
                    <div
                      key={f.id}
                      className="rounded-xl border border-slate-800 bg-slate-900/60 overflow-hidden"
                    >
                      <button
                        onClick={() => setExpandedId(expanded ? null : f.id)}
                        className="w-full p-4 text-left flex items-start gap-3 hover:bg-slate-800/30 transition"
                      >
                        <div className="mt-0.5 text-slate-500">
                          {expanded ? (
                            <ChevronDown className="w-4 h-4" />
                          ) : (
                            <ChevronRight className="w-4 h-4" />
                          )}
                        </div>
                        <div className="flex-1 min-w-0">
                          <div className="flex items-center gap-2 flex-wrap">
                            <span
                              className={`text-[10px] font-bold px-2 py-0.5 rounded border ${SEVERITY_STYLES[f.severity]}`}
                            >
                              {f.severity}
                            </span>
                            <span className="text-[11px] px-2 py-0.5 rounded bg-slate-800 text-slate-300 inline-flex items-center gap-1">
                              {cat.icon}
                              {cat.label}
                            </span>
                            <span className="text-[11px] font-mono text-slate-400">{f.ruleId}</span>
                            {selectedProject.isMonorepo && (
                              <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-indigo-500/15 text-indigo-300 border border-indigo-500/25">
                                {f.subproject === '.' ? 'raiz' : f.subproject}
                              </span>
                            )}
                          </div>
                          <div className="font-medium text-sm text-slate-100 mt-1.5">{f.title}</div>
                          <div className="text-xs text-slate-400 font-mono mt-1 truncate">
                            {f.filePath}
                            {f.lineNumber ? `:${f.lineNumber}` : ''}
                            {f.packageName
                              ? ` · ${f.packageName} (${f.installedVersion ?? '?'}${
                                  f.fixedVersion ? ` → ${f.fixedVersion}` : ''
                                })`
                              : ''}
                          </div>
                        </div>
                      </button>

                      {expanded && (
                        <div className="px-11 pb-4 pt-1 border-t border-slate-800/80 space-y-3 text-sm">
                          <p className="text-slate-300 text-xs leading-relaxed">{f.description}</p>

                          <div className="rounded-xl border border-emerald-500/25 bg-emerald-500/5 p-3">
                            <div className="flex items-center justify-between gap-2 mb-1">
                              <span className="text-[11px] font-semibold uppercase tracking-wider text-emerald-400">
                                Recomendação de correção
                              </span>
                              <button
                                onClick={() => handleCopy(f.id, f.recommendation)}
                                className="flex items-center gap-1 text-[11px] text-emerald-300 hover:text-emerald-200"
                              >
                                {copiedId === f.id ? (
                                  <>
                                    <Check className="w-3.5 h-3.5" />
                                    Copiado
                                  </>
                                ) : (
                                  <>
                                    <Copy className="w-3.5 h-3.5" />
                                    Copiar
                                  </>
                                )}
                              </button>
                            </div>
                            <code className="text-xs text-emerald-100 font-mono break-all">
                              {f.recommendation}
                            </code>
                          </div>

                          <div className="flex items-center justify-between gap-3 flex-wrap pt-1">
                            <div className="flex items-center gap-2">
                              {f.status !== 'resolved' && (
                                <button
                                  onClick={() => handleUpdateStatus(f.id, 'resolved')}
                                  className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-emerald-600/20 hover:bg-emerald-600/30 border border-emerald-500/30 text-emerald-300 text-xs font-medium"
                                >
                                  <CheckCircle2 className="w-3.5 h-3.5" />
                                  Marcar resolvido
                                </button>
                              )}
                              {f.status !== 'ignored' && (
                                <button
                                  onClick={() => handleUpdateStatus(f.id, 'ignored')}
                                  className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-medium"
                                >
                                  <EyeOff className="w-3.5 h-3.5" />
                                  Ignorar
                                </button>
                              )}
                              {f.status !== 'open' && (
                                <button
                                  onClick={() => handleUpdateStatus(f.id, 'open')}
                                  className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-medium"
                                >
                                  <RotateCcw className="w-3.5 h-3.5" />
                                  Reabrir
                                </button>
                              )}
                            </div>

                            {f.referenceUrl && (
                              <a
                                href={f.referenceUrl}
                                target="_blank"
                                rel="noreferrer"
                                className="inline-flex items-center gap-1 text-xs text-sky-400 hover:text-sky-300"
                              >
                                Ver advisory
                                <ExternalLink className="w-3 h-3" />
                              </a>
                            )}
                          </div>
                        </div>
                      )}
                    </div>
                  );
                })
              )}
            </div>
          </div>
        )}
      </main>

      {showPicker && (
        <FolderPickerModal
          onClose={() => setShowPicker(false)}
          onSelect={handleAddProject}
        />
      )}
    </div>
  );
}
