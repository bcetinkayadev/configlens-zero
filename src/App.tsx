import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type { DragEvent } from 'react';
import { Activity, AlertOctagon, AlertTriangle, ArrowDownToLine, ArrowLeftRight, CheckCircle2, ChevronRight, CircleHelp, CloudOff, Code2, FileCode2, FileJson, FileText, Fingerprint, Globe2, HardDrive, Languages, LockKeyhole, Moon, Network, Play, Search, Shield, ShieldCheck, ShieldAlert, Sun, Upload, X, Zap } from 'lucide-react';
import type { AuditResult, EnvironmentProfile, Finding, Vendor } from './core/schema';
import { applyBaseline, importBaseline, loadBaseline, saveBaseline, type Baseline } from './core/baseline';
import { maskSensitiveText } from './exporters/privacy';
import { exportMarkdown } from './exporters/markdownExporter';
import { exportJson, exportCsv } from './exporters/jsonCsvExporter';
import { exportSarif } from './exporters/sarifExporter';
import { exportCliBundle } from './exporters/cliScriptExporter';
import { openPrintReport } from './exporters/printPdfReport';
import { en } from './i18n/en';
import { tr } from './i18n/tr';
import { ScoreGauge } from './components/ScoreGauge';
import { SeverityBadge } from './components/SeverityBadge';
import fortigate from './samples/fortigate.conf?raw';
import mikrotik from './samples/mikrotik.rsc?raw';
import cisco from './samples/cisco-ios.conf?raw';
import ruijie from './samples/ruijie-rgos.conf?raw';
import pfsense from './samples/pfsense.xml?raw';
import linux from './samples/linux-server.conf?raw';
import driftBefore from './samples/drift-before.conf?raw';
import driftAfter from './samples/drift-after.conf?raw';

type Locale = 'en' | 'tr';
type Mode = 'single' | 'drift';
type BatchEntry = { name: string; raw: string; result: AuditResult };
const demos: Array<{ name: string; vendor: Vendor; raw: string; ext: string }> = [
  { name: 'FortiGate', vendor: 'fortigate', raw: fortigate, ext: 'conf' },
  { name: 'MikroTik', vendor: 'mikrotik', raw: mikrotik, ext: 'rsc' },
  { name: 'Cisco IOS', vendor: 'cisco', raw: cisco, ext: 'conf' },
  { name: 'Ruijie RGOS', vendor: 'ruijie', raw: ruijie, ext: 'conf' },
  { name: 'pfSense', vendor: 'pfsense', raw: pfsense, ext: 'xml' },
  { name: 'Linux', vendor: 'linux', raw: linux, ext: 'conf' },
];
const labels: Record<string, string> = { management: 'Management plane', access: 'Access control', crypto: 'Cryptography', credentials: 'Credentials', logging: 'Logging', hygiene: 'Rule hygiene', segmentation: 'Segmentation', configuration: 'Configuration' };
function download(name: string, contents: string, type = 'text/plain;charset=utf-8') {
  const blob = new Blob([contents], { type }); const url = URL.createObjectURL(blob); const a = document.createElement('a'); a.href = url; a.download = name; a.click(); window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}
function sanitized<T>(value: T): T {
  const walk = (v: unknown): unknown => Array.isArray(v) ? v.map(walk) : v && typeof v === 'object' ? (() => { const entries = Object.entries(v); const secret = entries.some(([k]) => k === 'kind') && entries.some(([k]) => k === 'fingerprint') && entries.some(([k]) => k === 'value'); return Object.fromEntries(entries.map(([k, val]) => [k, secret && k === 'value' ? '[REDACTED]' : walk(val)])); })() : typeof v === 'string' ? maskSensitiveText(v) : v;
  return walk(value) as T;
}
function scoreTone(score: number) { return score >= 85 ? 'good' : score >= 65 ? 'moderate' : score >= 40 ? 'poor' : 'critical'; }
function scoreLabel(score: number, locale: Locale) { return score >= 85 ? (locale === 'tr' ? 'Güçlü' : 'Strong') : score >= 65 ? (locale === 'tr' ? 'Geliştirilmeli' : 'Needs work') : score >= 40 ? (locale === 'tr' ? 'Zayıf' : 'Weak') : (locale === 'tr' ? 'Kritik' : 'Critical'); }
function scoreColor(score: number) { return score >= 85 ? '#31c48d' : score >= 65 ? '#e3b341' : score >= 40 ? '#f08c46' : '#f05252'; }

export default function App() {
  const [locale, setLocale] = useState<Locale>('en');
  const t = locale === 'tr' ? tr : en;
  const [mode, setMode] = useState<Mode>('single');
  const [profile, setProfile] = useState<EnvironmentProfile>('enterprise');
  const [theme, setTheme] = useState<'dark' | 'light'>('dark');
  const [raw, setRaw] = useState('');
  const [rawBefore, setRawBefore] = useState('');
  const [rawAfter, setRawAfter] = useState('');
  const [fileName, setFileName] = useState('configuration.txt');
  const [beforeName, setBeforeName] = useState('before.txt');
  const [afterName, setAfterName] = useState('after.txt');
  const [vendor, setVendor] = useState<Vendor | 'auto'>('auto');
  const [result, setResult] = useState<AuditResult | null>(null);
  const [driftSummary, setDriftSummary] = useState<{ added: number; resolved: number; unchanged: number; delta: number } | null>(null);
  const [selected, setSelected] = useState<Finding | null>(null);
  const [search, setSearch] = useState('');
  const [severityFilter, setSeverityFilter] = useState('all');
  const [categoryFilter, setCategoryFilter] = useState('all');
  const [masked, setMasked] = useState(false);
  const [privacyOpen, setPrivacyOpen] = useState(false);
  const [pasteOpen, setPasteOpen] = useState(false);
  const [pasteText, setPasteText] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [baseline, setBaseline] = useState<Baseline>(() => loadBaseline());
  const [selectedFixes, setSelectedFixes] = useState<string[]>([]);
  const [batchResults, setBatchResults] = useState<BatchEntry[]>([]);
  const [batchFiles, setBatchFiles] = useState<Array<{ name: string; raw: string }>>([]);
  const [batchIndex, setBatchIndex] = useState(0);
  const workerRef = useRef<{ worker: Worker; cancel: (reason: Error) => void } | null>(null);
  const mountedRef = useRef(true);
  const requestCountRef = useRef(0);
  const fileInput = useRef<HTMLInputElement>(null);
  const beforeInput = useRef<HTMLInputElement>(null);
  const afterInput = useRef<HTMLInputElement>(null);
  const sourceRef = useRef<HTMLDivElement>(null);
  const sourceViewerRef = useRef<HTMLDivElement>(null);
  const [dragging, setDragging] = useState(false);
  const [dropTarget, setDropTarget] = useState<'single' | 'before' | 'after'>('single');

  const runWorker = useCallback(async (payload: Record<string, unknown>) => {
    const requestNumber = ++requestCountRef.current;
    workerRef.current?.cancel(new Error('A newer analysis replaced this request.'));
    setBusy(true);
    setError('');
    let activeWorker: Worker | null = null;
    try {
      activeWorker = new Worker(new URL('./workers/audit.worker.ts', import.meta.url), { type: 'module' });
      const response = await new Promise<Record<string, unknown>>((resolve, reject) => {
        let settled = false;
        const timer = window.setTimeout(() => cancel(new Error('Analysis worker timed out. Try a smaller file or inspect malformed input.')), 120_000);
        const cleanup = () => {
          window.clearTimeout(timer);
          if (workerRef.current?.worker === activeWorker) workerRef.current = null;
        };
        const cancel = (reason: Error) => {
          if (settled) return;
          settled = true;
          cleanup();
          activeWorker?.terminate();
          reject(reason);
        };
        workerRef.current = { worker: activeWorker!, cancel };
        activeWorker!.onmessage = event => {
          const data = event.data as Record<string, unknown>;
          if (data.id !== `configlens-${requestNumber}` || settled) return;
          settled = true;
          cleanup();
          resolve(data);
        };
        activeWorker!.onerror = event => {
          if (settled) return;
          settled = true;
          cleanup();
          reject(new Error(event.message || 'Worker execution failed.'));
        };
        activeWorker!.postMessage({ ...payload, id: `configlens-${requestNumber}` });
      });

      if (response.type === 'error') throw new Error(String(response.error));
      if (response.type === 'audit-result') {
        const audit = response.result as AuditResult;
        const withBaseline = { ...audit, findings: applyBaseline(audit.findings, baseline) as Finding[] };
        setBatchResults([]); setBatchIndex(0);
        setResult(withBaseline); setSelected(withBaseline.findings[0] ?? null); setDriftSummary(null); setSelectedFixes([]);
      } else if (response.type === 'drift-result') {
        const audit = response.after as AuditResult;
        const drift = response.drift as { findings: Finding[]; added: Finding[]; resolved: Finding[]; unchanged: Finding[]; scoreDelta: number };
        const withBaseline = { ...audit, findings: applyBaseline(drift.findings, baseline) as Finding[] };
        setBatchResults([]); setBatchIndex(0);
        setResult(withBaseline); setSelected(withBaseline.findings[0] ?? null); setDriftSummary({ added: drift.added.length, resolved: drift.resolved.length, unchanged: drift.unchanged.length, delta: drift.scoreDelta }); setSelectedFixes([]);
      } else if (response.type === 'batch-result') {
        const rows = response.results as Array<{ name: string; result: AuditResult }>;
        const submittedFiles = payload.files as Array<{ name: string; raw: string }> | undefined;
        const next = rows.map((row, index) => ({ name: row.name, raw: submittedFiles?.[index]?.raw ?? '', result: { ...row.result, findings: applyBaseline(row.result.findings, baseline) as Finding[] } }));
        setBatchResults(next); setBatchIndex(0); setDriftSummary(null); setSelectedFixes([]);
        const first = next[0]?.result ?? null;
        setResult(first); setSelected(first?.findings[0] ?? null);
      } else {
        throw new Error('The analysis worker returned an unsupported response.');
      }
    } catch (e) {
      if (mountedRef.current && requestNumber === requestCountRef.current) setError(e instanceof Error ? e.message : String(e));
    } finally {
      activeWorker?.terminate();
      if (workerRef.current?.worker === activeWorker) workerRef.current = null;
      if (mountedRef.current && requestNumber === requestCountRef.current) setBusy(false);
    }
  }, [baseline]);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      workerRef.current?.cancel(new Error('The page was closed during analysis.'));
    };
  }, []);

  const runSingle = (text: string, name = fileName, forced = vendor) => {
    if (!text.trim()) { setError(locale === 'tr' ? 'Önce bir konfigürasyon yükleyin.' : 'Load a configuration first.'); return; }
    if (new Blob([text]).size > 20 * 1024 * 1024) { setError('Configuration exceeds the 20 MiB per-file limit.'); return; }
    setRaw(text); setFileName(name); setBatchFiles([]); setBatchResults([]); setBatchIndex(0);
    void runWorker({ type: 'audit', raw: text, filename: name, vendor: forced === 'auto' ? undefined : forced, profile });
  };
  const runDrift = () => {
    if (!rawBefore.trim() || !rawAfter.trim()) { setError(locale === 'tr' ? 'Drift analizi için önce ve sonra dosyalarının ikisi de gerekli.' : 'Both before and after files are required for drift analysis.'); return; }
    setBatchFiles([]); setBatchResults([]); setBatchIndex(0);
    void runWorker({ type: 'drift', before: rawBefore, after: rawAfter, vendor: vendor === 'auto' ? undefined : vendor, profile });
  };
  const onFiles = async (files: FileList | File[], target: 'single' | 'before' | 'after') => {
    const chosen = Array.from(files);
    if (!chosen.length) return;
    const maxFileBytes = 20 * 1024 * 1024;
    if (target !== 'single' && chosen.length > 1) {
      setError('Select one file for each side of a drift comparison.');
      return;
    }
    if (chosen.length > 10 || chosen.some(file => file.size > maxFileBytes) || chosen.reduce((sum, file) => sum + file.size, 0) > 60 * 1024 * 1024) {
      setError('File limit exceeded. Select at most 10 files, no file over 20 MiB, and no more than 60 MiB total.');
      return;
    }
    try {
      const loaded = await Promise.all(chosen.map(async file => ({ name: file.name, raw: await file.text() })));
      if (target === 'single') {
        const first = loaded[0];
        setRaw(first.raw); setFileName(first.name);
        if (mode === 'single') {
          if (loaded.length > 1) {
            setBatchFiles(loaded);
            void runWorker({ type: 'batch', files: loaded, vendor: vendor === 'auto' ? undefined : vendor, profile });
          } else {
            setBatchFiles([]);
            runSingle(first.raw, first.name);
          }
        } else {
          setError('Switch to Single audit to analyze multiple files.');
        }
      } else {
        const file = loaded[0];
        setBatchFiles([]); setBatchResults([]); setBatchIndex(0);
        if (target === 'before') { setRawBefore(file.raw); setBeforeName(file.name); }
        if (target === 'after') { setRawAfter(file.raw); setAfterName(file.name); }
      }
    } catch {
      setError('The selected file could not be read as text.');
    }
  };
  const loadDemo = (demo: typeof demos[number]) => {
    setMode('single'); setBatchFiles([]); setBatchResults([]); setBatchIndex(0); setVendor(demo.vendor); setRaw(demo.raw); setFileName(`${demo.name.toLowerCase().replace(/\s+/g, '-')}.${demo.ext}`); setDropTarget('single');
    void runWorker({ type: 'audit', raw: demo.raw, filename: demo.name, vendor: demo.vendor, profile });
  };
  const loadDriftDemo = () => { setBatchFiles([]); setBatchResults([]); setBatchIndex(0); setMode('drift'); setVendor('fortigate'); setRawBefore(driftBefore); setRawAfter(driftAfter); setBeforeName('drift-before.conf'); setAfterName('drift-after.conf'); setDropTarget('before'); void runWorker({ type: 'drift', before: driftBefore, after: driftAfter, vendor: 'fortigate', profile }); };

  const findings = result?.findings ?? [];
  const filtered = useMemo(() => findings.filter(f => {
    const term = search.trim().toLowerCase();
    return (severityFilter === 'all' || f.severity === severityFilter) && (categoryFilter === 'all' || f.category === categoryFilter) && (!term || `${f.title} ${f.description} ${f.ruleId} ${f.evidence.join(' ')}`.toLowerCase().includes(term));
  }), [findings, search, severityFilter, categoryFilter]);
  const categories = result ? Object.entries(result.categoryScores) : [];
  const zoneNames = ['wan', 'guest', 'iot', 'dmz', 'lan', 'mgmt'] as const;
  const zoneMatrix = useMemo(() => zoneNames.map(source => ({ source, counts: zoneNames.map(destination => result?.config.firewallRules.filter(rule => rule.enabled && rule.action === 'allow' && rule.srcZone === source && rule.dstZone === destination).length ?? 0) })), [result]);
  const vlanInterfaces = result?.config.interfaces.filter(intf => intf.vlanId !== undefined) ?? [];

  const exportResult = (kind: 'md' | 'json' | 'csv' | 'sarif') => {
    if (!result) return; const r = masked ? sanitized(result) : result;
    if (kind === 'md') download('configlens-report.md', exportMarkdown(r), 'text/markdown;charset=utf-8');
    if (kind === 'json') download('configlens-report.json', exportJson(r), 'application/json');
    if (kind === 'csv') download('configlens-findings.csv', exportCsv(r), 'text/csv;charset=utf-8');
    if (kind === 'sarif') download('configlens.sarif', exportSarif(r), 'application/sarif+json');
  };
  const exportBaseline = () => download('baseline.json', JSON.stringify(baseline, null, 2), 'application/json');
  const addException = (finding: Finding) => {
    const reason = window.prompt(locale === 'tr' ? 'Risk kabul gerekçesi (zorunlu):' : 'Reason for accepting this risk (required):');
    if (!reason?.trim()) return;
    if (reason.trim().length > 1000) { setError('Exception reason must be 1,000 characters or fewer.'); return; }
    const date = window.prompt(locale === 'tr' ? 'Son geçerlilik tarihi (YYYY-MM-DD):' : 'Expiry date (YYYY-MM-DD):', new Date(Date.now() + 30 * 86400000).toISOString().slice(0, 10));
    const parsedDate = date && /^\d{4}-\d{2}-\d{2}$/.test(date) ? new Date(`${date}T23:59:59`) : new Date(Number.NaN);
    if (!date || !Number.isFinite(parsedDate.getTime()) || parsedDate.toISOString().slice(0, 10) !== date || parsedDate.getTime() < Date.now()) { setError('A valid future expiry date is required (YYYY-MM-DD).'); return; }
    const next = { ...baseline, [finding.fingerprint]: { fingerprint: finding.fingerprint, reason: reason.trim(), expiresAt: parsedDate.toISOString(), createdAt: new Date().toISOString() } };
    try { saveBaseline(next); setBaseline(next); setResult(prev => prev ? { ...prev, findings: applyBaseline(prev.findings, next) as Finding[] } : prev); } catch { setError('Browser storage is unavailable or full; the exception was not saved.'); }
  };
  const importBaselineFile = async (file?: File) => { if (!file) return; if (file.size > 2 * 1024 * 1024) { setError('Baseline file exceeds the 2 MiB import limit.'); return; } try { const next = importBaseline(await file.text()); saveBaseline(next); setBaseline(next); setResult(prev => prev ? { ...prev, findings: applyBaseline(prev.findings, next) as Finding[] } : prev); } catch (e) { setError(e instanceof Error ? e.message : 'Baseline file could not be imported.'); } };
  const toggleFix = (id: string) => setSelectedFixes(prev => prev.includes(id) ? prev.filter(x => x !== id) : [...prev, id]);
  const visibleSource = useMemo(() => {
    const source = mode === 'drift' ? (selected?.status === 'resolved' ? rawBefore : rawAfter) : raw; const lines = source.split(/\r?\n/);
    if (!lines.length) return [];
    const center = selected?.lineStart ?? 1; const start = Math.max(1, center - 35); const end = Math.min(lines.length, Math.max(center + 35, 80));
    return lines.slice(start - 1, end).map((line, i) => ({ no: start + i, text: masked ? maskSensitiveText(line) : line }));
  }, [raw, rawBefore, rawAfter, mode, selected, masked]);
  useEffect(() => {
    const highlighted = sourceViewerRef.current?.querySelector<HTMLElement>('.source-line.highlighted');
    highlighted?.scrollIntoView({ block: 'center', behavior: 'smooth' });
  }, [selected, visibleSource]);
  const onDrop = (event: DragEvent) => { event.preventDefault(); setDragging(false); if (event.dataTransfer.files.length) void onFiles(event.dataTransfer.files, dropTarget); };

  return <div className={`app-shell ${theme}`}>
    <header className="topbar">
      <div className="brand"><div className="brand-mark"><ShieldCheck size={22} /></div><div><div className="brand-name">ConfigLens <span>Zero</span></div><div className="brand-sub">{t.subtitle}</div></div></div>
      <div className="top-actions">
        <button className="privacy-pill" onClick={() => setPrivacyOpen(true)}><span className="pulse-dot" />{locale === 'tr' ? 'Sıfır Veri Çıkışı • 0 Bayt Konfigürasyon Gönderildi' : 'Zero-Upload Mode • 0 Config Bytes Sent'}<ChevronRight size={14} /></button>
        <label className="compact-select"><Globe2 size={14} /><select value={profile} onChange={e => { const next = e.target.value as EnvironmentProfile; setProfile(next); if (mode === 'single' && batchFiles.length > 1) void runWorker({ type: 'batch', files: batchFiles, vendor: vendor === 'auto' ? undefined : vendor, profile: next }); else if (mode === 'single' && raw.trim()) void runWorker({ type: 'audit', raw, filename: fileName, vendor: vendor === 'auto' ? undefined : vendor, profile: next }); else if (mode === 'drift' && rawBefore.trim() && rawAfter.trim()) void runWorker({ type: 'drift', before: rawBefore, after: rawAfter, vendor: vendor === 'auto' ? undefined : vendor, profile: next }); }} aria-label={t.profile}><option value="enterprise">Enterprise / Factory</option><option value="datacenter">Data Center</option><option value="smb">SMB / Office</option><option value="homelab">HomeLab</option></select></label>
        <button className="icon-button" title="Language" onClick={() => setLocale(x => x === 'en' ? 'tr' : 'en')}><Languages size={17} /><span>{locale.toUpperCase()}</span></button>
        <button className="icon-button" title="Theme" onClick={() => setTheme(x => x === 'dark' ? 'light' : 'dark')}>{theme === 'dark' ? <Sun size={17} /> : <Moon size={17} />}</button>
      </div>
    </header>

    <main className="main-wrap">
      <section className="page-heading"><div><div className="eyebrow"><span className="eyebrow-line" /> LOCAL-FIRST SECURITY WORKSPACE</div><h1>{t.appTitle}<span className="heading-dot">.</span></h1><p>{locale === 'tr' ? 'Ağ ve sunucu konfigürasyonlarını cihazından çıkarmadan denetle.' : 'Inspect network and server configurations without sending source files anywhere.'}</p></div><div className="runtime-status"><span className="status-indicator" />{locale === 'tr' ? 'Tarayıcı içi analiz hazır' : 'Browser analysis ready'}<span className="runtime-divider" /> <CloudOff size={14} /> OFFLINE-CAPABLE</div></section>

      <section className="control-card">
        <div className="control-head"><div className="mode-tabs"><button className={mode === 'single' ? 'mode-tab active' : 'mode-tab'} onClick={() => { setMode('single'); if (batchResults.length) { setResult(null); setSelected(null); setBatchResults([]); setBatchFiles([]); setBatchIndex(0); } }}><FileCode2 size={15} />{locale === 'tr' ? 'Tekli tarama' : 'Single audit'}</button><button className={mode === 'drift' ? 'mode-tab active' : 'mode-tab'} onClick={() => { setMode('drift'); if (batchResults.length) { setResult(null); setSelected(null); setBatchResults([]); setBatchFiles([]); setBatchIndex(0); } }}><ArrowLeftRight size={15} />{t.drift}</button></div><div className="control-right"><label className="vendor-select"><span>{locale === 'tr' ? 'Parser' : 'Parser'}</span><select value={vendor} onChange={e => { const next = e.target.value as Vendor | 'auto'; setVendor(next); if (mode === 'single' && batchFiles.length > 1) void runWorker({ type: 'batch', files: batchFiles, vendor: next === 'auto' ? undefined : next, profile }); }}><option value="auto">Auto detect</option><option value="fortigate">FortiGate</option><option value="mikrotik">MikroTik</option><option value="cisco">Cisco IOS</option><option value="ruijie">Ruijie RGOS</option><option value="pfsense">pfSense / OPNsense</option><option value="linux">Linux</option><option value="generic">Generic</option></select></label><label className="mask-toggle"><input type="checkbox" checked={masked} onChange={e => setMasked(e.target.checked)} /><span className="toggle-track" /><span>{t.mask}</span></label></div></div>
        {mode === 'single' ? <div className={`drop-zone ${dragging && dropTarget === 'single' ? 'dragging' : ''}`} onDragEnter={e => { e.preventDefault(); setDragging(true); setDropTarget('single'); }} onDragOver={e => e.preventDefault()} onDragLeave={() => setDragging(false)} onDrop={onDrop}>
          <div className="upload-icon"><Upload size={22} /></div><div className="drop-copy"><strong>{t.upload}</strong><span>{locale === 'tr' ? 'FortiGate, RouterOS, IOS, RGOS, XML, SSHD, iptables ve metin dosyaları · En fazla 10 dosya' : 'FortiGate, RouterOS, IOS, RGOS, XML, SSHD, iptables and text files · Up to 10 files'}</span></div>
          <div className="drop-actions"><button className="btn-secondary" onClick={() => fileInput.current?.click()}><Upload size={15} />{locale === 'tr' ? 'Dosya seç' : 'Browse files'}</button><button className="btn-quiet" onClick={() => setPasteOpen(true)}><Code2 size={15} />{t.paste}</button><input ref={fileInput} type="file" multiple accept=".conf,.cfg,.rsc,.txt,.xml,.rules,.save,*/*" hidden onChange={e => { if (e.target.files) void onFiles(e.target.files, 'single'); e.currentTarget.value = ''; }} /></div>
        </div> : <div className="drift-inputs">
          <div className={`drift-drop ${dragging && dropTarget === 'before' ? 'dragging' : ''}`} onDragEnter={e => { e.preventDefault(); setDragging(true); setDropTarget('before'); }} onDragOver={e => e.preventDefault()} onDragLeave={() => setDragging(false)} onDrop={onDrop}><span className="drift-tag">01 / BASELINE</span><strong>{locale === 'tr' ? 'Önceki konfigürasyon' : 'Before configuration'}</strong><small>{beforeName}</small><button className="btn-secondary small" onClick={() => beforeInput.current?.click()}><Upload size={14} />{locale === 'tr' ? 'Dosya seç' : 'Choose file'}</button><input ref={beforeInput} type="file" hidden onChange={e => { if (e.target.files) void onFiles(e.target.files, 'before'); e.currentTarget.value = ''; }} /></div>
          <div className="drift-arrow"><ArrowLeftRight size={19} /></div>
          <div className={`drift-drop ${dragging && dropTarget === 'after' ? 'dragging' : ''}`} onDragEnter={e => { e.preventDefault(); setDragging(true); setDropTarget('after'); }} onDragOver={e => e.preventDefault()} onDragLeave={() => setDragging(false)} onDrop={onDrop}><span className="drift-tag green">02 / CURRENT</span><strong>{locale === 'tr' ? 'Yeni konfigürasyon' : 'After configuration'}</strong><small>{afterName}</small><button className="btn-secondary small" onClick={() => afterInput.current?.click()}><Upload size={14} />{locale === 'tr' ? 'Dosya seç' : 'Choose file'}</button><input ref={afterInput} type="file" hidden onChange={e => { if (e.target.files) void onFiles(e.target.files, 'after'); e.currentTarget.value = ''; }} /></div>
        </div>}
        <div className="demo-row"><span className="demo-label">{locale === 'tr' ? 'ÖRNEK LAB' : 'SAMPLE LAB'}</span>{demos.map(d => <button key={d.vendor} className="demo-chip" onClick={() => loadDemo(d)}>{d.name}</button>)}<button className="demo-chip drift-chip" onClick={loadDriftDemo}><ArrowLeftRight size={12} /> Drift demo</button><span className="demo-spacer" /><button className="baseline-link" onClick={exportBaseline}><ArrowDownToLine size={13} /> baseline.json</button><label className="baseline-link file-label"><Upload size={13} />{locale === 'tr' ? 'İçe aktar' : 'Import'}<input type="file" accept="application/json,.json" hidden onChange={e => { void importBaselineFile(e.target.files?.[0]); e.currentTarget.value = ''; }} /></label></div>
        <div className="scan-footer"><div className="local-note"><LockKeyhole size={14} /><span>{locale === 'tr' ? 'Dosyalar yalnızca bu sekmenin belleğinde işlenir; sunucuya yüklenmez.' : 'Files are processed in this tab memory; no configuration upload occurs.'}</span></div><button className="btn-primary" disabled={busy || (mode === 'single' ? !raw.trim() : !rawBefore.trim() || !rawAfter.trim())} onClick={mode === 'single' ? () => batchFiles.length > 1 ? void runWorker({ type: 'batch', files: batchFiles, vendor: vendor === 'auto' ? undefined : vendor, profile }) : runSingle(raw) : runDrift}><Play size={15} fill="currentColor" />{busy ? (locale === 'tr' ? 'Analiz ediliyor…' : 'Analyzing…') : t.scan}</button></div>
        {error && <div className="error-banner"><AlertTriangle size={15} />{error}<button onClick={() => setError('')}><X size={14} /></button></div>}
      </section>

      {result ? <>
        <section className="results-topline"><div><div className="eyebrow"><span className="eyebrow-line" /> AUDIT OVERVIEW</div><h2>{locale === 'tr' ? 'Güvenlik durumu' : 'Security posture'} <span className="asset-name">/ {result.config.hostname ?? result.config.vendor.toUpperCase()}</span></h2><div className="scan-meta"><span><HardDrive size={13} /> {result.config.vendor}</span><span><FileText size={13} /> {result.config.rawLineCount.toLocaleString()} {locale === 'tr' ? 'satır' : 'lines'}</span><span><Activity size={13} /> {new Date(result.generatedAt).toLocaleString()}</span></div></div><div className="result-actions"><button className="btn-secondary" onClick={() => openPrintReport(masked ? sanitized(result) : result)}><FileText size={14} /> PDF</button><div className="export-menu"><select aria-label={t.export} defaultValue="" onChange={e => { const value = e.target.value; if (value) exportResult(value as 'md' | 'json' | 'csv' | 'sarif'); e.target.value = ''; }}><option value="" disabled>{t.export}…</option><option value="md">Markdown</option><option value="json">JSON</option><option value="csv">CSV</option><option value="sarif">SARIF 2.1.0</option></select></div></div></section>
        {batchResults.length > 1 && <section className="batch-tabs panel" aria-label="Batch analysis results"><div className="batch-caption"><strong>{locale === 'tr' ? 'Toplu analiz' : 'Batch analysis'}</strong><span>{batchResults.length} {locale === 'tr' ? 'dosya' : 'files'} · {locale === 'tr' ? 'Görüntülemek için seçin' : 'Select a file to inspect'}</span></div><div className="batch-tab-list">{batchResults.map((entry, index) => <button key={`${entry.name}-${index}`} className={batchIndex === index ? 'batch-tab active' : 'batch-tab'} onClick={() => { setBatchIndex(index); setRaw(entry.raw); setFileName(entry.name); setResult(entry.result); setSelected(entry.result.findings[0] ?? null); setDriftSummary(null); setSelectedFixes([]); }}>{entry.name}<span>{entry.result.findings.length}</span></button>)}</div></section>}
        {driftSummary && <section className="drift-summary"><div className="drift-stat red"><span>+{driftSummary.added}</span><small>{locale === 'tr' ? 'Yeni risk' : 'New risks'}</small></div><div className="drift-stat green"><span>−{driftSummary.resolved}</span><small>{locale === 'tr' ? 'Çözülen' : 'Resolved'}</small></div><div className="drift-stat"><span>{driftSummary.unchanged}</span><small>{locale === 'tr' ? 'Değişmeyen' : 'Unchanged'}</small></div><div className={`drift-score ${driftSummary.delta >= 0 ? 'green-text' : 'red-text'}`}><span>{driftSummary.delta >= 0 ? '+' : ''}{driftSummary.delta}</span><small>{locale === 'tr' ? 'Skor farkı' : 'Score delta'}</small></div></section>}
        <section className="overview-grid">
          <div className="score-card panel"><div className="panel-head"><div><span className="panel-kicker">POSTURE INDEX</span><h3>{t.score}</h3></div><span className="score-chip">{scoreLabel(result.score, locale)}</span></div><div className="score-body"><ScoreGauge score={result.score} label={scoreLabel(result.score, locale)} /><div className="score-context"><strong>{result.findings.length} {t.findings.toLowerCase()}</strong><span>{locale === 'tr' ? 'Tespit edilen yapılandırma riskleri' : 'configuration risks detected'}</span><div className="severity-mini"><span className="critical-dot" />{result.findings.filter(f => f.severity === 'critical').length} critical <span className="high-dot" />{result.findings.filter(f => f.severity === 'high').length} high</div></div></div></div>
          <div className="category-card panel"><div className="panel-head"><div><span className="panel-kicker">RISK DIMENSIONS</span><h3>{locale === 'tr' ? 'Kategori puanları' : 'Category scores'}</h3></div><span className="subtle-note">{result.profile.toUpperCase()}</span></div><div className="category-bars">{categories.map(([key, value]) => <div className="category-row" key={key}><div className="category-label"><span>{t[key as keyof typeof t] ?? key}</span><b>{value as number}</b></div><div className="bar-track"><div className="bar-fill" style={{ width: `${value}%`, background: scoreColor(value as number) }} /></div></div>)}</div></div>
          <div className="integrity-card panel"><div className="integrity-icon"><ShieldCheck size={20} /></div><div><span className="panel-kicker">DATA INTEGRITY</span><h3>{locale === 'tr' ? 'Yerel işlem doğrulaması' : 'Local processing verified'}</h3><p>{locale === 'tr' ? 'Worker tabanlı analiz · Uzak API yok · Telemetri yok' : 'Worker-based analysis · No remote API · No telemetry'}</p><button className="text-link" onClick={() => setPrivacyOpen(true)}>{locale === 'tr' ? 'Güvenlik mimarisini incele' : 'Review privacy architecture'} <ChevronRight size={13} /></button></div></div>
        </section>

        <section className="zone-panel panel">
          <div className="panel-head"><div><span className="panel-kicker">NETWORK SEGMENTATION</span><h3>{locale === 'tr' ? 'Zone / VLAN erişim matrisi' : 'Zone / VLAN access matrix'}</h3></div><span className="subtle-note">{locale === 'tr' ? 'Açık kurallar · bilinen zone etiketleri' : 'Allow rules · known zone labels'}</span></div>
          <div className="zone-table-wrap"><table className="zone-table"><thead><tr><th>{locale === 'tr' ? 'Kaynak ↓ / Hedef →' : 'Source ↓ / Destination →'}</th>{zoneNames.map(zone => <th key={zone}>{zone.toUpperCase()}</th>)}</tr></thead><tbody>{zoneMatrix.map(row => <tr key={row.source}><th>{row.source.toUpperCase()}</th>{row.counts.map((count, index) => <td key={`${row.source}-${zoneNames[index]}`}>{count ? <span className="zone-count active">{count}</span> : <span className="zone-empty">—</span>}</td>)}</tr>)}</tbody></table></div>
          <div className="vlan-strip"><strong>{locale === 'tr' ? 'Algılanan VLAN arayüzleri' : 'Detected VLAN interfaces'}</strong>{vlanInterfaces.length ? vlanInterfaces.map(intf => <span key={intf.name}>{intf.name} <b>VLAN {intf.vlanId}</b></span>) : <small>{locale === 'tr' ? 'VLAN ID bilgisi ayrıştırılmadı.' : 'No explicit VLAN IDs were parsed.'}</small>}<small className="zone-matrix-note">{locale === 'tr' ? 'Bilinmeyen zone değerleri matrise dahil edilmez; parser kapsamını ve ham satırları doğrulayın.' : 'Unknown zones are excluded from this matrix; verify parser coverage against the raw configuration.'}</small></div>
        </section>

        <section className="workspace-grid">
          <div className="findings-panel panel"><div className="panel-head findings-head"><div><span className="panel-kicker">DETECTION RESULTS</span><h3>{t.findings} <span className="count-pill">{filtered.length}</span></h3></div><div className="finding-filters"><div className="search-box"><Search size={14} /><input value={search} onChange={e => setSearch(e.target.value)} placeholder={t.search} /></div><select value={severityFilter} onChange={e => setSeverityFilter(e.target.value)}><option value="all">{t.all} severity</option>{['critical', 'high', 'medium', 'low', 'info'].map(x => <option key={x} value={x}>{t[x as keyof typeof t]}</option>)}</select><select value={categoryFilter} onChange={e => setCategoryFilter(e.target.value)}><option value="all">{t.all} categories</option>{Object.entries(labels).map(([k, v]) => <option key={k} value={k}>{locale === 'tr' ? ({ management: 'Yönetim', access: 'Erişim', crypto: 'Kriptografi', credentials: 'Kimlik bilgileri', logging: 'Loglama', hygiene: 'Kural hijyeni', segmentation: 'Segmentasyon', configuration: 'Konfigürasyon' } as Record<string, string>)[k] : v}</option>)}</select></div></div>
            <div className="finding-list">{filtered.length ? filtered.map(f => <article key={f.id} className={`finding-item ${selected?.id === f.id ? 'selected' : ''}`} onClick={() => { setSelected(f); setTimeout(() => sourceRef.current?.scrollIntoView({ behavior: 'smooth', block: 'nearest' }), 30); }}><div className="finding-main"><SeverityBadge severity={f.severity} />{f.status === 'new' && <span className="status-badge new">NEW</span>}{f.status === 'resolved' && <span className="status-badge resolved">RESOLVED</span>}{f.status === 'accepted' && <span className="status-badge accepted">ACCEPTED</span>}{f.status === 'expired' && <span className="status-badge expired">EXPIRED</span>}<span className="finding-layer">L{f.layer}</span><span className="finding-category">{labels[f.category] ?? f.category}</span></div><h4>{f.title}</h4><p>{f.description}</p><div className="finding-foot"><span><Code2 size={12} />{f.ruleId}</span><span><FileText size={12} />L{f.lineStart}{f.lineEnd !== f.lineStart ? `–${f.lineEnd}` : ''}</span><span className="finding-confidence">{Math.round(f.confidence * 100)}% confidence</span><ChevronRight size={14} /></div></article>) : <div className="empty-results"><CheckCircle2 size={22} /><strong>{locale === 'tr' ? 'Filtreyle eşleşen bulgu yok' : 'No findings match these filters'}</strong><span>{locale === 'tr' ? 'Filtreleri temizleyin veya başka bir dosya deneyin.' : 'Clear filters or try another configuration.'}</span></div>}</div>
            <div className="findings-footer"><span>{locale === 'tr' ? `${findings.length} toplam bulgu` : `${findings.length} total findings`}</span><span>ENGINE · CLIENT-SIDE / V1</span></div>
          </div>

          <aside className="detail-column">
            <div className="detail-panel panel"><div className="panel-head"><div><span className="panel-kicker">INSPECTION</span><h3>{t.details}</h3></div>{selected && <SeverityBadge severity={selected.severity} />}</div>{selected ? <div className="detail-body"><div className="detail-title"><h4>{selected.title}</h4><p>{selected.description}</p></div><div className="detail-meta"><span><Fingerprint size={13} />{selected.ruleId}</span><span><FileText size={13} />Lines {selected.lineStart}–{selected.lineEnd}</span><span><Activity size={13} />{Math.round(selected.confidence * 100)}%</span></div><div className="detail-section"><label>RECOMMENDATION</label><p>{selected.recommendation}</p></div>{selected.compensatingControls.length > 0 && <div className="comp-controls"><strong><ShieldCheck size={13} /> {locale === 'tr' ? 'Telafi kontrolleri' : 'Compensating controls'}</strong>{selected.compensatingControls.map(x => <span key={x}>{x}</span>)}</div>}<div className="detail-section"><label>EVIDENCE</label><div className="evidence-list">{selected.evidence.map((e, i) => <code key={i}>{masked ? maskSensitiveText(e) : e}</code>)}</div></div><div className="detail-section"><label>COMPLIANCE MAPPING</label><div className="compliance-tags">{selected.compliance.map((c, i) => <span key={i}>{c.framework}<b>{c.control}</b></span>)}</div></div>{(selected.fix?.length || selected.rollback?.length) ? <><div className="cli-section"><div className="cli-head"><label><Code2 size={13} /> PROPOSED CLI FIX</label><button className="copy-button" onClick={() => void navigator.clipboard?.writeText((masked ? maskSensitiveText((selected.fix ?? []).join('\n')) : (selected.fix ?? []).join('\n')))}>COPY</button></div><pre>{masked ? maskSensitiveText((selected.fix ?? []).join('\n')) : (selected.fix ?? []).join('\n')}</pre><div className="cli-head rollback-head"><label><ArrowLeftRight size={13} /> ROLLBACK NOTES</label><button className="copy-button" onClick={() => void navigator.clipboard?.writeText((masked ? maskSensitiveText((selected.rollback ?? []).join('\n')) : (selected.rollback ?? []).join('\n')))}>COPY</button></div><pre>{masked ? maskSensitiveText((selected.rollback ?? []).join('\n')) : (selected.rollback ?? []).join('\n')}</pre></div></> : null}<button className="accept-button" onClick={() => addException(selected)}><Shield size={14} />{selected.status === 'accepted' ? (locale === 'tr' ? 'İstisnayı güncelle' : 'Update exception') : t.exception}</button></div> : <div className="detail-empty"><CircleHelp size={23} /><span>{locale === 'tr' ? 'İncelemek için bir bulgu seçin.' : 'Select a finding to inspect its evidence and remediation.'}</span></div>}</div>
            <div className="source-panel panel" ref={sourceRef}><div className="panel-head"><div><span className="panel-kicker">SOURCE CONTEXT</span><h3><Code2 size={16} /> {t.source}</h3></div><span className="source-lines">{mode === 'drift' ? afterName : fileName}</span></div><div className="source-viewer" ref={sourceViewerRef}>{visibleSource.length ? visibleSource.map(l => <div key={l.no} className={`source-line ${selected && l.no >= selected.lineStart && l.no <= selected.lineEnd ? 'highlighted' : ''}`}><span className="line-number">{String(l.no).padStart(4, '0')}</span><code>{l.text || ' '}</code>{selected && l.no === selected.lineStart && <span className="inline-marker"><AlertOctagon size={12} /> FINDING</span>}</div>) : <div className="source-blank">No source loaded.</div>}</div><div className="source-footer"><span><span className="source-highlight-dot" /> {locale === 'tr' ? 'Bulgu satırları vurgulanır' : 'Finding lines highlighted'}</span><span>{masked ? 'MASKED VIEW' : 'RAW VIEW'}</span></div></div>
          </aside>
        </section>

        <section className="bulk-toolbar panel"><div><div className="bulk-icon"><Zap size={16} /></div><div><strong>{locale === 'tr' ? 'Düzeltme paketi' : 'Remediation bundle'}</strong><span>{locale === 'tr' ? 'CLI şablonlarını seçip tek dosyada topla. Her komut uygulanmadan önce incelenmelidir.' : 'Collect selected CLI templates in one file. Review every command before applying.'}</span></div></div><div className="bulk-controls"><span>{selectedFixes.length} selected</span><button className="btn-secondary small" disabled={!selectedFixes.length} onClick={() => { const text = exportCliBundle(result, selectedFixes); download('configlens-remediation-review.txt', masked ? maskSensitiveText(text) : text); }}><ArrowDownToLine size={14} />{locale === 'tr' ? 'Betik indir' : 'Download bundle'}</button><button className="btn-secondary small" disabled={!selectedFixes.length} onClick={() => void navigator.clipboard?.writeText(masked ? maskSensitiveText(exportCliBundle(result, selectedFixes)) : exportCliBundle(result, selectedFixes))}>Copy</button></div></section>
        <div className="select-fixes-row">{findings.filter(f => f.fix?.length).map(f => <label key={f.id}><input type="checkbox" checked={selectedFixes.includes(f.id)} onChange={() => toggleFix(f.id)} />{f.title}</label>)}</div>
      </> : <section className="empty-workspace"><div className="empty-graphic"><div className="empty-orbit orbit-a" /><div className="empty-orbit orbit-b" /><div className="empty-shield"><ShieldCheck size={34} /></div><span className="orbit-node node-a"><Network size={14} /></span><span className="orbit-node node-b"><LockKeyhole size={14} /></span><span className="orbit-node node-c"><Code2 size={14} /></span></div><h2>{locale === 'tr' ? 'Konfigürasyon güvenliğini görünür kılın' : 'Make configuration risk visible'}</h2><p>{t.empty}<br />{locale === 'tr' ? 'Dosyanız bu tarayıcı sekmesinde ayrıştırılır ve analiz edilir.' : 'Your file is parsed and analyzed inside this browser tab.'}</p><div className="empty-proof"><span><CheckCircle2 size={14} /> No backend</span><span><CheckCircle2 size={14} /> No telemetry</span><span><CheckCircle2 size={14} /> Worker analysis</span></div></section>}

      <footer className="app-footer"><span>CONFIGLENS ZERO <i>·</i> OPEN SOURCE SECURITY TOOLKIT</span><span><LockKeyhole size={12} /> ZERO CONFIG UPLOAD BY DESIGN <i>·</i> MIT LICENSE</span></footer>
    </main>

    {privacyOpen && <div className="modal-backdrop" role="presentation" onClick={() => setPrivacyOpen(false)}><div className="privacy-modal" role="dialog" aria-modal="true" aria-labelledby="privacy-title" onClick={e => e.stopPropagation()}><button className="modal-close" onClick={() => setPrivacyOpen(false)}><X size={18} /></button><div className="modal-shield"><ShieldCheck size={24} /></div><span className="panel-kicker">PRIVACY / ARCHITECTURE</span><h2 id="privacy-title">{locale === 'tr' ? 'Sıfır yükleme mimarisi' : 'Zero-upload architecture'}</h2><p>{locale === 'tr' ? 'Konfigürasyon dosyası hiçbir uygulama sunucusuna, API’ye veya analitik servisine gönderilmez.' : 'Configuration files are never sent to an application server, API, or analytics service.'}</p><div className="privacy-checks"><div><CheckCircle2 size={16} /><span><strong>Client-side only</strong><small>Parsing, IP math, audit engine and reports run in this tab.</small></span></div><div><CheckCircle2 size={16} /><span><strong>Worker isolation</strong><small>Large file analysis runs in a dedicated Web Worker.</small></span></div><div><CheckCircle2 size={16} /><span><strong>Configuration egress blocked</strong><small>Production CSP sets connect-src 'none'. The service worker fetches only same-origin static assets for offline caching; audit inputs and results are never sent.</small></span></div><div><CheckCircle2 size={16} /><span><strong>Local exceptions</strong><small>Baseline exception records stay in this browser's localStorage.</small></span></div></div><div className="network-note"><strong><HardDrive size={14} /> Verify in browser DevTools</strong><span>Open Network → run an audit → confirm there are no request bodies containing configuration content. Initial page/static asset downloads may still appear; those are not config uploads. For offline use, load the app once and then disconnect.</span></div><button className="btn-primary modal-done" onClick={() => setPrivacyOpen(false)}>Understood</button></div></div>}
    {pasteOpen && <div className="modal-backdrop" role="presentation" onClick={() => setPasteOpen(false)}><div className="paste-modal" role="dialog" aria-modal="true" onClick={e => e.stopPropagation()}><button className="modal-close" onClick={() => setPasteOpen(false)}><X size={18} /></button><span className="panel-kicker">LOCAL INPUT</span><h2>{t.paste}</h2><textarea value={pasteText} onChange={e => setPasteText(e.target.value)} placeholder="Paste configuration text…" autoFocus /><div className="paste-actions"><span>{pasteText.length.toLocaleString()} characters</span><button className="btn-primary" disabled={!pasteText.trim()} onClick={() => { setPasteOpen(false); setRaw(pasteText); runSingle(pasteText, 'pasted-configuration.txt'); }}>Analyze locally <Play size={14} /></button></div></div></div>}
  </div>;
}
