"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  ScanSearch,
  Loader2,
  CheckCircle2,
  Crosshair,
  ChevronDown,
  ExternalLink,
  RotateCcw,
  ShieldAlert,
  AlertOctagon,
  Lock,
  Terminal,
} from "lucide-react";
import {
  CASE_INFO,
  CASE_PROCESSES,
  CASE_NETWORK,
  CASE_MALFIND,
  MALICIOUS_KEYS,
  TOTAL_MALICIOUS,
  SCAN_LINES,
} from "@/lib/data/memory-case";
import { runDetection, type Finding, type Severity } from "@/lib/detection";

type Phase = "ready" | "analyzing" | "done";
type Tab = "processes" | "network" | "malfind";

const SEVERITY_STYLE: Record<Severity, string> = {
  CRITICAL: "border-[#FF5F57]/40 bg-[#FF5F57]/10 text-[#FF8A80]",
  HIGH: "border-[#FEBC2E]/40 bg-[#FEBC2E]/10 text-[#FEBC2E]",
  MEDIUM: "border-[#64D2FF]/40 bg-[#64D2FF]/10 text-[#64D2FF]",
};

const TABS: { id: Tab; label: string; count: number }[] = [
  { id: "processes", label: "Processes · pslist/psscan", count: CASE_PROCESSES.length },
  { id: "network", label: "Network · netscan", count: CASE_NETWORK.length },
  { id: "malfind", label: "Malfind · RWX regions", count: CASE_MALFIND.length },
];

export function MemoryDetectionLab() {
  const [verified, setVerified] = useState(false);
  const [verifying, setVerifying] = useState(false);
  const [tab, setTab] = useState<Tab>("processes");
  const [flags, setFlags] = useState<ReadonlySet<string>>(new Set());
  const [phase, setPhase] = useState<Phase>("ready");
  const [scanLines, setScanLines] = useState<string[]>([]);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [expanded, setExpanded] = useState<ReadonlySet<string>>(new Set());
  const intervalRef = useRef<ReturnType<typeof setInterval> | null>(null);

  useEffect(() => {
    return () => {
      if (intervalRef.current) clearInterval(intervalRef.current);
    };
  }, []);

  const verifyEvidence = useCallback(() => {
    if (verified || verifying) return;
    setVerifying(true);
    window.setTimeout(() => {
      setVerifying(false);
      setVerified(true);
    }, 1100);
  }, [verified, verifying]);

  const runAnalysis = useCallback(() => {
    if (!verified || phase !== "ready") return;
    setPhase("analyzing");
    setScanLines([]);
    const prefersReducedMotion =
      typeof window !== "undefined" &&
      window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    const step = prefersReducedMotion ? 40 : 260;
    let index = 0;
    intervalRef.current = setInterval(() => {
      index += 1;
      setScanLines(SCAN_LINES.slice(0, index));
      if (index >= SCAN_LINES.length) {
        if (intervalRef.current) clearInterval(intervalRef.current);
        setFindings(runDetection());
        setPhase("done");
      }
    }, step);
  }, [verified, phase]);

  const toggleFlag = useCallback((key: string) => {
    setFlags((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  }, []);

  const toggleExpanded = useCallback((id: string) => {
    setExpanded((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }, []);

  const resetCase = useCallback(() => {
    if (intervalRef.current) clearInterval(intervalRef.current);
    setVerified(false);
    setVerifying(false);
    setTab("processes");
    setFlags(new Set());
    setPhase("ready");
    setScanLines([]);
    setFindings([]);
    setExpanded(new Set());
  }, []);

  const scoring = useMemo(() => {
    const correct = [...MALICIOUS_KEYS].filter((k) => flags.has(k)).length;
    const missed = TOTAL_MALICIOUS - correct;
    const falsePositives = [...flags].filter((k) => !MALICIOUS_KEYS.has(k)).length;
    return { correct, missed, falsePositives, total: TOTAL_MALICIOUS };
  }, [flags]);

  const verdict =
    scoring.correct >= 8
      ? { label: "COMPROMISED — containment required", tone: "critical" as const }
      : scoring.correct >= 5
        ? { label: "LIKELY COMPROMISED — review missed artifacts", tone: "high" as const }
        : { label: "INCONCLUSIVE TRIAGE — re-check PsScan and beaconing", tone: "neutral" as const };

  return (
    <div className="grid gap-6 lg:grid-cols-12">
      {/* ── Evidence console ─────────────────────────────────── */}
      <div className="overflow-hidden rounded-2xl border border-border bg-[#0D0D0F] lg:col-span-7">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border px-5 py-3">
          <div className="flex items-center gap-2 font-mono text-xs text-muted-fg">
            <Terminal className="h-4 w-4 text-accent" aria-hidden="true" />
            analyst@dfir-lab:~/cases/{CASE_INFO.id}
          </div>
          <span className="rounded-full border border-border bg-muted px-2.5 py-1 font-mono text-[10px] uppercase tracking-widest text-foreground/80">
            Synthetic case
          </span>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border bg-muted/20 px-5 py-3">
          <div className="min-w-0 font-mono text-[11px] leading-relaxed text-muted-fg">
            <p className="truncate text-foreground/80" title={CASE_INFO.evidence}>
              {CASE_INFO.evidence} · {CASE_INFO.size} · {CASE_INFO.host}
            </p>
            <p className="truncate" title={CASE_INFO.sha256}>
              sha256 {CASE_INFO.sha256.slice(0, 16)}…
            </p>
          </div>
          <button
            type="button"
            onClick={verifyEvidence}
            disabled={verified || verifying}
            className="inline-flex h-9 shrink-0 items-center gap-2 rounded-lg border border-accent/40 bg-accent-muted px-3 font-mono text-xs font-semibold uppercase tracking-wider text-accent transition-colors hover:border-accent disabled:cursor-default disabled:opacity-80"
          >
            {verifying ? (
              <>
                <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                Verifying
              </>
            ) : verified ? (
              <>
                <CheckCircle2 className="h-4 w-4" aria-hidden="true" />
                Hash verified
              </>
            ) : (
              <>
                <Lock className="h-4 w-4" aria-hidden="true" />
                Verify evidence
              </>
            )}
          </button>
        </div>

        {/* Tabs */}
        <div role="tablist" aria-label="Evidence views" className="flex flex-wrap gap-2 border-b border-border px-5 pt-4">
          {TABS.map((t) => (
            <button
              key={t.id}
              role="tab"
              aria-selected={tab === t.id}
              aria-controls={`panel-${t.id}`}
              id={`tab-${t.id}`}
              onClick={() => setTab(t.id)}
              className={`rounded-t-lg border-b-2 px-3 py-2 font-mono text-[11px] font-semibold uppercase tracking-wider transition-colors ${
                tab === t.id
                  ? "border-accent text-accent"
                  : "border-transparent text-muted-fg hover:text-foreground"
              }`}
            >
              {t.label}
              <span className="ml-1.5 text-muted-fg">({t.count})</span>
            </button>
          ))}
        </div>

        {/* Panels */}
        <div id="panel-processes" role="tabpanel" aria-labelledby="tab-processes" hidden={tab !== "processes"} className="p-4">
          <div className="grid grid-cols-[2.5rem_2.5rem_minmax(0,1fr)_minmax(0,2fr)_5.5rem_2rem] gap-2 border-b border-border px-2 pb-2 font-mono text-[10px] uppercase tracking-widest text-muted-fg">
            <span>PID</span><span>PPID</span><span>Name</span><span>Path</span><span>Signer</span><span aria-hidden="true" />
          </div>
          <ul className="divide-y divide-border/60">
            {CASE_PROCESSES.map((p) => {
              const key = `proc:${p.pid}`;
              const flagged = flags.has(key);
              return (
                <li
                  key={p.pid}
                  className={`grid grid-cols-[2.5rem_2.5rem_minmax(0,1fr)_minmax(0,2fr)_5.5rem_2rem] items-center gap-2 px-2 py-2 transition-colors ${
                    flagged ? "bg-accent-muted/40" : ""
                  }`}
                >
                  <span className="font-mono text-xs text-foreground/90">{p.pid}</span>
                  <span className="font-mono text-xs text-muted-fg">{p.ppid}</span>
                  <span className="min-w-0 truncate font-mono text-xs font-semibold text-foreground" title={p.name}>
                    {p.name}
                    {!p.inPslist && (
                      <span className="ml-1.5 rounded border border-[#FF5F57]/40 bg-[#FF5F57]/10 px-1 py-0.5 font-sans text-[9px] font-bold uppercase text-[#FF8A80]">
                        hidden
                      </span>
                    )}
                  </span>
                  <span className="min-w-0 truncate font-mono text-[11px] text-muted-fg" title={p.path}>
                    {p.path}
                  </span>
                  <span className={`truncate font-mono text-[10px] ${p.signer === "Unknown" ? "text-[#FEBC2E]" : "text-muted-fg"}`}>
                    {p.signer}
                  </span>
                  <FlagButton flagged={flagged} onToggle={() => toggleFlag(key)} label={`Flag PID ${p.pid} (${p.name})`} />
                </li>
              );
            })}
          </ul>
        </div>

        <div id="panel-network" role="tabpanel" aria-labelledby="tab-network" hidden={tab !== "network"} className="p-4">
          <div className="grid grid-cols-[2.5rem_minmax(0,1fr)_minmax(0,1.4fr)_3rem_4.5rem_2rem] gap-2 border-b border-border px-2 pb-2 font-mono text-[10px] uppercase tracking-widest text-muted-fg">
            <span>Proto</span><span>Local</span><span>Remote</span><span>PID</span><span>Count</span><span aria-hidden="true" />
          </div>
          <ul className="divide-y divide-border/60">
            {CASE_NETWORK.map((c) => {
              const key = `net:${c.id}`;
              const flagged = flags.has(key);
              return (
                <li
                  key={c.id}
                  className={`grid grid-cols-[2.5rem_minmax(0,1fr)_minmax(0,1.4fr)_3rem_4.5rem_2rem] items-center gap-2 px-2 py-2 transition-colors ${
                    flagged ? "bg-accent-muted/40" : ""
                  }`}
                >
                  <span className="font-mono text-xs text-foreground/90">{c.proto}</span>
                  <span className="min-w-0 truncate font-mono text-[11px] text-muted-fg" title={c.local}>{c.local}</span>
                  <span className="min-w-0 truncate font-mono text-[11px] text-foreground/90" title={c.remote}>{c.remote}</span>
                  <span className="font-mono text-xs text-muted-fg">{c.pid}</span>
                  <span className="font-mono text-[11px] text-foreground/80">
                    ×{c.count}
                    {c.interval && <span className="text-[#FEBC2E]"> ~{c.interval}</span>}
                  </span>
                  <FlagButton flagged={flagged} onToggle={() => toggleFlag(key)} label={`Flag connection to ${c.remote}`} />
                </li>
              );
            })}
          </ul>
        </div>

        <div id="panel-malfind" role="tabpanel" aria-labelledby="tab-malfind" hidden={tab !== "malfind"} className="p-4">
          <div className="grid grid-cols-[3rem_minmax(0,1.2fr)_minmax(0,1.6fr)_minmax(0,1fr)_2rem] gap-2 border-b border-border px-2 pb-2 font-mono text-[10px] uppercase tracking-widest text-muted-fg">
            <span>PID</span><span>Address</span><span>Protection</span><span>Backing</span><span aria-hidden="true" />
          </div>
          <ul className="divide-y divide-border/60">
            {CASE_MALFIND.map((r) => {
              const key = `mf:${r.id}`;
              const flagged = flags.has(key);
              return (
                <li
                  key={r.id}
                  className={`grid grid-cols-[3rem_minmax(0,1.2fr)_minmax(0,1.6fr)_minmax(0,1fr)_2rem] items-center gap-2 px-2 py-2 transition-colors ${
                    flagged ? "bg-accent-muted/40" : ""
                  }`}
                >
                  <span className="font-mono text-xs text-foreground/90">{r.pid}</span>
                  <span className="min-w-0 truncate font-mono text-[11px] text-foreground/90" title={r.address}>{r.address}</span>
                  <span className="min-w-0 truncate font-mono text-[10px] text-[#FEBC2E]" title={r.protection}>{r.protection}</span>
                  <span className="min-w-0 truncate font-mono text-[11px] text-muted-fg" title={r.backing ?? "none"}>
                    {r.backing ?? "none"}
                  </span>
                  <FlagButton flagged={flagged} onToggle={() => toggleFlag(key)} label={`Flag region ${r.address}`} />
                </li>
              );
            })}
          </ul>
          <p className="border-t border-border px-2 pt-3 font-mono text-[10px] leading-relaxed text-muted-fg">
            All regions listed are RWX. File-backed regions (mf-4, mf-5) are common on Windows and are usually benign — your call.
          </p>
        </div>

        <p className="border-t border-border px-5 py-3 font-mono text-[10px] uppercase tracking-widest text-muted-fg">
          Flag what you would pull into the report — then run the rules.
        </p>
      </div>

      {/* ── Triage panel ─────────────────────────────────────── */}
      <div className="flex flex-col gap-6 lg:col-span-5">
        {phase === "ready" && (
          <div className="flex h-full flex-col items-center justify-center gap-5 rounded-2xl border border-border bg-muted/30 p-8 text-center">
            {verified ? (
              <>
                <ScanSearch className="h-12 w-12 text-accent" aria-hidden="true" />
                <div className="space-y-2">
                  <p className="font-mono text-xs uppercase tracking-[0.3em] text-accent">Evidence verified</p>
                  <h3 className="text-2xl font-semibold tracking-tight text-foreground">Run the detection rules</h3>
                  <p className="max-w-xs text-sm leading-relaxed text-muted-fg">
                    9 rules: DKOM, masquerading, unsigned paths, LOLBins, beaconing, C2 ports, malfind. Your flags are scored against the ground truth.
                  </p>
                </div>
                <button
                  type="button"
                  onClick={runAnalysis}
                  className="inline-flex h-12 items-center gap-2 rounded-lg bg-accent px-6 font-mono text-sm font-semibold uppercase tracking-wider text-[#0A0A0B] transition-transform hover:-translate-y-0.5"
                >
                  Run detection
                  <ScanSearch className="h-4 w-4" aria-hidden="true" />
                </button>
              </>
            ) : (
              <>
                <Lock className="h-12 w-12 text-muted-fg" aria-hidden="true" />
                <div className="space-y-2">
                  <p className="font-mono text-xs uppercase tracking-[0.3em] text-muted-fg">Step 1</p>
                  <h3 className="text-2xl font-semibold tracking-tight text-foreground">Verify the evidence first</h3>
                  <p className="max-w-xs text-sm leading-relaxed text-muted-fg">
                    Chain of custody: recompute the SHA-256 of memory.dmp and compare it against the acquisition log before any analysis.
                  </p>
                </div>
                <p className="font-mono text-[11px] text-muted-fg">
                  Expected: <span className="text-foreground/80">{CASE_INFO.sha256.slice(0, 16)}…</span>
                </p>
              </>
            )}
          </div>
        )}

        {phase !== "ready" && (
          <div className="flex flex-col gap-4 rounded-2xl border border-border bg-[#0D0D0F] p-5">
            <div className="flex items-center justify-between gap-3">
              <p className="font-mono text-[11px] uppercase tracking-[0.3em] text-accent">
                {phase === "analyzing" ? "Analysis in progress" : "Findings"}
              </p>
              {phase === "done" && (
                <button
                  type="button"
                  onClick={resetCase}
                  className="inline-flex items-center gap-1.5 rounded-md border border-border px-2 py-1 font-mono text-[10px] uppercase tracking-wider text-muted-fg transition-colors hover:text-foreground"
                >
                  <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
                  Reset case
                </button>
              )}
            </div>
            <div className="min-h-[10rem] space-y-1.5 font-mono text-[11px] leading-relaxed text-foreground/80">
              {scanLines.map((line) => (
                <p key={line}>{line}</p>
              ))}
              {phase === "analyzing" && (
                <p className="flex items-center gap-2 text-muted-fg">
                  <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                  running…
                </p>
              )}
            </div>
          </div>
        )}

        {phase === "done" && (
          <>
            {/* Verdict */}
            <div
              className={`rounded-2xl border p-5 ${
                verdict.tone === "critical"
                  ? "border-[#FF5F57]/40 bg-[#FF5F57]/10"
                  : verdict.tone === "high"
                    ? "border-[#FEBC2E]/40 bg-[#FEBC2E]/10"
                    : "border-border bg-muted/30"
              }`}
            >
              <div className="flex items-start gap-3">
                <AlertOctagon
                  className={`mt-0.5 h-6 w-6 shrink-0 ${verdict.tone === "critical" ? "text-[#FF8A80]" : verdict.tone === "high" ? "text-[#FEBC2E]" : "text-muted-fg"}`}
                  aria-hidden="true"
                />
                <div>
                  <p className="font-mono text-sm font-bold uppercase tracking-wider text-foreground">
                    {verdict.label}
                  </p>
                  <p className="mt-1.5 font-mono text-xs text-muted-fg">
                    You flagged <span className="text-accent">{scoring.correct}/{scoring.total}</span> malicious artifacts ·{" "}
                    <span className={scoring.falsePositives > 0 ? "text-[#FEBC2E]" : "text-foreground/80"}>
                      {scoring.falsePositives} false positive{scoring.falsePositives === 1 ? "" : "s"}
                    </span>
                    {scoring.missed > 0 && <> · missed {scoring.missed}</>}
                  </p>
                </div>
              </div>
            </div>

            {/* Findings list */}
            <div className="flex flex-col gap-2">
              <p className="font-mono text-[11px] uppercase tracking-[0.3em] text-muted-fg">
                {findings.length} findings — click to expand
              </p>
              <ul className="max-h-[28rem] space-y-2 overflow-y-auto pr-1">
                {findings.map((f) => {
                  const isOpen = expanded.has(f.id);
                  return (
                    <li key={f.id} className="overflow-hidden rounded-xl border border-border bg-muted/30">
                      <button
                        type="button"
                        onClick={() => toggleExpanded(f.id)}
                        aria-expanded={isOpen}
                        className="flex w-full items-center gap-3 px-4 py-3 text-left"
                      >
                        <span className={`shrink-0 rounded-md border px-1.5 py-0.5 font-mono text-[9px] font-bold uppercase tracking-wider ${SEVERITY_STYLE[f.severity]}`}>
                          {f.severity}
                        </span>
                        <span className="min-w-0 flex-1">
                          <span className="block truncate text-xs font-semibold text-foreground" title={f.title}>
                            {f.title}
                          </span>
                          <span className="block font-mono text-[10px] text-muted-fg">
                            {f.id} · {f.rule} ·{" "}
                            <span className="text-accent">{f.mitre}</span>
                          </span>
                        </span>
                        <ChevronDown
                          className={`h-4 w-4 shrink-0 text-muted-fg transition-transform ${isOpen ? "rotate-180" : ""}`}
                          aria-hidden="true"
                        />
                      </button>
                      {isOpen && (
                        <div className="space-y-3 border-t border-border px-4 py-3 text-xs leading-relaxed">
                          <p className="rounded-md border border-border bg-background px-3 py-2 font-mono text-[11px] text-foreground/90">
                            {f.evidence}
                          </p>
                          <p className="text-muted-fg">{f.explanation}</p>
                          <p className="text-foreground/80">
                            <span className="font-semibold text-accent">Containment — </span>
                            {f.containment}
                          </p>
                          <a
                            href={f.mitreUrl}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="inline-flex items-center gap-1.5 font-mono text-[10px] uppercase tracking-wider text-accent hover:underline"
                          >
                            MITRE ATT&amp;CK — {f.mitre}
                            <ExternalLink className="h-3 w-3" aria-hidden="true" />
                          </a>
                        </div>
                      )}
                    </li>
                  );
                })}
              </ul>
            </div>

            {/* Containment recommendations */}
            <div className="rounded-2xl border border-accent/20 bg-accent-muted p-5">
              <div className="flex items-center gap-2">
                <ShieldAlert className="h-5 w-5 text-accent" aria-hidden="true" />
                <h3 className="font-mono text-xs font-semibold uppercase tracking-[0.25em] text-foreground">
                  Containment — case-014
                </h3>
              </div>
              <ol className="mt-3 list-decimal space-y-2 pl-5 text-sm leading-relaxed text-foreground/90">
                <li>Isolate WKSTN-ACCT-07 now (switchport shutdown / EDR isolation). Do not reboot.</li>
                <li>Perimeter-block 185.220.14.9 and 91.121.87.44; retro-hunt netflow fleet-wide.</li>
                <li>Dump PID 2234/3100 regions, hash the PE payloads, hunt across the fleet.</li>
                <li>Reset every credential used on this host; reimage from known-good media.</li>
              </ol>
            </div>
          </>
        )}
      </div>
    </div>
  );
}

function FlagButton({
  flagged,
  onToggle,
  label,
}: {
  flagged: boolean;
  onToggle: () => void;
  label: string;
}) {
  return (
    <button
      type="button"
      onClick={onToggle}
      aria-pressed={flagged}
      aria-label={label}
      title={flagged ? "Unflag" : "Flag as suspicious"}
      className={`flex h-8 w-8 items-center justify-center rounded-lg border transition-colors ${
        flagged
          ? "border-accent/50 bg-accent text-[#0A0A0B]"
          : "border-border text-muted-fg hover:border-accent/40 hover:text-accent"
      }`}
    >
      <Crosshair className="h-4 w-4" aria-hidden="true" />
    </button>
  );
}
