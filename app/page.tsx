import Link from "next/link";
import {
  ArrowRight,
  ArrowDown,
  CheckCircle2,
  GraduationCap,
  Briefcase,
  Terminal,
  FlaskConical,
  ShieldCheck,
  ScanSearch,
} from "lucide-react";
import { Container } from "@/components/layout/Container";
import { ModuleIcon } from "@/components/modules/ModuleIcon";
import { modules } from "@/lib/data/modules";

const totalSteps = modules.reduce((acc, m) => acc + m.steps.length, 0);
const uniqueTools = new Set(modules.flatMap((m) => m.tools)).size;

export default function Home() {
  return (
    <>
      {/* ── Hero ─────────────────────────────────────────────── */}
      <section className="hero-glow relative overflow-hidden border-b border-border">
        <div className="bg-grid pointer-events-none absolute inset-0 opacity-40" aria-hidden="true" />
        <Container className="relative grid gap-12 py-16 sm:py-20 lg:grid-cols-12 lg:items-center lg:py-28">
          <div className="space-y-8 lg:col-span-7">
            <p className="inline-flex items-center gap-2 rounded-full border border-accent/30 bg-accent-muted px-4 py-1.5 font-mono text-[11px] font-medium uppercase tracking-[0.25em] text-accent">
              <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-accent" aria-hidden="true" />
              Digital Forensics &amp; Incident Response
            </p>

            <h1 className="max-w-3xl text-5xl font-semibold leading-[1.05] tracking-tight text-foreground sm:text-6xl">
              Reconstruct the intrusion,{" "}
              <span className="text-accent">artifact by artifact.</span>
            </h1>

            <p className="max-w-2xl text-lg leading-relaxed text-muted-fg">
              Methodology-first, hands-on DFIR labs — from disk timelines to
              memory forensics. Every module follows the same discipline:
              acquire, verify, analyze, extract IoCs, contain. No black boxes,
              no guesswork.
            </p>

            <div className="flex flex-wrap items-center gap-4">
              <Link
                href="#modules"
                className="inline-flex h-12 items-center gap-2 rounded-lg bg-accent px-6 font-mono text-sm font-semibold uppercase tracking-wider text-[#0A0A0B] transition-transform hover:-translate-y-0.5"
              >
                Explore modules
                <ArrowDown className="h-4 w-4" aria-hidden="true" />
              </Link>
              <Link
                href="#about"
                className="inline-flex h-12 items-center gap-2 rounded-lg border border-border bg-muted/40 px-6 font-mono text-sm font-semibold uppercase tracking-wider text-foreground transition-colors hover:border-accent/40 hover:text-accent"
              >
                About the lab
              </Link>
            </div>

            <dl className="flex flex-wrap gap-x-8 gap-y-3 border-t border-border pt-6 font-mono text-xs uppercase tracking-[0.2em] text-muted-fg">
              <div className="flex items-baseline gap-2">
                <dt className="sr-only">Modules</dt>
                <dd className="text-lg font-semibold text-foreground">
                  {String(modules.length).padStart(2, "0")}
                </dd>
                modules
              </div>
              <div className="flex items-baseline gap-2">
                <dt className="sr-only">Guided steps</dt>
                <dd className="text-lg font-semibold text-foreground">{totalSteps}</dd>
                guided steps
              </div>
              <div className="flex items-baseline gap-2">
                <dt className="sr-only">Tools covered</dt>
                <dd className="text-lg font-semibold text-foreground">{uniqueTools}</dd>
                tools covered
              </div>
            </dl>
          </div>

          {/* Terminal panel */}
          <div className="lg:col-span-5">
            <div
              className="overflow-hidden rounded-2xl border border-border bg-[#0D0D0F] shadow-[0_0_80px_-20px_rgba(0,229,160,0.15)]"
              role="img"
              aria-label="Terminal session: verifying a RAM dump with sha256sum, listing processes with Volatility 3, and flagging an injected memory region with malfind"
            >
              <div className="flex items-center gap-2 border-b border-border px-4 py-3">
                <span className="h-3 w-3 rounded-full bg-[#FF5F57]" aria-hidden="true" />
                <span className="h-3 w-3 rounded-full bg-[#FEBC2E]" aria-hidden="true" />
                <span className="h-3 w-3 rounded-full bg-[#28C840]" aria-hidden="true" />
                <span className="ml-3 font-mono text-xs text-muted-fg">
                  analyst@dfir-lab: ~/cases/case-014
                </span>
              </div>
              <div className="space-y-3 px-5 py-5 font-mono text-[12px] leading-relaxed sm:text-[13px]">
                <p className="text-muted-fg">
                  <span className="text-accent">$</span> sha256sum memory.dmp
                </p>
                <p className="text-foreground/70">
                  9f2c…a41e&nbsp;&nbsp;<span className="text-accent">[OK]</span> matches acquisition log
                </p>
                <p className="text-muted-fg">
                  <span className="text-accent">$</span> vol -f memory.dmp windows.pslist.PsList
                </p>
                <p className="text-foreground/70">
                  PID 512&nbsp;&nbsp;lsass.exe<br />
                  PID 2234&nbsp;svchost.exe <span className="text-[#FEBC2E]">← spawned by explorer.exe</span>
                </p>
                <p className="text-muted-fg">
                  <span className="text-accent">$</span> vol -f memory.dmp windows.malfind.Malfind
                </p>
                <p className="text-foreground/70">
                  0x0000019e`0a340000&nbsp;&nbsp;<span className="text-[#FF5F57]">PAGE_EXECUTE_READWRITE</span><br />
                  injected PE header — 4 sections, dumped to ./dumps/
                </p>
                <p className="text-muted-fg">
                  <span className="text-accent">$</span>{" "}
                  <span className="inline-block h-4 w-2 translate-y-0.5 animate-pulse bg-accent align-baseline" aria-hidden="true" />
                </p>
              </div>
            </div>
          </div>
        </Container>
      </section>

      {/* ── Modules grid ─────────────────────────────────────── */}
      <section id="modules" className="scroll-mt-20 border-b border-border py-16 sm:py-20" aria-labelledby="modules-heading">
        <Container>
          <div className="mb-10 flex flex-wrap items-end justify-between gap-6">
            <div className="space-y-3">
              <p className="font-mono text-[11px] uppercase tracking-[0.3em] text-accent">
                Curriculum
              </p>
              <h2 id="modules-heading" className="text-3xl font-semibold tracking-tight text-foreground sm:text-4xl">
                Investigation modules
              </h2>
            </div>
            <p className="max-w-sm text-sm leading-relaxed text-muted-fg">
              Each lab mirrors a real engagement: scope it, collect the
              evidence, run the analysis, report the findings.
            </p>
          </div>

          <div className="grid gap-6 md:grid-cols-2">
            {modules.map((mod, index) => (
              <article
                key={mod.slug}
                className="group flex flex-col rounded-2xl border border-border bg-muted/30 p-6 transition-colors hover:border-accent/40 sm:p-8"
              >
                <div className="flex items-center justify-between">
                  <span className="flex h-12 w-12 items-center justify-center rounded-xl border border-accent/30 bg-accent-muted">
                    <ModuleIcon icon={mod.icon} className="h-6 w-6 text-accent" />
                  </span>
                  <span className="font-mono text-xs uppercase tracking-[0.3em] text-muted-fg">
                    Module {String(index + 1).padStart(2, "0")}
                  </span>
                </div>

                <h3 className="mt-6 text-2xl font-semibold leading-snug tracking-tight text-foreground">
                  {mod.title}
                </h3>
                <p className="mt-2 font-mono text-[11px] uppercase leading-relaxed tracking-[0.2em] text-accent">
                  {mod.subtitle}
                </p>
                <p className="mt-4 text-sm leading-relaxed text-muted-fg">
                  {mod.description}
                </p>

                <div className="mt-6 flex flex-wrap gap-2">
                  {mod.tools.slice(0, 4).map((tool) => (
                    <span
                      key={tool}
                      className="rounded-md border border-border bg-background px-2 py-0.5 font-mono text-[11px] text-foreground/70"
                    >
                      {tool}
                    </span>
                  ))}
                  {mod.tools.length > 4 && (
                    <span className="rounded-md border border-border bg-background px-2 py-0.5 font-mono text-[11px] text-muted-fg">
                      +{mod.tools.length - 4}
                    </span>
                  )}
                </div>

                <div className="mt-auto pt-8">
                  <Link
                    href={`/modules/${mod.slug}`}
                    className="inline-flex items-center gap-2 font-mono text-sm font-semibold uppercase tracking-[0.2em] text-accent transition-colors hover:text-foreground"
                    aria-label={`Read module: ${mod.title}`}
                  >
                    Read module
                    <ArrowRight className="h-4 w-4 transition-transform group-hover:translate-x-1" aria-hidden="true" />
                  </Link>
                </div>
              </article>
            ))}
          </div>
        </Container>
      </section>

      {/* ── About ────────────────────────────────────────────── */}
      <section id="about" className="scroll-mt-20 py-16 sm:py-20" aria-labelledby="about-heading">
        <Container className="grid gap-12 lg:grid-cols-2">
          <div className="space-y-6">
            <p className="font-mono text-[11px] uppercase tracking-[0.3em] text-accent">
              About the lab
            </p>
            <h2 id="about-heading" className="text-3xl font-semibold tracking-tight text-foreground sm:text-4xl">
              Methodology you can defend in front of a jury.
            </h2>
            <p className="leading-relaxed text-muted-fg">
              DFIR Lab is a portfolio of interactive investigation modules built
              around one rule: every finding must be traceable to evidence.
              Each module walks through a complete case on isolated lab images —
              the same discipline used by professional incident responders,
              scaled down to a laptop.
            </p>
            <ul className="space-y-4">
              {[
                "Hash-verified acquisition — work on bit-for-bit copies, never the original media",
                "Repeatable, documented workflow — every step lists the tools that prove it",
                "IoC-driven containment — outputs you can feed straight into EDR and SIEM",
              ].map((point) => (
                <li key={point} className="flex items-start gap-3">
                  <CheckCircle2 className="mt-0.5 h-5 w-5 shrink-0 text-accent" aria-hidden="true" />
                  <span className="text-sm leading-relaxed text-foreground/90">{point}</span>
                </li>
              ))}
            </ul>
          </div>

          <div className="space-y-4">
            <div className="rounded-2xl border border-border bg-muted/30 p-6">
              <div className="flex items-center gap-3">
                <GraduationCap className="h-5 w-5 text-accent" aria-hidden="true" />
                <h3 className="font-mono text-xs font-semibold uppercase tracking-[0.25em] text-foreground">
                  Who it&apos;s for
                </h3>
              </div>
              <ul className="mt-4 space-y-3 text-sm text-muted-fg">
                <li className="flex gap-2"><span className="font-mono text-accent">01</span> DFIR students building a defensible investigation habit</li>
                <li className="flex gap-2"><span className="font-mono text-accent">02</span> Junior analysts preparing for SOC / IR rotations</li>
                <li className="flex gap-2"><span className="font-mono text-accent">03</span> Hiring managers evaluating real forensic thinking</li>
              </ul>
            </div>

            <div className="rounded-2xl border border-border bg-muted/30 p-6">
              <div className="flex items-center gap-3">
                <FlaskConical className="h-5 w-5 text-accent" aria-hidden="true" />
                <h3 className="font-mono text-xs font-semibold uppercase tracking-[0.25em] text-foreground">
                  Ethics &amp; scope
                </h3>
              </div>
              <p className="mt-4 text-sm leading-relaxed text-muted-fg">
                All scenarios run on isolated, purpose-built lab images. No
                third-party system is ever accessed, and no real data is used.
                The labs exist to teach evidence-driven reasoning — not to
                enable misuse.
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-3 rounded-2xl border border-accent/20 bg-accent-muted p-6">
              <ShieldCheck className="h-5 w-5 shrink-0 text-accent" aria-hidden="true" />
              <p className="text-sm leading-relaxed text-foreground/90">
                <span className="font-semibold text-accent">Ground rule —</span>{" "}
                if you didn&apos;t document it, it didn&apos;t happen. Every lab
                ends in written, reproducible evidence.
              </p>
            </div>
          </div>
        </Container>
      </section>

      {/* ── Closing CTA ──────────────────────────────────────── */}
      <section className="border-t border-border py-14">
        <Container className="flex flex-col items-center gap-6 text-center">
          <ScanSearch className="h-8 w-8 text-accent" aria-hidden="true" />
          <h2 className="max-w-2xl text-2xl font-semibold tracking-tight text-foreground sm:text-3xl">
            The evidence is already there. Learn to read it.
          </h2>
          <Link
            href="#modules"
            className="inline-flex h-12 items-center gap-2 rounded-lg bg-accent px-6 font-mono text-sm font-semibold uppercase tracking-wider text-[#0A0A0B] transition-transform hover:-translate-y-0.5"
          >
            Start with the first module
            <ArrowRight className="h-4 w-4" aria-hidden="true" />
          </Link>
          <p className="flex items-center gap-2 font-mono text-[10px] uppercase tracking-[0.3em] text-muted-fg">
            <Terminal className="h-3.5 w-3.5" aria-hidden="true" />
            Acquire · Analyze · Extract · Contain
          </p>
          <p className="flex items-center gap-2 font-mono text-[10px] uppercase tracking-[0.3em] text-muted-fg">
            <Briefcase className="h-3.5 w-3.5" aria-hidden="true" />
            Built for DFIR students and junior analysts
          </p>
        </Container>
      </section>
    </>
  );
}
