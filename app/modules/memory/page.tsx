import Link from "next/link";
import { ArrowLeft } from "lucide-react";
import { modules } from "@/lib/data/modules";
import { Container } from "@/components/layout/Container";
import { ModuleHeader } from "@/components/modules/ModuleHeader";
import { StepList } from "@/components/modules/StepList";
import { ToolBadge } from "@/components/modules/ToolBadge";
import { DeliverableCard } from "@/components/modules/DeliverableCard";
import { MemoryDetectionLab } from "@/components/lab/MemoryDetectionLab";

export const metadata = {
  title: "Memory Forensics on a Compromised Machine — DFIR Lab",
  description:
    "Identify malicious processes, code injections, and C2 network " +
    "connections inside a RAM dump using Volatility 3 and YARA. Complete " +
    "memory forensics workflow with deliverables and IoC extraction.",
};

export default function MemoryForensicsPage() {
  const memoryModule = modules.find((m) => m.slug === "memory");
  if (!memoryModule) {
    throw new Error("Memory module data missing");
  }

  return (
    <Container className="py-16 md:py-24">
      <Link
        href="/#modules"
        className="mb-10 inline-flex items-center gap-2 font-mono text-xs uppercase tracking-[0.25em] text-muted-fg transition-colors hover:text-accent"
      >
        <ArrowLeft className="h-4 w-4" aria-hidden="true" />
        All modules
      </Link>

      <ModuleHeader module={memoryModule} />

      <section className="mt-16 space-y-6" aria-labelledby="methodology">
        <h2
          id="methodology"
          className="text-2xl font-semibold tracking-tight text-foreground"
        >
          Methodology
        </h2>
        <StepList steps={memoryModule.steps} />
      </section>

      <section className="mt-16 space-y-6" aria-labelledby="lab">
        <div className="space-y-3">
          <p className="font-mono text-[11px] uppercase tracking-[0.3em] text-accent">
            Interactive — case-014 / memory.dmp
          </p>
          <h2
            id="lab"
            className="text-2xl font-semibold tracking-tight text-foreground"
          >
            Detection Lab
          </h2>
          <p className="max-w-3xl text-sm leading-relaxed text-muted-fg">
            A synthetic RAM dump from a compromised WKSTN — verify the hash, inspect
            the PsList/PsScan views, netscan and malfind, flag what you would pull
            into the report, then run the detection rules and see how your triage
            scores against ground truth. Everything runs in your browser.
          </p>
        </div>
        <MemoryDetectionLab />
      </section>

      <section className="mt-16">
        <DeliverableCard items={memoryModule.deliverables} />
      </section>

      <section className="mt-16 space-y-4" aria-labelledby="toolset">
        <h2
          id="toolset"
          className="text-2xl font-semibold tracking-tight text-foreground"
        >
          Toolset
        </h2>
        <div className="flex flex-wrap gap-2">
          {memoryModule.tools.map((tool) => (
            <ToolBadge key={tool} name={tool} />
          ))}
        </div>
      </section>
    </Container>
  );
}
