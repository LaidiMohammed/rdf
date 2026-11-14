import Link from "next/link";
import { ArrowLeft } from "lucide-react";
import { modules } from "@/lib/data/modules";
import { Container } from "@/components/layout/Container";
import { ModuleHeader } from "@/components/modules/ModuleHeader";
import { StepList } from "@/components/modules/StepList";
import { ToolBadge } from "@/components/modules/ToolBadge";
import { DeliverableCard } from "@/components/modules/DeliverableCard";

export const metadata = {
  title: "Timeline Reconstruction — DFIR Lab",
  description:
    "Build a defensible super-timeline of an intrusion from a forensic disk " +
    "image: filesystem MACB metadata, Windows Event Logs and application " +
    "artifacts correlated with Plaso and The Sleuth Kit.",
};

export default function TimelineModulePage() {
  const timelineModule = modules.find((m) => m.slug === "timeline");
  if (!timelineModule) {
    throw new Error("Timeline module data missing");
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

      <ModuleHeader module={timelineModule} />

      <section className="mt-16 space-y-6" aria-labelledby="methodology">
        <h2
          id="methodology"
          className="text-2xl font-semibold tracking-tight text-foreground"
        >
          Methodology
        </h2>
        <StepList steps={timelineModule.steps} />
      </section>

      <section className="mt-16">
        <DeliverableCard items={timelineModule.deliverables} />
      </section>

      <section className="mt-16 space-y-4" aria-labelledby="toolset">
        <h2
          id="toolset"
          className="text-2xl font-semibold tracking-tight text-foreground"
        >
          Toolset
        </h2>
        <div className="flex flex-wrap gap-2">
          {timelineModule.tools.map((tool) => (
            <ToolBadge key={tool} name={tool} />
          ))}
        </div>
      </section>
    </Container>
  );
}
