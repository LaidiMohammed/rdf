import Link from "next/link";
import { ShieldCheck } from "lucide-react";
import { Container } from "@/components/layout/Container";

export function Navbar() {
  return (
    <header className="sticky top-0 z-50 border-b border-border/80 bg-background/80 backdrop-blur-md">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:absolute focus:left-4 focus:top-3 focus:z-50 focus:rounded-md focus:bg-muted focus:px-4 focus:py-2 focus:font-mono focus:text-sm focus:text-accent"
      >
        Skip to content
      </a>
      <Container className="flex h-16 items-center justify-between">
        <Link
          href="/"
          className="flex items-center gap-2.5 rounded-md"
          aria-label="DFIR Lab — home"
        >
          <span className="flex h-9 w-9 items-center justify-center rounded-lg border border-accent/30 bg-accent-muted">
            <ShieldCheck className="h-5 w-5 text-accent" aria-hidden="true" />
          </span>
          <span className="font-mono text-lg font-semibold tracking-tight text-foreground">
            DFIR<span className="text-accent">_Lab</span>
          </span>
        </Link>

        <nav aria-label="Primary navigation">
          <ul className="flex items-center gap-1 sm:gap-2">
            <li>
              <Link
                href="/#modules"
                className="rounded-md px-3 py-2 font-mono text-xs uppercase tracking-widest text-muted-fg transition-colors hover:text-foreground sm:text-sm"
              >
                Modules
              </Link>
            </li>
            <li>
              <Link
                href="/#about"
                className="rounded-md px-3 py-2 font-mono text-xs uppercase tracking-widest text-muted-fg transition-colors hover:text-foreground sm:text-sm"
              >
                About
              </Link>
            </li>
          </ul>
        </nav>
      </Container>
    </header>
  );
}
