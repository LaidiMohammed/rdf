# DFIR Lab

Interactive, methodology-first **Digital Forensics & Incident Response** labs — from acquisition to IoC extraction and containment.

## Modules

| # | Module | Route |
|---|--------|-------|
| 01 | Timeline Reconstruction — super-timeline from disk & log artifacts | `/modules/timeline` |
| 02 | Memory Forensics — processes, injection & C2 connections in a RAM dump · interactive Detection Lab (case-014) | `/modules/memory` |

## Stack

Next.js 15 (App Router) · TypeScript strict · Tailwind CSS 4 · Lucide icons · Framer Motion

## Develop

```bash
npm install
npm run dev
```

Quality gates: `npm run lint` · `npx tsc --noEmit` · `npm run build`

## Ethics

All scenarios run on isolated, purpose-built lab images. No third-party systems are ever accessed. For education only.
