import type { Module } from "@/lib/types";

export const modules: Module[] = [
  {
    slug: "timeline",
    title: "Timeline Reconstruction",
    subtitle: "Super-Timeline — Filesystem, Logs & Event Correlation",
    description:
      "Build a defensible super-timeline of an intrusion from a forensic " +
      "disk image using open-source tooling. Correlate filesystem MACB " +
      "metadata, Windows Event Logs, and application artifacts to " +
      "reconstruct the attacker's actions — from initial access to " +
      "exfiltration — second by second.",
    objective:
      "Reconstruct the complete sequence of attacker actions on a " +
      "compromised workstation by correlating filesystem artifacts, event " +
      "logs, and application traces into a single, chronological " +
      "super-timeline.",
    context:
      "You have a forensic image (disk.E01) of a workstation suspected of " +
      "compromise. Logs are incomplete, some files were deleted, and the " +
      "attacker may have timestomped artifacts to hide their tracks. Your " +
      "timeline must hold up to scrutiny.",
    steps: [
      {
        order: 1,
        title: "Acquisition & Integrity Verification",
        body:
          "Verify the forensic image against the acquisition log (SHA256) " +
          "before any analysis begins. Confirm the filesystem type, " +
          "partition layout, and volume serial number. Work exclusively on " +
          "a bit-for-bit copy — never on the original media — and document " +
          "the chain of custody.",
        tools: ["FTK Imager", "sha256sum", "ewfacquire", "Guymager"],
      },
      {
        order: 2,
        title: "Filesystem Timeline (MACB)",
        body:
          "Parse the MFT (NTFS) or inode tables with fls and MFTECmd to " +
          "extract MACB timestamps (Modified, Accessed, Changed, Born). " +
          "Flag impossible-time anomalies — a file created before its " +
          "parent directory, or accessed before it was born — classic " +
          "indicators of timestomping.",
        tools: ["The Sleuth Kit", "fls", "MFTECmd", "Autopsy"],
      },
      {
        order: 3,
        title: "Log & Event Analysis",
        body:
          "Extract Windows Event Logs (Security, System, PowerShell) with " +
          "EvtxECmd. Parse /var/log and web server logs, and recover rotated " +
          "or deleted logs from unallocated space where possible. Map logon " +
          "events (4624/4625), service installations (7045), and process " +
          "creation (4688).",
        tools: ["EvtxECmd", "Plaso", "log2timeline", "EventLog Explorer"],
      },
      {
        order: 4,
        title: "Correlation & Super-Timeline",
        body:
          "Merge every source into a single super-timeline with Plaso. " +
          "Filter noise with psort, then pivot around the initial " +
          "compromise: phishing email → execution → persistence → C2 → " +
          "lateral movement. Annotate each attacker action with UTC " +
          "timestamps and the source artifacts that prove it.",
        tools: ["Plaso", "psort", "log2timeline", "Timeline Explorer"],
      },
      {
        order: 5,
        title: "Reporting & IoC Extraction",
        body:
          "Deliver a chronological narrative of the intrusion: initial " +
          "access vector, persistence mechanisms, lateral movement, and " +
          "exfiltration. Extract indicators — hashes, paths, IPs, registry " +
          "keys — into a structured IoC list ready for EDR and SIEM " +
          "ingestion, mapped to MITRE ATT&CK techniques.",
        tools: ["Timeline Explorer", "grep", "ATT&CK Navigator", "Markdown"],
      },
    ],
    deliverables: [
      "Super-timeline (CSV) covering the full intrusion, UTC-normalized",
      "Annotated chronology of attacker actions with source artifacts",
      "List of timestomped or tampered artifacts with evidence offsets",
      "IoC list (hashes, paths, IPs, registry keys) ready for EDR / SIEM",
      "Executive incident report with containment recommendations",
    ],
    tools: [
      "The Sleuth Kit",
      "Plaso",
      "log2timeline",
      "MFTECmd",
      "EvtxECmd",
      "Autopsy",
      "Timeline Explorer",
    ],
    icon: "Clock",
  },
  {
    slug: "memory",
    title: "Memory Forensics on a Compromised Machine",
    subtitle: "RAM Analysis — Processes, Injection, C2 Connections",
    description:
      "Identify malicious processes, code injections, and command-and-control " +
      "connections inside a RAM dump using Volatility 3 and YARA. A complete " +
      "memory forensics workflow — from acquisition verification to IoC " +
      "extraction and containment recommendations.",
    objective:
      "Identify malicious processes, network connections, and injection " +
      "artifacts inside a memory dump captured from a suspected compromised " +
      "Windows or Linux machine.",
    context:
      "You have a memory dump (memory.dmp) captured from a machine suspected " +
      "of compromise. The attacker may have used stealth techniques — process " +
      "injection, process hollowing, or hidden processes — to evade standard " +
      "detection.",
    steps: [
      {
        order: 1,
        title: "Acquisition & Verification",
        body:
          "Verify the integrity of the dump (compare SHA256 against the " +
          "acquisition log) and identify the target OS and kernel version. " +
          "A corrupted or mismatched dump will silently break Volatility " +
          "symbol resolution.",
        tools: ["sha256sum", "Volatility 3", "WinPmem", "AVML"],
      },
      {
        order: 2,
        title: "Process Analysis",
        body:
          "Use Volatility (or Volatility3) to list processes with pslist, " +
          "pstree, and psscan. Compare the three views: a process visible in " +
          "psscan but missing from pslist indicates DKOM / process unlinking. " +
          "Flag orphan processes, suspicious names, and inconsistent parent " +
          "processes (e.g., svchost.exe spawned by explorer.exe).",
        tools: ["Volatility 3", "pslist", "pstree", "psscan"],
      },
      {
        order: 3,
        title: "Network Analysis",
        body:
          "List active and historical network connections with netscan and " +
          "netstat. Identify connections from suspicious processes to external " +
          "IPs on unusual ports. Cross-reference with known IoC feeds. Watch " +
          "for beaconing patterns — repeated connections at regular intervals.",
        tools: ["Volatility 3", "netscan", "netstat"],
      },
      {
        order: 4,
        title: "Injection Detection",
        body:
          "Run malfind to detect memory regions with RWX permissions or " +
          "executable regions not backed by a file on disk — classic signs of " +
          "code injection (CreateRemoteThread, process hollowing, reflective " +
          "DLL loading). Dump the suspicious regions for further analysis.",
        tools: ["Volatility 3", "malfind", "PEStudio", "strings"],
      },
      {
        order: 5,
        title: "Artifact Extraction",
        body:
          "Extract strings, open handles, and loaded modules associated with " +
          "suspicious processes. Scan the dump with YARA rules for known " +
          "malware families. Recover command lines (cmdline) and environment " +
          "blocks (envars) to understand the attacker's objectives.",
        tools: ["Volatility 3", "strings", "grep", "YARA", "cmdline", "envars"],
      },
    ],
    deliverables: [
      "List of malicious processes (PID, name, full path, parent PID)",
      "Suspicious network connections (source PID, destination IP:port, protocol)",
      "Evidence of code injection or malicious memory regions (with offsets)",
      "Extracted IoCs ready to feed into EDR / firewall blocklists",
      "Containment and remediation recommendations",
    ],
    tools: [
      "Volatility 3",
      "strings",
      "grep",
      "YARA",
      "PEStudio",
      "WinPmem",
      "AVML",
    ],
    icon: "Cpu",
  },
  // TODO: modules 3-4
];
