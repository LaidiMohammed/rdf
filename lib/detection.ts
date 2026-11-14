/* Detection rules for case-014 — pure functions over the synthetic dataset.
 * Each rule maps to a real technique and a published ATT&CK ID. */
import {
  CASE_PROCESSES,
  CASE_NETWORK,
  CASE_MALFIND,
} from "@/lib/data/memory-case";

export type Severity = "CRITICAL" | "HIGH" | "MEDIUM";

export interface Finding {
  id: string;
  rule: string;
  mitre: string;
  mitreUrl: string;
  severity: Severity;
  title: string;
  evidence: string;
  explanation: string;
  containment: string;
}

const SUSPICIOUS_TLD_DIRS = ["\\public\\", "\\temp\\", "\\appdata\\"];
const TYPOSQUATS = new Set(["scvhost.exe", "svch0st.exe", "svcchost.exe", "lsasss.exe", "services1.exe"]);
const C2_PORTS = new Set([4444, 1337, 8443, 8080, 5555]);
const LOL_BINARIES = new Set(["rundll32.exe", "regsvr32.exe", "mshta.exe", "wscript.exe"]);

export function runDetection(): Finding[] {
  const findings: Finding[] = [];
  let n = 0;
  const id = () => `DFIR-DET-${String(++n).padStart(3, "0")}`;
  const byPid = new Map(CASE_PROCESSES.map((p) => [p.pid, p]));

  // 1 — DKOM / process unlinking: in psscan, missing from pslist
  for (const p of CASE_PROCESSES) {
    if (p.inPsscan && !p.inPslist) {
      findings.push({
        id: id(),
        rule: "PSLIST-PSSCAN-MISMATCH",
        mitre: "T1014",
        mitreUrl: "https://attack.mitre.org/techniques/T1014/",
        severity: "CRITICAL",
        title: "Hidden process — present in psscan, absent from pslist",
        evidence: `PID ${p.pid} · ${p.name} · ${p.path}`,
        explanation:
          "psscan carves process structures directly from pool memory, while " +
          "pslist walks the doubly-linked EPROCESS list. A process visible to " +
          "psscan but missing from pslist has been unlinked — DKOM (Direct " +
          "Kernel Object Manipulation) or an equivalent unlinking rootkit.",
        containment:
          "Isolate the host from the network. Do not reboot — volatile evidence is lost. Capture the process region with psscan for offline analysis.",
      });
    }
  }

  // 2 — svchost.exe whose parent is not services.exe (classic masquerade)
  for (const p of CASE_PROCESSES) {
    if (p.name.toLowerCase() === "svchost.exe") {
      const parent = byPid.get(p.ppid);
      if (parent && parent.name.toLowerCase() !== "services.exe" && p.pid !== 4) {
        findings.push({
          id: id(),
          rule: "SVCHOST-BAD-PARENT",
          mitre: "T1036",
          mitreUrl: "https://attack.mitre.org/techniques/T1036/",
          severity: "CRITICAL",
          title: "svchost.exe spawned by a non-service parent",
          evidence: `PID ${p.pid} · svchost.exe ← parent ${parent.name} (PID ${parent.pid})`,
          explanation:
            "Legitimate svchost.exe is always a direct child of services.exe. " +
            "A svchost whose parent is explorer.exe (or any user-session " +
            "process) is an attacker-controlled binary wearing a trusted name.",
          containment:
            "Kill PID on a cloned image only — otherwise acquire first. Block the binary path via EDR and hunt the same hash across the fleet.",
        });
      }
    }
  }

  // 3 — Typosquatted system process names
  for (const p of CASE_PROCESSES) {
    if (TYPOSQUATS.has(p.name.toLowerCase())) {
      findings.push({
        id: id(),
        rule: "NAME-TYPOSQUAT",
        mitre: "T1036",
        mitreUrl: "https://attack.mitre.org/techniques/T1036/",
        severity: "HIGH",
        title: "System-process typosquat detected",
        evidence: `PID ${p.pid} · ${p.name} · ${p.path}`,
        explanation:
          `"${p.name}" is a deliberate misspelling of a system binary — ` +
          "crafted to survive a casual glance at Task Manager. Combined with " +
          "an unsigned ImageBase outside System32, this is user-mode masquerading.",
        containment:
          "Quarantine the image file, extract its hash, and hunt for the same name across endpoints (EDR query: process name).",
      });
    }
  }

  // 4 — Unsigned binary outside System32 in user-writable directories
  for (const p of CASE_PROCESSES) {
    if (p.signer !== "Unknown") continue;
    if (p.path === "—") continue;
    const lowered = p.path.toLowerCase();
    if (SUSPICIOUS_TLD_DIRS.some((d) => lowered.includes(d))) {
      findings.push({
        id: id(),
        rule: "UNSIGNED-USER-WRITABLE-PATH",
        mitre: "T1204",
        mitreUrl: "https://attack.mitre.org/techniques/T1204/",
        severity: "HIGH",
        title: "Unsigned binary running from a user-writable path",
        evidence: `PID ${p.pid} · ${p.name} · ${p.path}`,
        explanation:
          "User-writable directories (Public, Temp, AppData) are write-capable " +
          "for standard users — malware lives there because it can. A signed-" +
          "Microsoft-binary story does not survive this check.",
        containment:
          "EDR: block the hash and path. Check prefetch/Amcache for prior executions and persistence (Run keys, scheduled tasks, services).",
      });
    }
  }

  // 5 — LOLBins spawned by an unverified parent
  for (const p of CASE_PROCESSES) {
    if (!LOL_BINARIES.has(p.name.toLowerCase())) continue;
    const parent = byPid.get(p.ppid);
    if (parent && parent.signer === "Unknown") {
      findings.push({
        id: id(),
        rule: "LOLBIN-SUSPICIOUS-PARENT",
        mitre: "T1218",
        mitreUrl: "https://attack.mitre.org/techniques/T1218/",
        severity: "MEDIUM",
        title: "Signed LOLBin spawned by an unverified process",
        evidence: `PID ${p.pid} · ${p.name} ← parent ${parent.name} (PID ${parent.pid}, signer: Unknown)`,
        explanation:
          "rundll32/regsvr32/mshta are signed Microsoft binaries proxy-executed " +
          "to bypass application control. Their parent chain here starts at an " +
          "unsigned binary, which is the giveaway.",
        containment:
          "Review the rundll32 command line (windows.cmdline.Cmdline) for the DLL it loaded — that DLL is the payload.",
      });
    }
  }

  // 6 — Beaconing: same remote endpoint contacted on a fixed interval
  for (const c of CASE_NETWORK) {
    if (c.interval && c.count >= 5) {
      const proc = byPid.get(c.pid);
      findings.push({
        id: id(),
        rule: "C2-BEACONING-INTERVAL",
        mitre: "T1071.001",
        mitreUrl: "https://attack.mitre.org/techniques/T1071.001/",
        severity: "CRITICAL",
        title: "Beaconing pattern — periodic callback to C2",
        evidence: `PID ${c.pid} (${proc?.name ?? "?"}) · ${c.remote} · ${c.count} connections every ${c.interval}`,
        explanation:
          "Human browsing is bursty; implants are metronomic. Same destination, " +
          "same port, fixed interval — this is a C2 heartbeat, not traffic.",
        containment:
          "Block the remote IP at the perimeter. Sinkhole or proxy the domain. Hunt the interval pattern across the fleet (Zeek/SIEM interval query).",
      });
    }
  }

  // 7 — Outbound to known C2-style ports from user processes
  for (const c of CASE_NETWORK) {
    const remotePort = Number(c.remote.split(":")[1]);
    if (C2_PORTS.has(remotePort)) {
      const proc = byPid.get(c.pid);
      findings.push({
        id: id(),
        rule: "C2-UNUSUAL-PORT",
        mitre: "T1571",
        mitreUrl: "https://attack.mitre.org/techniques/T1571/",
        severity: "HIGH",
        title: "Outbound connection on a non-standard C2 port",
        evidence: `PID ${c.pid} (${proc?.name ?? "?"}) · ${c.proto} → ${c.remote}`,
        explanation:
          `Port ${remotePort} is a frequent C2 and reverse-shell rendezvous port. ` +
          "HTTPS-on-443 would blend in; 4444/8443 is the operator not bothering.",
        containment:
          "Perimeter block + retro-hunt netflow for the same 5-tuple. Check the process memory for the beacon config (decryption usually trivial).",
      });
    }
  }

  // 8 — Network traffic originating from a DKOM-hidden process
  for (const c of CASE_NETWORK) {
    const proc = byPid.get(c.pid);
    if (proc && proc.inPsscan && !proc.inPslist) {
      findings.push({
        id: id(),
        rule: "HIDDEN-PID-NETWORK",
        mitre: "T1071",
        mitreUrl: "https://attack.mitre.org/techniques/T1071/",
        severity: "CRITICAL",
        title: "Network activity from a hidden process",
        evidence: `PID ${c.pid} (${proc.name}, invisible to pslist) → ${c.remote}`,
        explanation:
          "A process that voluntarily unlinks itself from the kernel list and " +
          "then opens sockets is not running Windows Update. This confirms the " +
          "DKOM finding isn't a parsing artifact.",
        containment:
          "Treat the host as fully compromised: isolate, acquire, reimage. Rotate every credential that touched this machine.",
      });
    }
  }

  // 9 — Malfind: RWX, not backed by a file, MZ header → injected PE
  for (const r of CASE_MALFIND) {
    const isRwx = r.protection.includes("EXECUTE") && r.protection.includes("READWRITE");
    if (!isRwx) continue;
    if (r.backing !== null) continue; // file-backed RWX is noisy on Windows — skip
    const isMz = r.headers.toUpperCase().startsWith("4D 5A");
    findings.push({
      id: id(),
      rule: isMz ? "MALFIND-INJECTED-PE" : "MALFIND-SHELLCODE",
      mitre: "T1055",
      mitreUrl: "https://attack.mitre.org/techniques/T1055/",
      severity: isMz ? "CRITICAL" : "HIGH",
      title: isMz ? "Injected PE in an anonymous RWX region" : "Executable shellcode in an anonymous RWX region",
      evidence: `PID ${r.pid} · ${r.address} · ${r.protection} · backing: none · headers: ${r.headers.slice(0, 23)}…`,
      explanation:
        "Executable memory that no file on disk backs is the signature of code " +
        (isMz
          ? "injection (CreateRemoteThread / reflective DLL loading) — the 4D 5A (MZ) " +
            "header means a whole PE image was written into the victim's address space."
          : "injection — the region is not a mapped image, it is a raw code stub."),
      containment:
        "Dump the region (windows.memmap / malfind -D), extract the payload, hash it and hunt fleet-wide. The parent chain tells you the initial access vector.",
    });
  }

  return findings;
}
