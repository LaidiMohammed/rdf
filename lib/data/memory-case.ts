/* Synthetic case "case-014 / memory.dmp" — all artifacts are fabricated for
 * training. PIDs, paths, hashes and IPs are fictitious and do not describe a
 * real machine, campaign or threat actor. */

export interface CaseProcess {
  pid: number;
  ppid: number;
  name: string;
  path: string;
  signer: "Microsoft" | "Google" | "Unknown";
  threads: number;
  started: string; // HH:MM:SS, UTC
  inPslist: boolean;
  inPsscan: boolean;
}

export interface CaseNetConnection {
  id: string;
  proto: "TCP" | "UDP";
  local: string;
  remote: string;
  pid: number;
  state: "ESTABLISHED" | "CLOSED_WAIT" | "LISTENING" | "—";
  count: number;
  interval?: string;
}

export interface CaseMalfindRegion {
  id: string;
  pid: number;
  address: string;
  protection: "PAGE_EXECUTE_READWRITE" | "PAGE_EXECUTE_READ";
  backing: string | null; // null = not backed by a file on disk
  headers: string; // first bytes, hex
}

export const CASE_INFO = {
  id: "case-014",
  evidence: "memory.dmp",
  sha256: "9f2c4bd1aa06e57bf0f4a1c7d3e89b52f0a41e",
  size: "8.2 GB",
  host: "WKSTN-ACCT-07",
  acquired: "2026-11-09 14:02 UTC",
} as const;

export const CASE_PROCESSES: CaseProcess[] = [
  { pid: 4,    ppid: 0,    name: "System",       path: "—",                                                              signer: "Microsoft", threads: 180, started: "08:51:02", inPslist: true,  inPsscan: true  },
  { pid: 388,  ppid: 4,    name: "smss.exe",     path: "C:\\Windows\\System32\\smss.exe",                               signer: "Microsoft", threads: 3,   started: "08:51:03", inPslist: true,  inPsscan: true  },
  { pid: 428,  ppid: 388,  name: "csrss.exe",    path: "C:\\Windows\\System32\\csrss.exe",                              signer: "Microsoft", threads: 11,  started: "08:51:05", inPslist: true,  inPsscan: true  },
  { pid: 512,  ppid: 428,  name: "wininit.exe",  path: "C:\\Windows\\System32\\wininit.exe",                            signer: "Microsoft", threads: 4,   started: "08:51:05", inPslist: true,  inPsscan: true  },
  { pid: 640,  ppid: 512,  name: "services.exe", path: "C:\\Windows\\System32\\services.exe",                           signer: "Microsoft", threads: 9,   started: "08:51:06", inPslist: true,  inPsscan: true  },
  { pid: 724,  ppid: 512,  name: "lsass.exe",    path: "C:\\Windows\\System32\\lsass.exe",                              signer: "Microsoft", threads: 8,   started: "08:51:06", inPslist: true,  inPsscan: true  },
  { pid: 1024, ppid: 640,  name: "svchost.exe",  path: "C:\\Windows\\System32\\svchost.exe",                            signer: "Microsoft", threads: 22,  started: "08:51:07", inPslist: true,  inPsscan: true  },
  { pid: 2048, ppid: 1024, name: "explorer.exe", path: "C:\\Windows\\explorer.exe",                                     signer: "Microsoft", threads: 30,  started: "08:52:14", inPslist: true,  inPsscan: true  },
  { pid: 3556, ppid: 2048, name: "chrome.exe",   path: "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",    signer: "Google",    threads: 41,  started: "09:02:33", inPslist: true,  inPsscan: true  },
  { pid: 2234, ppid: 2048, name: "svchost.exe",  path: "C:\\Users\\Public\\Downloads\\svchost.exe",                    signer: "Unknown",   threads: 7,   started: "09:14:37", inPslist: true,  inPsscan: true  },
  { pid: 3100, ppid: 2234, name: "scvhost.exe",  path: "C:\\Users\\Public\\AppData\\Roaming\\scvhost.exe",               signer: "Unknown",   threads: 5,   started: "09:14:39", inPslist: true,  inPsscan: true  },
  { pid: 2704, ppid: 2234, name: "rundll32.exe", path: "C:\\Windows\\System32\\rundll32.exe",                           signer: "Microsoft", threads: 3,   started: "09:14:41", inPslist: true,  inPsscan: true  },
  { pid: 4096, ppid: 2048, name: "updater.exe",  path: "C:\\Users\\Public\\AppData\\Local\\Temp\\updater.exe",          signer: "Unknown",   threads: 4,   started: "09:15:02", inPslist: false, inPsscan: true  },
];

export const CASE_NETWORK: CaseNetConnection[] = [
  { id: "net-1", proto: "TCP", local: "10.0.0.47:51012", remote: "185.220.14.9:443",  pid: 2234, state: "ESTABLISHED", count: 9,  interval: "60s" },
  { id: "net-2", proto: "TCP", local: "10.0.0.47:51030", remote: "185.220.14.9:4444", pid: 2234, state: "ESTABLISHED", count: 2                       },
  { id: "net-3", proto: "TCP", local: "10.0.0.47:52340", remote: "91.121.87.44:8443", pid: 4096, state: "ESTABLISHED", count: 5,  interval: "75s" },
  { id: "net-4", proto: "TCP", local: "10.0.0.47:49833", remote: "142.250.74.78:443", pid: 3556, state: "ESTABLISHED", count: 12                      },
  { id: "net-5", proto: "TCP", local: "10.0.0.47:52211", remote: "8.8.8.8:53",        pid: 1024, state: "ESTABLISHED", count: 34                      },
  { id: "net-6", proto: "UDP", local: "10.0.0.47:5353",  remote: "224.0.0.251:5353",  pid: 2048, state: "—",           count: 18                      },
  { id: "net-7", proto: "TCP", local: "10.0.0.47:49152", remote: "103.75.190.28:443", pid: 1024, state: "ESTABLISHED", count: 3                        },
];

export const CASE_MALFIND: CaseMalfindRegion[] = [
  { id: "mf-1", pid: 2234, address: "0x0000019e0a340000", protection: "PAGE_EXECUTE_READWRITE", backing: null,         headers: "4D 5A 90 00 03 00 00 00" },
  { id: "mf-2", pid: 2234, address: "0x0000019e0a380000", protection: "PAGE_EXECUTE_READWRITE", backing: null,         headers: "E8 3A 01 00 00 58 C3" },
  { id: "mf-3", pid: 3100, address: "0x000002b3c1400000", protection: "PAGE_EXECUTE_READWRITE", backing: null,         headers: "4D 5A 90 00 03 00 00 00" },
  { id: "mf-4", pid: 640,  address: "0x00007ff8a1c00000", protection: "PAGE_EXECUTE_READWRITE", backing: "svchost.exe", headers: "4D 5A 90 00 03 00 00 00" },
  { id: "mf-5", pid: 724,  address: "0x0000000001f40000", protection: "PAGE_EXECUTE_READWRITE", backing: "lsass.exe",   headers: "4D 5A 90 00 03 00 00 00" },
];

export type ArtifactKey =
  | "proc:2234" | "proc:2704" | "proc:3100" | "proc:4096"
  | "net:net-1" | "net:net-2" | "net:net-3"
  | "mf:mf-1"   | "mf:mf-2"   | "mf:mf-3";

export const MALICIOUS_KEYS: ReadonlySet<string> = new Set<string>([
  "proc:2234", "proc:2704", "proc:3100", "proc:4096",
  "net:net-1", "net:net-2", "net:net-3",
  "mf:mf-1", "mf:mf-2", "mf:mf-3",
]);

export const TOTAL_MALICIOUS = MALICIOUS_KEYS.size;

export const SCAN_LINES: string[] = [
  "[14:02:11] windows.pslist.PsList ......... 13 processes",
  "[14:02:11] windows.psscan.PsScan ......... 14 processes (1 not in PsList)",
  "[14:02:12] windows.pstree.PsTree ......... tree built (depth 5)",
  "[14:02:12] windows.netscan.NetScan ....... 7 endpoints",
  "[14:02:13] windows.malfind.Malfind ....... 5 RWX regions",
  "[14:02:13] yara -r rules.yar dump ........ 2 hits (mz, inject)",
  "[14:02:13] scoring analyst flags ......... done",
];
