/* Brainstormdf — The Place of Digital Forensics
 * Synthetic forensic datasets for hackathon & educational demonstration.
 * All hashes, IPs, and hostnames are synthetic.
 */
(function (global) {
  const DEFAULT_DATA = {
    analyst: "Elena Vance · Lead DFIR Analyst",
    activeCaseId: "BDF-2026-041",
    cases: [
      {
        id: "BDF-2026-041",
        title: "Endpoint & Cloud Exfiltration Review",
        investigator: "Elena Vance",
        priority: "Critical",
        status: "In Progress",
        progress: 76,
        createdAt: "2026-11-26T08:41:03Z",
        notes: "Authorized investigation of workstation image disk.img, logical mobile archive phone.zip, and Chromium SQLite profile artifacts."
      },
      {
        id: "BDF-2026-042",
        title: "Identity Anomaly & After-Hours VPN Access",
        investigator: "Marcus Chen",
        priority: "High",
        status: "Open",
        progress: 48,
        createdAt: "2026-11-25T14:20:00Z",
        notes: "Audit of anomalous single sign-on sessions, unregistered authenticator push events, and SIEM security logs."
      },
      {
        id: "BDF-2026-043",
        title: "Removable USB Media Custody Audit",
        investigator: "Priya Nair",
        priority: "Medium",
        status: "Under Review",
        progress: 89,
        createdAt: "2026-11-24T09:15:00Z",
        notes: "Investigation of unauthorized USB mass storage devices mounted to finance lab workstations."
      },
      {
        id: "BDF-2026-044",
        title: "Phishing Attachment Sandbox Triage",
        investigator: "Elena Vance",
        priority: "Low",
        status: "Closed",
        progress: 100,
        createdAt: "2026-11-21T11:05:00Z",
        notes: "Static analysis and EXIF metadata review of quarantined email archive. Closed without persistence."
      }
    ],
    evidence: [
      {
        id: "E-1042",
        caseId: "BDF-2026-041",
        name: "disk.img",
        type: "Raw Disk Image (E01/RAW)",
        sizeBytes: 4294967296,
        sha256: "8a7c41d0f9b2e6410c8d2a9f4431e5b687c092d4e1f7a38c9012b4a6d8e521df",
        acquiredAt: "2026-11-27T11:32:08Z",
        modifiedAt: "2026-11-27T08:19:44Z",
        investigator: "Elena Vance",
        custodyStatus: "Read-Only Mounted · Forensic Vault #02",
        verification: "VERIFIED",
        lastChecked: "2026-11-27T11:33:10Z",
        custodyLog: [
          { ts: "2026-11-27T11:32:08Z", actor: "Elena Vance", action: "Hardware write-blocker image acquired and SHA-256 registered." },
          { ts: "2026-11-27T11:33:10Z", actor: "Brainstormdf Verifier", action: "Automated post-intake digest matched intake record." }
        ]
      },
      {
        id: "E-1043",
        caseId: "BDF-2026-041",
        name: "phone.zip",
        type: "Logical Mobile Backup Archive",
        sizeBytes: 842190336,
        sha256: "0d927b3c14a89e55f11b7a2c9043d6e8f2190a44c55b81e2d3f4a6b7c901a88c",
        acquiredAt: "2026-11-27T09:52:14Z",
        modifiedAt: "2026-11-27T07:45:12Z",
        investigator: "Elena Vance",
        custodyStatus: "Sealed · Evidence Locker A",
        verification: "VERIFIED",
        lastChecked: "2026-11-27T10:15:00Z",
        custodyLog: [
          { ts: "2026-11-27T09:52:14Z", actor: "Elena Vance", action: "Logical mobile backup sealed in tamper-evident container." },
          { ts: "2026-11-27T10:15:00Z", actor: "Brainstormdf Verifier", action: "Digest verified against acquisition manifest." }
        ]
      },
      {
        id: "E-1044",
        caseId: "BDF-2026-041",
        name: "browser.db",
        type: "SQLite Browser Profile Store",
        sizeBytes: 48234496,
        sha256: "71ef90ab22c4d819e3f01122aabb4455ccdd6677eeff889900112233445509aa",
        acquiredAt: "2026-11-27T10:48:21Z",
        modifiedAt: "2026-11-27T08:55:01Z",
        investigator: "Marcus Chen",
        custodyStatus: "Analyzed · Working Read-Only Clone",
        verification: "VERIFIED",
        lastChecked: "2026-11-27T10:50:19Z",
        custodyLog: [
          { ts: "2026-11-27T10:48:21Z", actor: "Marcus Chen", action: "Extracted Chromium History & Downloads tables." },
          { ts: "2026-11-27T10:50:19Z", actor: "Brainstormdf Verifier", action: "Read-only working copy hash matches master." }
        ]
      },
      {
        id: "E-1045",
        caseId: "BDF-2026-041",
        name: "archive_07.zip",
        type: "Encrypted ZIP Archive",
        sizeBytes: 184549376,
        sha256: "54bc81fe39a10044b9d8e7c6a5f403928172635445566778899aabbccdde4e10",
        acquiredAt: "2026-11-27T09:15:44Z",
        modifiedAt: "2026-11-27T09:12:09Z",
        investigator: "Elena Vance",
        custodyStatus: "Quarantined · Secondary Sandbox Triage",
        verification: "REVIEW",
        lastChecked: "2026-11-27T09:18:02Z",
        custodyLog: [
          { ts: "2026-11-27T09:15:44Z", actor: "Elena Vance", action: "Discovered in user Downloads staging directory." },
          { ts: "2026-11-27T09:18:02Z", actor: "Brainstormdf Triage", action: "Flagged REVIEW: AE-2 encryption and 7.98 entropy." }
        ]
      },
      {
        id: "E-1046",
        caseId: "BDF-2026-042",
        name: "idp_auth_events.jsonl",
        type: "Identity Provider Audit Log",
        sizeBytes: 12845056,
        sha256: "31a9f4c28e110b7d94e6a32219c87f00445566778899aabbccddeeff1122c304",
        acquiredAt: "2026-11-26T16:10:11Z",
        modifiedAt: "2026-11-26T16:00:00Z",
        investigator: "Marcus Chen",
        custodyStatus: "Preserved · SIEM Immutable Export",
        verification: "ALERT",
        lastChecked: "2026-11-27T08:05:10Z",
        custodyLog: [
          { ts: "2026-11-26T16:10:11Z", actor: "Marcus Chen", action: "Exported IdP authentication telemetry for user j.miller." },
          { ts: "2026-11-27T08:05:10Z", actor: "Brainstormdf Verifier", action: "ALERT: Trailing block signature discrepancy on line 4,812." }
        ]
      }
    ],
    artifacts: {
      browser: [
        {
          id: "BR-401",
          caseId: "BDF-2026-041",
          evidenceId: "E-1044",
          timestamp: "2026-11-27 09:11:20",
          summary: "https://cloud-drop.example.invalid/upload/session-991",
          source: "Chromium History · Profile 1",
          risk: "Critical",
          details: {
            url: "https://cloud-drop.example.invalid/upload/session-991",
            visitType: "Typed / Direct Navigation",
            durationSec: 412,
            downloadedFile: "archive_07.zip",
            userAccount: "j.miller@corp-demo.local"
          }
        },
        {
          id: "BR-402",
          caseId: "BDF-2026-041",
          evidenceId: "E-1044",
          timestamp: "2026-11-27 09:04:08",
          summary: "https://intranet.corp-demo.local/finance/q4-projections",
          source: "Chromium History · Profile 1",
          risk: "High",
          details: {
            url: "https://intranet.corp-demo.local/finance/q4-projections",
            visitType: "Link Transition",
            durationSec: 185,
            exportedAsset: "q4_vendor_ledger.csv",
            userAccount: "j.miller@corp-demo.local"
          }
        },
        {
          id: "BR-403",
          caseId: "BDF-2026-041",
          evidenceId: "E-1044",
          timestamp: "2026-11-27 08:30:44",
          summary: "Extension Installed: SessionSync Helper (Unverified)",
          source: "Browser Extensions Manifest",
          risk: "Medium",
          details: {
            extensionId: "demoext-9912-abcd",
            permissions: "cookies, webRequest, storage",
            installSource: "Unpacked local manifest",
            userAccount: "j.miller@corp-demo.local"
          }
        }
      ],
      filesystem: [
        {
          id: "FS-501",
          caseId: "BDF-2026-041",
          evidenceId: "E-1042",
          timestamp: "2026-11-27 09:12:09",
          summary: "/Users/jmiller/Downloads/archive_07.zip (Created)",
          source: "APFS / NTFS MFT Journal",
          risk: "Critical",
          details: {
            path: "/Users/jmiller/Downloads/archive_07.zip",
            size: "176.0 MB",
            entropy: "7.98 / 8.0 (Encrypted payload)",
            maceTimestamps: "Created 09:12:09 · Modified 09:12:09",
            ownerSid: "S-1-5-21-1042-501"
          }
        },
        {
          id: "FS-502",
          caseId: "BDF-2026-041",
          evidenceId: "E-1042",
          timestamp: "2026-11-27 09:09:31",
          summary: "/Users/jmiller/Documents/Staging/export_batch.tar (Deleted)",
          source: "File System Unallocated Index",
          risk: "High",
          details: {
            path: "/Users/jmiller/Documents/Staging/export_batch.tar",
            state: "Unlinked / Recoverable Inode #88412",
            size: "194.2 MB",
            note: "Removed 2 minutes after archive_07.zip creation"
          }
        },
        {
          id: "FS-503",
          caseId: "BDF-2026-043",
          evidenceId: "E-1042",
          timestamp: "2026-11-27 08:18:55",
          summary: "Removable Volume Mounted: SANDISK_ULTRA_64G",
          source: "USBSTOR / DiskArbitration Log",
          risk: "Medium",
          details: {
            deviceSerial: "DEMO-USB-0049182",
            mountPoint: "/Volumes/TRANSFER_64G",
            filesystem: "exFAT",
            durationMounted: "14m 20s"
          }
        }
      ],
      network: [
        {
          id: "NW-601",
          caseId: "BDF-2026-041",
          evidenceId: "E-1042",
          timestamp: "2026-11-27 09:14:50",
          summary: "TLS Outbound Spike → 198.51.100.44:443 (176.4 MB)",
          source: "Endpoint NetFlow Telemetry",
          risk: "Critical",
          details: {
            dstIp: "198.51.100.44",
            sniHost: "cloud-drop.example.invalid",
            bytesOut: "184,968,192 bytes",
            process: "browser_helper (PID 4821)",
            geoAsn: "AS64512 · Unrecognized Cloud Relay"
          }
        },
        {
          id: "NW-602",
          caseId: "BDF-2026-042",
          evidenceId: "E-1046",
          timestamp: "2026-11-27 03:42:11",
          summary: "DNS Query Burst to Dynamic Subdomains (*.relay-sync.invalid)",
          source: "DNS Resolver Cache",
          risk: "High",
          details: {
            queryCount: "142 TXT/A lookups in 90s",
            resolver: "10.14.0.2",
            host: "WS-FIN-019"
          }
        },
        {
          id: "NW-603",
          caseId: "BDF-2026-041",
          evidenceId: "E-1042",
          timestamp: "2026-11-27 08:40:00",
          summary: "Normal Corporate VPN Handshake (vpn-gateway.corp-demo.local)",
          source: "Firewall Session Log",
          risk: "Info",
          details: {
            dstIp: "203.0.113.10",
            protocol: "WireGuard / UDP 51820",
            status: "Authenticated"
          }
        }
      ],
      mobile: [
        {
          id: "MB-701",
          caseId: "BDF-2026-041",
          evidenceId: "E-1043",
          timestamp: "2026-11-27 09:01:12",
          summary: "MFA Push Approved from Unrecognized Secondary Device",
          source: "Mobile Authenticator Telemetry",
          risk: "High",
          details: {
            deviceModel: "iPhone 15 Pro (Sample Device ID #MB-92)",
            appBundle: "com.corp.authenticator.demo",
            locationHint: "Approx. 42 km from primary workstation IP",
            outcome: "Approved"
          }
        },
        {
          id: "MB-702",
          caseId: "BDF-2026-041",
          evidenceId: "E-1043",
          timestamp: "2026-11-27 08:57:03",
          summary: "Encrypted Messaging App Backup Exported",
          source: "iOS/Android Logical Backup Manifest",
          risk: "Medium",
          details: {
            container: "chat_export_20261127.db",
            size: "14.8 MB",
            encryption: "AES-256-GCM"
          }
        }
      ],
      metadata: [
        {
          id: "MD-801",
          caseId: "BDF-2026-041",
          evidenceId: "E-1045",
          timestamp: "2026-11-27 09:12:09",
          summary: "archive_07.zip · Central Directory Header Anomaly",
          source: "Static Binary Header Inspector",
          risk: "High",
          details: {
            compressionMethod: "99 (AE-2 AES Encryption)",
            creatorHostOs: "macOS / Darwin 24.1",
            embeddedFiles: "14 files (CSV, PDF, XLSX)",
            sha256: "54bc81fe39a10044b9d8e7c6a5f403928172635445566778899aabbccdde4e10"
          }
        },
        {
          id: "MD-802",
          caseId: "BDF-2026-041",
          evidenceId: "E-1043",
          timestamp: "2026-11-27 07:45:12",
          summary: "EXIF Camera & Staging Sanitization Audit",
          source: "ExifTool Normalized Record",
          risk: "Info",
          details: {
            deviceMake: "Apple iPhone 15 Pro",
            software: "iOS 19.1",
            gpsSanitized: "Redacted for demo privacy"
          }
        }
      ],
      logs: [
        {
          id: "LG-901",
          caseId: "BDF-2026-042",
          evidenceId: "E-1046",
          timestamp: "2026-11-27 03:41:02",
          summary: "Impossible Travel Login: j.miller@corp-demo.local",
          source: "IdP Security Event Log · Event 4624",
          risk: "Critical",
          details: {
            sourceIp: "198.51.100.88",
            userAgent: "Mozilla/5.0 (Headless Sample Agent)",
            mfaMethod: "Fallback OTP",
            riskScore: "94 / 100"
          }
        },
        {
          id: "LG-902",
          caseId: "BDF-2026-041",
          evidenceId: "E-1042",
          timestamp: "2026-11-27 09:15:02",
          summary: "Audit Policy Log Cleared Warning (Event ID 1102)",
          source: "Unified Endpoint Audit Log",
          risk: "High",
          details: {
            host: "WS-FIN-019",
            actor: "local_admin_svc",
            note: "Requires comparison with SIEM immutable copy"
          }
        },
        {
          id: "LG-903",
          caseId: "BDF-2026-041",
          evidenceId: "E-1042",
          timestamp: "2026-11-27 11:32:08",
          summary: "Read-Only Forensic Acquisition Completed Without Errors",
          source: "Brainstormdf Collector Daemon",
          risk: "Info",
          details: {
            evidenceId: "E-1042",
            blocksVerified: "8,388,608 / 8,388,608"
          }
        }
      ]
    },
    timeline: [
      {
        id: "TL-01",
        caseId: "BDF-2026-041",
        timestamp: "2026-11-27T11:32:08",
        displayTime: "11:32:08",
        date: "2026-11-27",
        category: "Acquisition",
        severity: "Info",
        evidenceId: "E-1042",
        title: "Evidence acquired · disk.img",
        description: "Workstation disk image mounted read-only; SHA-256 verified against write-blocker output."
      },
      {
        id: "TL-02",
        caseId: "BDF-2026-041",
        timestamp: "2026-11-27T10:48:21",
        displayTime: "10:48:21",
        date: "2026-11-27",
        category: "Browser",
        severity: "Medium",
        evidenceId: "E-1044",
        title: "Browser activity detected",
        description: "312 Chromium history and download records indexed; correlated with external upload session."
      },
      {
        id: "TL-03",
        caseId: "BDF-2026-041",
        timestamp: "2026-11-27T09:15:44",
        displayTime: "09:15:44",
        date: "2026-11-27",
        category: "Anomaly",
        severity: "Critical",
        evidenceId: "E-1045",
        title: "Suspicious archive discovered",
        description: "Encrypted archive_07.zip (176 MB) discovered in Downloads with 87% anomaly score."
      },
      {
        id: "TL-04",
        caseId: "BDF-2026-041",
        timestamp: "2026-11-27T09:14:50",
        displayTime: "09:14:50",
        date: "2026-11-27",
        category: "Network",
        severity: "Critical",
        evidenceId: "E-1042",
        title: "Outbound transfer spike observed",
        description: "176.4 MB TLS stream sent to cloud-drop.example.invalid (198.51.100.44:443)."
      },
      {
        id: "TL-05",
        caseId: "BDF-2026-041",
        timestamp: "2026-11-27T09:12:09",
        displayTime: "09:12:09",
        date: "2026-11-27",
        category: "Filesystem",
        severity: "High",
        evidenceId: "E-1042",
        title: "File created · archive_07.zip",
        description: "Encrypted archive generated shortly after staging tarball export_batch.tar was unlinked."
      },
      {
        id: "TL-06",
        caseId: "BDF-2026-041",
        timestamp: "2026-11-27T09:04:08",
        displayTime: "09:04:08",
        date: "2026-11-27",
        category: "Filesystem",
        severity: "Medium",
        evidenceId: "E-1044",
        title: "File modified · q4_vendor_ledger.csv",
        description: "Finance ledger exported from intranet portal and copied into temporary staging directory."
      },
      {
        id: "TL-07",
        caseId: "BDF-2026-041",
        timestamp: "2026-11-27T08:41:03",
        displayTime: "08:41:03",
        date: "2026-11-27",
        category: "Case",
        severity: "Info",
        evidenceId: "BDF-2026-041",
        title: "Investigation initiated",
        description: "Case BDF-2026-041 opened by Elena Vance for mobile + endpoint correlation."
      },
      {
        id: "TL-08",
        caseId: "BDF-2026-042",
        timestamp: "2026-11-27T03:41:02",
        displayTime: "03:41:02",
        date: "2026-11-27",
        category: "Anomaly",
        severity: "Critical",
        evidenceId: "E-1046",
        title: "Unusual off-hours SSO authentication",
        description: "Login from 198.51.100.88 detected outside corporate geofence at 03:41 UTC."
      }
    ],
    threats: [
      {
        id: "TH-101",
        caseId: "BDF-2026-041",
        category: "Suspicious Files",
        severity: "Critical",
        title: "High-Entropy Encrypted Staging Archive (archive_07.zip)",
        evidenceId: "E-1045",
        score: 92,
        status: "Open",
        detail: "AE-2 AES encrypted archive created 2 minutes before outbound TLS spike; matches size of deleted staging tar."
      },
      {
        id: "TH-102",
        caseId: "BDF-2026-041",
        category: "Data Exfiltration Indicators",
        severity: "Critical",
        title: "176.4 MB Outbound Upload to Unapproved File Drop",
        evidenceId: "E-1042",
        score: 95,
        status: "Open",
        detail: "Payload volume to 198.51.100.44 matches archive_07.zip within 0.2% margin."
      },
      {
        id: "TH-103",
        caseId: "BDF-2026-042",
        category: "Unusual Login Activity",
        severity: "High",
        title: "After-Hours Impossible Travel Authentication",
        evidenceId: "E-1046",
        score: 88,
        status: "Investigating",
        detail: "Account j.miller@corp-demo.local signed in at 03:41 UTC from 198.51.100.88 via fallback OTP."
      },
      {
        id: "TH-104",
        caseId: "BDF-2026-043",
        category: "Unknown Devices",
        severity: "Medium",
        title: "Unregistered USB Mass Storage Serial Mounted",
        evidenceId: "E-1042",
        score: 71,
        status: "Open",
        detail: "SANDISK_ULTRA_64G (DEMO-USB-0049182) mounted for 14m 20s; device not in asset inventory."
      },
      {
        id: "TH-105",
        caseId: "BDF-2026-041",
        category: "Abnormal Browser Activity",
        severity: "High",
        title: "Unverified Browser Extension + Direct Upload Session",
        evidenceId: "E-1044",
        score: 81,
        status: "Open",
        detail: "Unpacked extension requesting cookies/webRequest permissions installed 35 minutes prior to upload."
      },
      {
        id: "TH-106",
        caseId: "BDF-2026-042",
        category: "Data Exfiltration Indicators",
        severity: "Medium",
        title: "Elevated DNS TXT Lookup Burst",
        evidenceId: "E-1046",
        score: 64,
        status: "Acknowledged",
        detail: "142 TXT queries to dynamic relay subdomains observed during off-hours session."
      },
      {
        id: "TH-107",
        caseId: "BDF-2026-041",
        category: "Suspicious Files",
        severity: "Low",
        title: "Unlinked Temporary Staging Tarball Detected",
        evidenceId: "E-1042",
        score: 48,
        status: "Investigating",
        detail: "Recoverable unallocated inode #88412 points to export_batch.tar deleted post-compression."
      }
    ],
    sampleFiles: {
      memdump: {
        name: "endpoint_mem_09.raw",
        sizeBytes: 268435456,
        type: "application/octet-stream (Memory Snapshot)",
        lastModified: Date.UTC(2026, 10, 27, 10, 14, 0),
        demoText: "BRAINSTORMDF-SYNTHETIC-MEMDUMP-SAMPLE-09-CASE-BDF-2026-041"
      },
      archive: {
        name: "exfil_staging.zip",
        sizeBytes: 94371840,
        type: "application/zip (Encrypted Archive)",
        lastModified: Date.UTC(2026, 10, 27, 9, 12, 9),
        demoText: "BRAINSTORMDF-SYNTHETIC-ZIP-SAMPLE-EXFIL-STAGING-BDF-2026-041"
      },
      browser: {
        name: "places_history.sqlite",
        sizeBytes: 18874368,
        type: "application/x-sqlite3 (Browser Store)",
        lastModified: Date.UTC(2026, 10, 27, 10, 48, 21),
        demoText: "BRAINSTORMDF-SYNTHETIC-SQLITE-BROWSER-HISTORY-BDF-2026-041"
      }
    }
  };

  global.BRAINSTORMDF_DEFAULT_DATA = DEFAULT_DATA;
})(window);
