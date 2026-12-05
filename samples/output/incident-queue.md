# Incident Queue — Alert Triage Report

## Summary

- Alerts ingested: **31**
- Suppressed as known false positives: **9**
- Duplicates collapsed: **9**
- Unique alerts after dedup: **13**
- Incidents created: **5** (P1: 2, P2: 1, P3: 1, P4: 1)

## Prioritised queue

| Priority | Score | Incident | Entity | Alerts (raw/unique) | Window (UTC) | Top scoring factors |
|---|---|---|---|---|---|---|
| P1 | 98 | INC-001 | FIN-SRV-01 | 8/4 | 2026-11-30T09:02:11Z → 2026-11-30T09:09:03Z | Base severity +45; Asset criticality +20 |
| P1 | 92 | INC-002 | WS-FIN-014 | 6/2 | 2026-11-30T08:15:00Z → 2026-11-30T11:47:52Z | Base severity +45; Known-bad IoC match +20 |
| P2 | 61 | INC-003 | WS-HR-003 | 3/3 | 2026-11-30T10:02:33Z → 2026-11-30T10:31:17Z | Base severity +45; MITRE ATT&CK tactic +10 |
| P3 | 50 | INC-004 | VPN-GW-01 | 1/1 | 2026-11-30T11:42:05Z → 2026-11-30T11:42:05Z | Base severity +30; Asset criticality +12 |
| P4 | 21 | INC-005 | LAB-PC-07 | 4/3 | 2026-11-30T13:05:00Z → 2026-11-30T13:07:29Z | Base severity +15; MITRE ATT&CK tactic +4 |

## INC-001 — FIN-SRV-01 (P1, score 98/100)

- Asset: file & application server · criticality **critical** · owner IT Operations
- Window: 2026-11-30T09:02:11Z → 2026-11-30T09:09:03Z (UTC)
- Users involved: admin, oracle, root, svc-backup
- MITRE ATT&CK tactics: credential-access
- Techniques: T1110.001

**Score breakdown**

| Factor | Points | Why |
|---|---|---|
| Base severity | +45 | highest alert severity: high |
| Asset criticality | +20 | FIN-SRV-01 asset criticality: critical |
| Known-bad IoC match | +20 | IP 185.220.101.47 |
| MITRE ATT&CK tactic | +10 | highest-weighted tactic: credential-access |
| Alert volume | +3 | 8 raw alert(s) in this incident |

**Alerts in this incident**

| Time (UTC) | Rule | User | Source IP | Dest IP / Domain | Tactic | Technique | Severity | × |
|---|---|---|---|---|---|---|---|---|
| 2026-11-30T09:02:11Z | SSH failed password | admin | 185.220.101.47 | 10.0.4.10 | credential-access | T1110.001 | high | 4 |
| 2026-11-30T09:03:15Z | SSH failed password | root | 185.220.101.47 | 10.0.4.10 | credential-access | T1110.001 | high | 2 |
| 2026-11-30T09:05:31Z | SSH failed password | svc-backup | 185.220.101.47 | 10.0.4.10 | credential-access | T1110.001 | high | 1 |
| 2026-11-30T09:07:44Z | SSH failed password | oracle | 185.220.101.47 | 10.0.4.10 | credential-access | T1110.001 | high | 1 |

## INC-002 — WS-FIN-014 (P1, score 92/100)

- Asset: finance workstation · criticality **high** · owner Finance
- Window: 2026-11-30T08:15:00Z → 2026-11-30T11:47:52Z (UTC)
- Users involved: priya.sharma
- MITRE ATT&CK tactics: command-and-control
- Techniques: T1071.001

**Score breakdown**

| Factor | Points | Why |
|---|---|---|
| Base severity | +45 | highest alert severity: high |
| Asset criticality | +12 | WS-FIN-014 asset criticality: high |
| Known-bad IoC match | +20 | IP 91.198.174.20; domain cdn-update-service.xyz; sha256 a3f5c8e19b2d47f0… |
| MITRE ATT&CK tactic | +12 | highest-weighted tactic: command-and-control |
| Alert volume | +3 | 6 raw alert(s) in this incident |

**Alerts in this incident**

| Time (UTC) | Rule | User | Source IP | Dest IP / Domain | Tactic | Technique | Severity | × |
|---|---|---|---|---|---|---|---|---|
| 2026-11-30T08:15:00Z | Periodic DNS query to rare domain | priya.sharma | 10.0.5.14 | 91.198.174.20 | command-and-control | T1071.001 | high | 4 |
| 2026-11-30T09:47:31Z | HTTP POST to rare external IP | priya.sharma | 10.0.5.14 | 91.198.174.20 | command-and-control | T1071.001 | high | 2 |

## INC-003 — WS-HR-003 (P2, score 61/100)

- Asset: HR workstation · criticality **medium** · owner Human Resources
- Window: 2026-11-30T10:02:33Z → 2026-11-30T10:31:17Z (UTC)
- Users involved: aisha.khan
- MITRE ATT&CK tactics: credential-access, execution, initial-access
- Techniques: T1003.001, T1059.001, T1566.002

**Score breakdown**

| Factor | Points | Why |
|---|---|---|
| Base severity | +45 | highest alert severity: high |
| Asset criticality | +6 | WS-HR-003 asset criticality: medium |
| Known-bad IoC match | +0 | no indicator matches the IoC list |
| MITRE ATT&CK tactic | +10 | highest-weighted tactic: credential-access |
| Alert volume | +0 | 3 raw alert(s) in this incident |

**Alerts in this incident**

| Time (UTC) | Rule | User | Source IP | Dest IP / Domain | Tactic | Technique | Severity | × |
|---|---|---|---|---|---|---|---|---|
| 2026-11-30T10:02:33Z | User clicked phishing URL | aisha.khan | 10.0.6.23 | 45.155.204.9 | initial-access | T1566.002 | medium | 1 |
| 2026-11-30T10:09:51Z | Suspicious PowerShell with encoded command | aisha.khan | 10.0.6.23 | — | execution | T1059.001 | high | 1 |
| 2026-11-30T10:31:17Z | LSASS memory access by unsigned process | aisha.khan | 10.0.6.23 | — | credential-access | T1003.001 | high | 1 |

## INC-004 — VPN-GW-01 (P3, score 50/100)

- Asset: VPN gateway · criticality **high** · owner Network Team
- Window: 2026-11-30T11:42:05Z → 2026-11-30T11:42:05Z (UTC)
- Users involved: vikram.mehta
- MITRE ATT&CK tactics: initial-access
- Techniques: T1078

**Score breakdown**

| Factor | Points | Why |
|---|---|---|
| Base severity | +30 | highest alert severity: medium |
| Asset criticality | +12 | VPN-GW-01 asset criticality: high |
| Known-bad IoC match | +0 | no indicator matches the IoC list |
| MITRE ATT&CK tactic | +8 | highest-weighted tactic: initial-access |
| Alert volume | +0 | 1 raw alert(s) in this incident |

**Alerts in this incident**

| Time (UTC) | Rule | User | Source IP | Dest IP / Domain | Tactic | Technique | Severity | × |
|---|---|---|---|---|---|---|---|---|
| 2026-11-30T11:42:05Z | Successful sign-in from unusual country | vikram.mehta | 103.75.190.8 | 10.0.0.1 | initial-access | T1078 | medium | 1 |

## INC-005 — LAB-PC-07 (P4, score 21/100)

- Asset: training lab PC · criticality **low** · owner IT Support
- Window: 2026-11-30T13:05:00Z → 2026-11-30T13:07:29Z (UTC)
- Users involved: tom.becker
- MITRE ATT&CK tactics: discovery
- Techniques: T1046

**Score breakdown**

| Factor | Points | Why |
|---|---|---|
| Base severity | +15 | highest alert severity: low |
| Asset criticality | +2 | LAB-PC-07 asset criticality: low |
| Known-bad IoC match | +0 | no indicator matches the IoC list |
| MITRE ATT&CK tactic | +4 | highest-weighted tactic: discovery |
| Alert volume | +0 | 4 raw alert(s) in this incident |

**Alerts in this incident**

| Time (UTC) | Rule | User | Source IP | Dest IP / Domain | Tactic | Technique | Severity | × |
|---|---|---|---|---|---|---|---|---|
| 2026-11-30T13:05:00Z | Internal port scan detected | tom.becker | 10.0.3.7 | 10.0.3.15 | discovery | T1046 | low | 2 |
| 2026-11-30T13:05:40Z | Internal port scan detected | tom.becker | 10.0.3.7 | 10.0.3.16 | discovery | T1046 | low | 1 |
| 2026-11-30T13:07:29Z | Internal port scan detected | tom.becker | 10.0.3.7 | 10.0.3.22 | discovery | T1046 | low | 1 |

## Suppressed alerts (known false positives)

| Time (UTC) | Alert | Rule | Host | Suppression | Reason |
|---|---|---|---|---|---|
| 2026-11-30T02:12:00Z | A-027 | Service installed via PsExec | FIN-SRV-01 | SUP-002 SCCM deployment account | Approved change CHG-2314: svc-deployer installs services via PsExec during the 02:00-04:00 maintenance window. |
| 2026-11-30T02:14:37Z | A-028 | Service installed via PsExec | DB-SRV-01 | SUP-002 SCCM deployment account | Approved change CHG-2314: svc-deployer installs services via PsExec during the 02:00-04:00 maintenance window. |
| 2026-11-30T02:19:55Z | A-029 | Service installed via PsExec | WEB-SRV-02 | SUP-002 SCCM deployment account | Approved change CHG-2314: svc-deployer installs services via PsExec during the 02:00-04:00 maintenance window. |
| 2026-11-30T03:00:12Z | A-030 | Large outbound data transfer | FIN-SRV-01 | SUP-003 Nightly backup egress | Nightly backup job to the contracted storage provider; volume verified against the backup schedule. |
| 2026-11-30T03:00:12Z | A-031 | Large outbound data transfer | FIN-SRV-01 | SUP-003 Nightly backup egress | Nightly backup job to the contracted storage provider; volume verified against the backup schedule. |
| 2026-11-30T07:00:14Z | A-023 | Port scan detected by IDS | WEB-SRV-02 | SUP-001 Approved vulnerability scanner | Weekly Nessus scan from the security team's scanner (change calendar SCAN-WEEKLY); findings are tracked in the vulnerability management programme, not the SOC queue. |
| 2026-11-30T07:00:31Z | A-024 | Port scan detected by IDS | FIN-SRV-01 | SUP-001 Approved vulnerability scanner | Weekly Nessus scan from the security team's scanner (change calendar SCAN-WEEKLY); findings are tracked in the vulnerability management programme, not the SOC queue. |
| 2026-11-30T07:01:02Z | A-025 | Port scan detected by IDS | WS-FIN-014 | SUP-001 Approved vulnerability scanner | Weekly Nessus scan from the security team's scanner (change calendar SCAN-WEEKLY); findings are tracked in the vulnerability management programme, not the SOC queue. |
| 2026-11-30T07:01:45Z | A-026 | Port scan detected by IDS | DB-SRV-01 | SUP-001 Approved vulnerability scanner | Weekly Nessus scan from the security team's scanner (change calendar SCAN-WEEKLY); findings are tracked in the vulnerability management programme, not the SOC queue. |


