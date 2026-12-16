# Incident Reconstruction & Root Cause Report

## 1. Executive Summary
- **Impacted Users:** rpatel, svc-backup
- **Impacted Hosts:** app-db-01, gw-proxy-01, idp-01, wkstn-rpatel
- **Observed Outbound Staging/Exfiltration:** 17.55 MB
- **Correlated Attack Chain Steps:** 5

## 2. Unified UTC Timeline
| Step | Timestamp (UTC) | Phase | Source | Host | User | Action | Detail |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | 2026-12-16T14:00:10Z | Baseline / Context | auth | idp-01 | jchen | login_success | normal corporate subnet login |
| 2 | 2026-12-16T14:02:05Z | Initial Access | auth | idp-01 | rpatel | login_success | new ASN AS205100 country RO after 5 failures |
| 3 | 2026-12-16T14:06:12Z | Internal Pivot / PrivEsc | endpoint | wkstn-rpatel | rpatel | outbound_ssh | ssh rpatel@10.20.4.18 (app-db-01) from workstation |
| 4 | 2026-12-16T14:11:45Z | Internal Pivot / PrivEsc | auth | app-db-01 | svc-backup | sudo_exec | sudo su - via session pivoted from wkstn-rpatel |
| 5 | 2026-12-16T14:15:30Z | Persistence | endpoint | app-db-01 | svc-backup | persistence_write | added /etc/cron.d/sys-sync running python3 /tmp/.cache_worker.py |
| 6 | 2026-12-16T14:22:10Z | Exfiltration / Impact | proxy | gw-proxy-01 | svc-backup | POST /upload | large outbound transfer to external IP |

## 3. Containment & Root Cause Recommendations
- **Containment:** Revoke active sessions for compromised user accounts, isolate impacted hosts, disable unauthorized cron persistence, and block/monitor anomalous external egress destinations.
- **Root Cause & Control Gaps:** Enforce phishing-resistant MFA / anomaly gating on foreign-ASN logins after failure bursts, restrict lateral SSH/service-account privilege escalation, and alert on non-standard cron writes and large outbound transfers.
