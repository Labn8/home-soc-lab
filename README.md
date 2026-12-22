# Home SOC Lab

A self-built Security Operations Center lab that simulates real-world detection and response workflows. It uses Wazuh SIEM and Suricata IDS, with a Kali Linux attacker host working against a monitored Ubuntu server and Windows endpoint.

## Environment

| Host | Role |
|---|---|
| `secureops-server` | Wazuh manager, indexer and dashboard, Suricata, fail2ban |
| `secureops_pc` | Monitored Windows 11 endpoint (Wazuh agent) |
| Kali Linux | Attacker / red-team simulation host |

**Stack:** Ubuntu 26.04 LTS · Wazuh 4.14.11 · Suricata 8.0.9 · fail2ban

## What this demonstrates

| Capability | What was validated |
|---|---|
| Network intrusion detection | Suricata, tuned to avoid log-ingestion overload (`eve.json` type filtering) |
| SSH brute-force detection | Correlation across host logs and network IDS alerts |
| File integrity monitoring | Real-time FIM alerts on file changes |
| Endpoint malware detection | Windows Defender detections relayed into the SIEM |
| Automated response | Wazuh active response (firewall-drop) and fail2ban, each independently confirmed blocking an attacking IP |

## Detection engineering

Custom Wazuh rules mapped to MITRE ATT&CK, each with a safe test and evidence:

| Detection | Technique | Write-up |
|---|---|---|
| Encoded PowerShell execution | T1059.001, T1027 | [encoded-powershell.md](detections/encoded-powershell.md) |
| Scheduled task creation | T1053.005 | [scheduled-task-creation.md](detections/scheduled-task-creation.md) |

## Full write-up

See [`docs/SOC_Lab_Report.pdf`](docs/SOC_Lab_Report.pdf) for the complete build log, issues encountered, root-cause diagnosis and validation evidence for each test case.

## Repository structure

```
home-soc-lab/
├── docs/            Full lab report (PDF)
├── detections/      Custom Wazuh rules, write-ups and evidence
├── configs/         Sanitized configuration examples
└── screenshots/     Dashboard and terminal evidence
```

## Notes

All configuration examples in this repo have been sanitized. Real passwords, IPs and hostnames have been replaced with placeholders. Attack simulations were run only against isolated lab machines I own.

---

Built by [Brian Laban](https://github.com/Labn8)
