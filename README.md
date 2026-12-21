\# Home SOC Lab



A self-built Security Operations Center lab simulating real-world detection and

response workflows, using Wazuh SIEM, Suricata IDS, and a Kali Linux attacker

host against a monitored Ubuntu server and Windows endpoint.



\## Environment



| Host              | Role                                              |

|-------------------|----------------------------------------------------|

| secureops-server   | Wazuh manager, indexer, dashboard, Suricata, fail2ban |

| secureops\_pc       | Monitored Windows 11 endpoint (Wazuh agent)        |

| Kali Linux         | Attacker / red-team simulation host                |



\*\*Stack:\*\* Ubuntu 26.04 LTS · Wazuh 4.14.11 · Suricata 8.0.9 · fail2ban



\## What this demonstrates



\- Network intrusion detection with Suricata, tuned to avoid log-ingestion

&#x20; overload (eve.json type filtering)

\- SSH brute-force detection with correlation across host logs and network IDS

\- Real-time File Integrity Monitoring (FIM)

\- Endpoint malware detection relay from Windows Defender into the SIEM

\- Automated response: Wazuh active-response (firewall-drop) and fail2ban,

&#x20; both independently confirmed blocking an attacking IP



\## Full write-up



See \[`docs/SOC\_Lab\_Report.pdf`](docs/SOC\_Lab\_Report.pdf) for the complete

build log, issues encountered, root-cause diagnosis, and validation evidence

for each test case.



\## Repository structure



```

home-soc-lab/

├── docs/            Full lab report (PDF)

├── configs/         Sanitized configuration examples

└── screenshots/     Dashboard and terminal evidence

```



\## Notes



All configuration examples in this repo have been sanitized — real

passwords, IPs, and hostnames have been replaced with placeholders.



\---

Built by \[Brian Laban](https://github.com/Labn8)

