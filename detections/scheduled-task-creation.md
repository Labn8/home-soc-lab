# Detection: Scheduled Task Creation via schtasks.exe

**Rule ID:** 100101 | **Level:** 8
**MITRE ATT&CK:** T1053.005 (Scheduled Task/Job: Scheduled Task)
**Tactics:** Persistence, Execution, Privilege Escalation
**Data source:** Sysmon Event ID 1 (Process Create) collected by the Wazuh agent

## Goal

Detect scheduled tasks created from the command line, a common way for attackers to keep access to a system or run code later.

## Environment

| Component | Detail |
|---|---|
| SIEM | Wazuh manager, indexer and dashboard on Ubuntu |
| Endpoint | Windows 11 with Sysmon and the Wazuh agent |
| Log source | `Microsoft-Windows-Sysmon/Operational` |

## Rule

The rule is in [scheduled-task-creation.xml](scheduled-task-creation.xml). It matches Sysmon process-create events where:

- the process image ends in `schtasks.exe`, and
- the command line contains `/create`.

![Rule definition in the Wazuh dashboard](evidence/scheduled-task-rule-definition.png)

## Test

On the Windows 11 endpoint I created a harmless task that only runs `whoami`, then deleted it straight away:

```powershell
schtasks /create /tn "LabTest" /tr "C:\Windows\System32\whoami.exe" /sc once /st 23:59
schtasks /delete /tn "LabTest" /f
```

## Result

Wazuh raised **"Scheduled task created via schtasks.exe"** (rule 100101, level 8) and mapped it to T1053.005.

The alert details are shown in two parts. The first covers the process and command line:

![Alert details, part 1](evidence/scheduled-task-alert-1.png)

The second covers the rule match and MITRE mapping:

![Alert details, part 2](evidence/scheduled-task-alert-2.png)

## False positives and tuning

Software installers, updaters and administrators create scheduled tasks legitimately. Possible tuning:

- exclude known trusted parent processes or task names
- raise severity when the task runs from a user-writable folder such as `AppData` or `Temp`
- raise severity when the task runs a script interpreter or an unsigned binary

## Limitations

- The rule only sees tasks created with `schtasks.exe`. Tasks created through PowerShell cmdlets (`Register-ScheduledTask`), the Task Scheduler GUI or direct API calls are not matched.
- It depends on Sysmon being installed and its logs reaching Wazuh.
- Tested with a single benign task, not against real malware.

## Next steps

- Add detection for `Register-ScheduledTask` and Windows Event ID 4698
- Add rules for new service installs (T1543.003)
- Test coverage with Atomic Red Team and record what is missed
