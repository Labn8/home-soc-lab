# Detection: Encoded PowerShell Execution

**Rule ID:** 100100 | **Level:** 10
**MITRE ATT&CK:** T1059.001 (PowerShell), T1027 (Obfuscated Files or Information)
**Tactics:** Execution, Defense Evasion
**Data source:** Sysmon Event ID 1 (Process Create) collected by the Wazuh agent

## Goal

Detect PowerShell launched with an encoded command, a common way to hide what a script does.

## Environment

| Component | Detail |
|---|---|
| SIEM | Wazuh manager, indexer and dashboard on Ubuntu |
| Endpoint | Windows 11 with Sysmon and the Wazuh agent |
| Log source | `Microsoft-Windows-Sysmon/Operational` |

## Rule

The rule is in [encoded-powershell.xml](encoded-powershell.xml). It matches Sysmon process-create events where:

- the process image ends in `powershell.exe`, and
- the command line contains `-e`, `-ec`, `-enc` or `-encodedcommand` followed by a Base64-style string of 12 or more characters.

![Rule definition in the Wazuh dashboard](evidence/rule-definition.png)

## Test

On the Windows 11 endpoint I ran a harmless encoded command that decodes to `whoami`:

```powershell
powershell.exe -enc dwBoAG8AYQBtAGkA
```

## Result

Wazuh raised **"Encoded PowerShell command executed"** (rule 100100, level 10) and mapped it to T1059.001 and T1027.

The alert details are shown in two parts. The first covers the process and command line:

![Alert details, part 1](evidence/encoded-powershell-alert-1.png)

The second covers the rule match and MITRE mapping:

![Alert details, part 2](evidence/encoded-powershell-alert-2.png)

## Triage steps

1. **Decode the command.** In PowerShell: `[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String("<string>"))`
2. **Check the parent process.** Office apps, browsers and script hosts launching PowerShell are suspicious.
3. **Check the user and host.** Is this an administrator or a service account, and is the host expected to run scripts?
4. **Look for follow-on activity.** Network connections, file writes or new scheduled tasks from the same process.
5. **Escalate** if the decoded command downloads content, disables security tools or runs from a temp folder.

## False positives and tuning

Legitimate admin scripts, software installers and management tools can also use encoded commands. Possible tuning:

- exclude known, trusted parent processes
- raise severity only when the decoded command downloads content or runs from an unusual location
- alert on unusually long encoded strings

## Limitations

- The rule matches the common flag spellings only. PowerShell accepts other abbreviations and obfuscation techniques, so this is a starting point rather than full coverage.
- It depends on Sysmon being installed and its logs reaching Wazuh. If either stops, the rule goes silent.
- Tested with a single benign command, not against real malware.

## Next steps

- Test additional encoding variants and measure what is missed
- Add rules for suspicious scheduled task creation and new service installs
- Map coverage across more ATT&CK techniques
