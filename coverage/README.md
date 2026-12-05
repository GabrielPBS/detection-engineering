# ATT&CK coverage

This register records detection mappings, telemetry and validation status. Technique mappings describe the behavior targeted by each rule. Coverage depends on the available telemetry and backend.

| Detection | Enterprise release | Technique | Tactic | Telemetry | Validation |
| --- | --- | --- | --- | --- | --- |
| [DET-WIN-001](../detections/windows/DET-WIN-001.md) | v19.2 | [T1564.003 Hidden Window](https://attack.mitre.org/techniques/T1564/003/) | [TA0005 Stealth](https://attack.mitre.org/tactics/TA0005/) | Windows process creation | Primary mapping. Local fixtures passed. Backend validation pending. |
| [DET-WIN-001](../detections/windows/DET-WIN-001.md) | v19.2 | [T1059.001 PowerShell](https://attack.mitre.org/techniques/T1059/001/) | [TA0002 Execution](https://attack.mitre.org/tactics/TA0002/) | Windows process creation | Secondary mapping. Local fixtures passed. Backend validation pending. |

Both tactic assignments were verified against the [official Enterprise ATT&CK v19.2 STIX bundle](https://github.com/mitre-attack/attack-stix-data/blob/master/enterprise-attack/enterprise-attack-19.2.json).
