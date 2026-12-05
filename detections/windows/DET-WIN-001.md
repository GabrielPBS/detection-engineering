# Windows - Suspicious Hidden PowerShell Execution

## Metadata

- Portfolio ID: DET-WIN-001
- Sigma ID: e81b9801-3e92-4e26-9e61-45fd08ef7d21
- Author: Gabriel Batista
- Version: 1.0.0
- Status: Experimental (native backend validation pending)
- Target: Windows process creation; backend-independent Sigma
- ATT&CK release: Enterprise v19.2 (verified against the official STIX bundle)
- Primary: T1564.003 Hidden Window (Stealth, TA0005)
- Secondary: T1059.001 PowerShell (Execution, TA0002)
- Severity: Medium

## Detection objective

Identify PowerShell process creation with explicit arguments requesting a hidden window.

## Threat context and hypothesis

An adversary may request a hidden PowerShell window to reduce visibility to users. A match demonstrates a command-line pattern, not successful concealment, script execution, malicious intent or compromise. Authorized maintenance can produce the same signal.

## Required telemetry and fields

Use Sysmon Event ID 1 or Windows Security Event ID 4688 with Audit Process Creation and command-line inclusion enabled. Map 4688 NewProcessName to Image; map CommandLine directly. Both Image and CommandLine must be available. ParentImage, ParentCommandLine, User, Computer and ProcessGuid (Sysmon) provide investigation context. Use a process-creation source filter in the backend; fixture EventID is informational, not part of the Sigma condition.

## Detection logic and rationale

Match the exact executable basename or a Windows path ending in powershell.exe or pwsh.exe AND an explicit -WindowStyle or -w followed by a separate Hidden or double-quoted Hidden value. Case-insensitive matching and argument boundaries reduce irrelevant substring matches. The regex is lexical, not a Windows command-line parser. Backend support for regex flags, whitespace escapes, field mapping and search semantics must be verified. No exceptions are applied initially.

## False positives and tuning

Authorized deployment, scheduled maintenance, endpoint management and legitimate script text can match. Review parent process, account, host role, script provenance and historical frequency. Only introduce narrowly scoped, documented exceptions after observing benign patterns and rerunning regression tests. Do not blanket-exclude SYSTEM, signed binaries or management tools.

## Known limitations and blind spots

Missing or truncated command lines, renamed executables, other concealment mechanisms and unmodeled argument forms are outside this rule's coverage. The regex may match literal script text or script arguments rather than startup options. A process creation event does not prove that the window was actually hidden or that a script ran successfully. No claim of complete ATT&CK technique coverage is made.

## Test cases and validation results

Synthetic normalized fixtures: [positive](../../tests/positive/DET-WIN-001.json), [negative](../../tests/negative/DET-WIN-001.json), [boundary](../../tests/boundary/DET-WIN-001.json). Expected match is a rule outcome, not a maliciousness label.

Local validation used Python 3.12.14, PyYAML 6.0.4 and pySigma 2.4.0. pySigma parsed one rule and resolved its condition, including the image suffix and case-insensitive regex modifiers. The reference matcher passed 25/25 scenarios (7 positive, 12 negative and 6 boundary). It reads match values from the YAML and rejects selection structures and modifiers it cannot evaluate. It models string matching on normalized fixtures using Python regex search. Backend conversion, native SIEM execution and Windows command execution were outside the scope of these checks.

### Reproduce local validation

From the repository root, using Python 3.12:

```sh
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install pySigma==2.4.0 PyYAML==6.0.4
python scripts/check_det_win_001.py
python - <<'PYTHON'
from importlib.metadata import version
from pathlib import Path
from sigma.collection import SigmaCollection

path = Path("detections/windows/DET-WIN-001.yml")
rule, = SigmaCollection.from_yaml(path.read_text(encoding="utf-8")).rules
condition, = rule.detection.parsed_condition
print(f"pySigma {version('pySigma')}: {rule.id}, {rule.status}, {rule.level}")
print(type(condition.parsed).__name__)
PYTHON
```

### ATT&CK verification

The official [Enterprise ATT&CK v19.2 STIX bundle](https://github.com/mitre-attack/attack-stix-data/blob/master/enterprise-attack/enterprise-attack-19.2.json) identifies the collection as version 19.2. The active attack patterns have `mitre-attack` kill-chain phases `stealth` for T1564.003 and `execution` for T1059.001. Their tactic records resolve to TA0005 and TA0002, respectively. The downloaded bundle had SHA-256 `dc1639caa5501d720e280cf1cbd8fbe009884a0c9b3e6e9ed9d0c25166c3d8f4`.

### Fixture results

| Case | Expected match | Actual reference match | Rationale |
|---|---|---|---|
| P01 | true | true | Full parameter |
| P02 | true | true | Short parameter |
| P03 | true | true | PowerShell 7 |
| P04 | true | true | Case insensitive |
| P05 | true | true | Tab and quoted value |
| P06 | true | true | Multiple spaces and end of string |
| P07 | true | true | Authorized maintenance can match; positive means rule match, not maliciousness |
| N01 | false | false | Visible window |
| N02 | false | false | No hidden argument |
| N03 | false | false | Wrong image |
| N04 | false | false | Unrelated word |
| N05 | false | false | Not equivalent startup flag |
| N06 | false | false | Value boundary |
| N07 | false | false | Parameter boundary |
| N08 | false | false | Null command line |
| N09 | false | false | Missing command line |
| N10 | false | false | Missing image |
| N11 | false | false | Executable name boundary |
| N12 | false | false | Empty command line |
| B01 | true | true | Known lexical false positive: quoted script text |
| B02 | true | true | Known ambiguity: script argument after -File |
| B03 | true | true | Quoted value at end |
| B04 | false | false | Nonmatching value |
| B05 | false | false | Unbalanced value quote |
| B06 | true | true | Normalized 4688 fixture |

## Investigation guidance

Review full command line and parent chain, user and host context, script path and provenance, and related process activity. Correlate with PowerShell Operational 4104 when enabled and relevant EDR/network telemetry. Distinguish authorized administration from unexplained activity before escalating. Preserve relevant evidence in the authorized environment.

## References and licensing

- https://attack.mitre.org/techniques/T1564/003/
- https://attack.mitre.org/techniques/T1059/001/
- https://attack.mitre.org/detectionstrategies/DET0128/
- https://attack.mitre.org/resources/updates/updates-april-2026/
- https://sigmahq.io/sigma-specification/specification/sigma-rules-specification.html
- https://sigmahq.io/sigma-specification/specification/sigma-appendix-modifiers.html
- https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_powershell_exe?view=powershell-5.1
- https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_pwsh?view=powershell-7.6
- https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/sysmon-events
- https://learn.microsoft.com/windows/security/threat-protection/auditing/event-4688

Original rule and synthetic fixtures; repository MIT license applies. No third-party rule copied.
