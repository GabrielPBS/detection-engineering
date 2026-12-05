# Detection catalog

Organize original Sigma rules by telemetry domain: Windows, Linux, identity, network and cloud. Each rule must have accompanying documentation and an explicit validation status.

| ID | Detection | Platform | Severity | Sigma status | Validation |
| --- | --- | --- | --- | --- | --- |
| DET-WIN-001 | [Windows - Suspicious Hidden PowerShell Execution](windows/DET-WIN-001.md) · [Sigma YAML](windows/DET-WIN-001.yml) | Windows process creation | Medium | Experimental | pySigma parsing and local synthetic fixtures. Backend validation pending. |
