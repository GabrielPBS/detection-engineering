# Detection Engineering

Behavioral threat detection, Sigma, threat-informed defense and reproducible validation.

**Status:** Initial scaffold and methodology. No production-ready detections or functioning CI are claimed.

## Objectives

- Translate threat behaviors into testable detection hypotheses.
- Document telemetry, false positives and coverage limitations.
- Build portable detections and reproducible tests.
- Establish a version-controlled Detection as Code workflow.

## Repository layout

| Path | Purpose |
|---|---|
| [detections](detections/README.md) | Detection catalog |
| [tests](tests/README.md) | Positive, negative and boundary tests |
| [datasets](datasets/README.md) | Safe test fixtures |
| [docs](docs/methodology/README.md) | Lifecycle and review criteria |
| [templates](docs/templates/detection.md) | Detection documentation template |
| [coverage](coverage/README.md) | ATT&CK coverage records |
| [scripts](scripts/README.md) | Planned automation |

## Roadmap

- [ ] Author initial Sigma rules
- [ ] Add positive and negative fixtures
- [ ] Implement validation scripts and automated tests
- [ ] Implement GitHub Actions CI
- [ ] Require successful CI checks and pull requests on main
- [ ] Document native backend validation

Structural validation does not establish behavioral effectiveness. Record actual results and limitations before marking a rule tested.

## Responsible use

Use authorized environments and original or appropriately licensed data. Never publish employer-owned rules, client logs, credentials or confidential screenshots.

## References

- [Sigma](https://sigmahq.io/)
- [MITRE ATT&CK](https://attack.mitre.org/)

## License

Original content is subject to the repository's existing [MIT License](LICENSE). Third-party content retains its applicable license.
