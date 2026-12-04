# Detection lifecycle

1. Define the threat behavior and testable hypothesis.
2. Identify telemetry and required fields.
3. Draft detection logic and document assumptions.
4. Map behavior to ATT&CK and record the framework version.
5. Test expected matches, benign events and boundary cases.
6. Review tuning changes and regression risks.
7. Record backend-specific results and residual blind spots.
8. Review and version the detection before controlled deployment.

## Validation status

- Draft: not evaluated.
- Structurally validated: schema and metadata checks passed.
- Fixture-tested: expected outcomes verified on identified fixtures and evaluator.
- Backend-tested: executed on the stated SIEM/backend with recorded results.

These labels do not imply production approval. Coverage is partial and depends on telemetry and configuration.
