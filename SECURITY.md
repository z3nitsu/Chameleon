# Security policy

Chameleon v0.1 targets containment verification and differential analysis of reviewed first-party fixtures on dedicated Linux guests. Isolation depends on the configured host and the hypervisor boundary. A successful development test does not qualify a deployment.

Treat guest output, capture files, and experiment inputs as untrusted. Keep them out of Git. Use structural checks and authorized negative controls before any fixture execution. See the [threat model](docs/THREAT_MODEL.md) for the intended boundary and residual risks.

If containment cannot be established or cleanup fails, stop scheduling experiments for the affected guest. Preserve the journal and investigation evidence. An authorized operator should inspect the dedicated resources before resuming use.

Report suspected vulnerabilities privately to the repository maintainers through the project's private vulnerability reporting channel when one is available. Include the affected revision, expected and observed behaviour, and minimal non-sensitive evidence. A public reporting address and supported release versions will be established before publication.
