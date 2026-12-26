# Security policy

Chameleon v0.2 supports containment verification and differential analysis of reviewed, harmless fixtures and static applications in dedicated Linux guests. Isolation depends on the configured host and the hypervisor boundary. A successful development test does not qualify a deployment.

Treat guest output, capture files, and experiment inputs as untrusted. Keep them out of Git. Use structural checks and authorized negative controls before any fixture execution. See the [threat model](docs/THREAT_MODEL.md) for the intended boundary and residual risks.

If containment cannot be established or cleanup fails, stop scheduling experiments for the affected guest. Preserve the journal and investigation evidence. An authorized operator should inspect the dedicated resources before resuming use.

Report suspected vulnerabilities through a private channel provided by the maintainers. If a channel is unavailable, ask the maintainers for one and keep the details private. Include the affected revision, expected and observed behaviour, and minimal non-sensitive evidence. See the [supported environments](docs/ENVIRONMENT.md) for the tested configurations and remaining limits of v0.2.0.
