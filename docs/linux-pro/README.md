# Flagman Linux Pro — Deployment & Operations Manual

For version 0.1.0-rc.1, a release candidate for testing. The chapters are in
the order an operator needs them.

| # | Chapter | Covers |
|---|---|---|
| 1 | [Installation](installation.md) | requirements, installing from the release package or from source, first checks, uninstalling, full removal |
| 2 | [Configuration](configuration.md) | every setting in `/etc/flagman/flagman.toml`, its default and its allowed range |
| 3 | [Administration](administration.md) | the service, the log, the health strip, maintenance commands, files and permissions |
| 4 | [Backup and restore](backup-and-restore.md) | backing up, checking and restoring the database; the automatic copy before upgrades |
| 5 | [Upgrade and rollback](upgrade-and-rollback.md) | updating, going back one version, how the database schema evolves |
| 6 | [Troubleshooting](troubleshooting.md) | every error message and its fix |
| 7 | [Security and privacy](security-and-privacy.md) | what is captured, stored and exposed, and with which rights |
| 8 | [Known limitations](known-limitations.md) | what Flagman cannot see or do, supported platforms, measured capacity |
| 9 | [Architecture overview](architecture.md) | how the pieces fit, and what bounds their resources |
| 10 | [Acceptance checklist](acceptance-checklist.md) | testing a release on Ubuntu, step by step |
| 11 | [Release notes](release-notes.md) | what is in this release |
| 12 | [Validation](validation.md) | what was tested before publication, how, and what was not |

Uninstallation and data retention: chapter 1, section 6, and chapter 7,
"What is stored".
