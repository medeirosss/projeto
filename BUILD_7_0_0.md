# 7.0.0 — SOAR Core (development)
Adds workflow graph validation, immutable version records, execution/step schema, authenticated APIs, and a JSON management UI under Security Validation. No execution dispatcher, visual editor, alert rules, cases, approvals or metrics yet. Existing actions license entitlement is required. Campaign and external Runner unchanged.

## Technical debt / planned gates
- 7.2: review legacy synchronous action execution, WinRM certificate verification, credential handling, exception and result state, Runner compatibility. Do not connect legacy executor before review.
- 7.3: alert deduplication, cooldown and cycle prevention.
- 7.4: webhook authentication, replay protection and event correlation.
- 7.5: cases, approvals and revalidation; 7.6 metrics.
- 9.x: orphan jobs, recovery, clean install, migration, security and full regression.

## Validation
Static compilation and pure graph tests only; PostgreSQL migration, authentication, browser and Docker deployment require environment testing. Existing baseline migrations have multiple roots; entrypoint uses upgrade heads. Backup before deployment.
