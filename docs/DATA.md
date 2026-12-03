# Data (M8)

- Retention: sessions and events retained until deleted by the owning user/org. No automatic expiry yet.
- Deletion: deleting a session removes its events (cascade). Org deletion cascades to members and sessions.
- Subprocessors: hosting provider (TBD), database provider (TBD). Update before launch.
- Raw agent payloads are not stored by default; only metadata and redacted values.
- Backups: database dumps on a schedule; restore drill documented in DEPLOY.md.
