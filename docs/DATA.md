# Data

## Local CLI

- The CLI stores nothing outside the log and checkpoint paths you name. It has
  no account, no server and no telemetry.
- The audit log keeps metadata, sizes, hashes and redacted previews. Raw agent
  payloads and file contents are not stored by default.
- Retention is manual: `agentweir retain LOG --before DATE` writes a trimmed
  copy and leaves the source untouched.

## Optional cloud API

- The project does not host the cloud API. An operator who deploys it chooses
  the hosting and database providers, so this file cannot name subprocessors on
  their behalf. The operator must update this section before taking real data.
- Retention: sessions and events are kept until the owning user or org deletes
  them. There is no automatic expiry yet.
- Deletion: deleting a session removes its events (cascade). Org deletion
  cascades to members and sessions.
- Backups: database dumps on a schedule; the restore drill is in `DEPLOY.md`.
- The API stores the uploaded log after checking its hash chain. A checkpoint
  uploaded with it is checked against that chain.
