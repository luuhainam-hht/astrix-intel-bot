# Astrix Stable 1.0

This is a consolidation of the existing V60 code, not a claim that every proposed V61–V100 feature is implemented. Historical module and command names are retained for compatibility, including /admin60 and /enterprise.

## Deployment
- Stop any duplicate bot processes. Keep existing environment secrets on Render; never commit them.
- Keep the existing Git repository and branch main. Extract this archive into the repository, review changes, run deploy.bat. It runs local unit tests when Python is available, then prompts before committing.
- For durable data, use a paid Render service with a persistent disk at /var/data and ASTRIX_DATA_DIR=/var/data. Existing Free services do not automatically gain a disk by copying render.yaml. Follow the provider's disk setup and migrate data privately before changing paths. On Free, retain the existing data path for testing; data is ephemeral. Cron HTTP checks do not provide durability or an uptime guarantee.
- Use one running instance only. Keep /healthz as the health check. No web management endpoints.
- After deployment, test /version, /admin, /admin60, /cloudcheck, /storagecheck, /scanstatus and approve a test account. Test non-owner denied operations as well.

## Backup and restore
/backup (Owner, private chat) and daily maintenance create both the legacy DB backup and a paired snapshot under data/backups/snapshot_*. The paired snapshot contains intel.db and config.json. Both sets have separate retention based on backup_keep (default 14). Snapshots are private and can contain member identifiers and group configuration. Copy them privately off the service disk regularly, never to GitHub. No automatic remote backup is implemented.

Stop the bot before restoration. Run `python release_storage.py PATH_TO_SNAPSHOT PATH_TO_NEW_DATA_DIRECTORY` and type RESTORE. The destination must not exist. The original data is not overwritten. Verify restored configuration, user roles and DB before switching ASTRIX_DATA_DIR to the new directory and restarting. A cloud directory must be on a persistent disk for production. A local restored path cannot be used directly on Render without transferring the files. Keep secrets separate. Older database-only backups can still use recovery_v19.py, but do not include config.json.

## Scope and verification
- SQLite single instance, paired snapshots, non-destructive offline restore, stricter plan permission and stored role checks, startup validation on Render, health endpoint checks task liveness (not proof of successful Telegram polling requests).
- Original V60 capabilities retained; metadata census remains bounded, never downloads/executes files. Only approved defensive summaries shared; no operational exploit collection.
- 24 local unit tests (19 existing, 5 new); syntax compilation. No live Telegram/Gemini/Render or Windows BAT execution; no measured performance benchmark. GitHub Actions configuration exists, remote run not verified.
- PostgreSQL, automatic external backup, comprehensive per-command ACLs, and fully button-driven management remain outside this release. No need to pursue them just to increase version numbers. Deployment acceptance and private backup verification are needed before production use.
