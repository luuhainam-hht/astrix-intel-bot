# Astrix Stable Full

This release extends Stable 1.0, retains existing modules, and is not a claim of complete implementation of every proposed feature. See RELEASE.md for previous deployment and offline restore instructions.

## New commands (Owner, private chat)
- /fulladmin: six-section button navigation (buttons show command guides, not complete interactive forms).
- /cmdcap ID command off|on: restrict/restore a delegated command; never grants a higher role. /cmdcaps ID lists restrictions and supported commands. Applies to corresponding approval and schedule buttons too; existing role/cap checks remain. Related commands can be restricted separately. Example: restrict both scantimes and scanhour to prevent schedule editing.
- /backupcloud confirm: send an authenticated encrypted copy of the SQLite snapshot and config to Owner's private Telegram chat. Requires ASTRIX_BACKUP_KEY. No secrets from environment or Telegram session are included. Snapshot contents are private. The encrypted file remains on Telegram; download it and keep it privately off-server. Maximum uncompressed snapshot size 16 MiB; larger backups require offline copying. Telegram delivery not verified here.
- /backupauto on|off: opt in/out of encrypted backup delivery during existing daily maintenance. Default off. A failed delivery is logged; no dedicated retry for encrypted backup. Local snapshots are still made. Only use if permitted to store encrypted copies of this data on Telegram.

## Configure key for optional remote backup
On a trusted local computer, install dependencies and run:
```
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```
Save key in a password manager offline and set ASTRIX_BACKUP_KEY on Render. Never send key in Telegram or Git. Loss of key means encrypted backups cannot be restored. Do not rotate key without retaining old keys for old backups. Test /backupcloud confirm and download the archive before enabling daily delivery.

## Restore
Stop bot. On trusted local machine with dependencies installed:
```
python encrypted_backup.py SNAPSHOT.fernet NEW_DATA_DIRECTORY
```
Enter key locally and type RESTORE. Existing directories are refused; database integrity and schema are checked. Copy restored files privately to the persistent disk, verify, then point ASTRIX_DATA_DIR to restored directory. Never upload data to GitHub. Existing offline unencrypted restore remains available.

## Deployment and limitations
Use the existing deploy.bat. New dependency cryptography is required for encrypted backup tests and runtime. Install `python -m pip install -r requirements.txt` before running deploy.bat if missing. GitHub Actions now installs dependencies before tests. Existing Render environment remains compatible; only the optional backup feature needs the new key. Use one instance, paid persistent disk for production; Free remains ephemeral. SQLite remains the supported database, no PostgreSQL migration. No full interactive administration forms, external object storage integration, or payment service. No new collection/download of source files or operational exploit material. Live Telegram, Render, GitHub Actions and Windows BAT are not tested here. Menu guides and command middleware need deployment acceptance tests. See RELEASE.md for the prior release's verification scope.
