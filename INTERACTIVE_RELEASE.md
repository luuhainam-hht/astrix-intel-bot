# Stable Full 1.4 - Interactive Control Center

Build based on Stable Full 1.3 Approval Buttons. Existing command handlers remain available. No new collection behavior, file forwarding, or source permissions.

## Usage
- Open `/menu` or `/admin` in private chat. Owner has the existing nine categories with expanded controls. Admin/Manager see a role-filtered control menu. Approved users have personal library and license menus.
- Choose schedule presets, scan status/history/last report, or confirm a one-off metadata inventory. Owner only for manual inventory and switching automatic inventory on/off.
- Choose technical keywords from the existing safe catalog or reply to a prompt. Changes use the same shared configuration. Custom input remains limited to the existing allowed technical words.
- Choose a member, then expiry or plan. Owner can choose a staff member and enable/disable a supported capability or delegated command. Existing authorization and database validation are reused.
- Choose license duration, report type, encrypted backup, reminder preference, and supported system checks. Some legacy operations keep their original controls.
- Search terms, support text, license redemption codes, CVE IDs and custom times require text input. Reply to the bot's prompt, not another message. `/menu` cancels the pending prompt. New confirmations expire after five minutes and are single-use; callback permissions are checked again at execution. Pending UI state is temporary and is cleared on restart.
- Existing group commands are unchanged. Administration remains private. This is not a complete replacement for all slash commands. Some legacy controls are still one-click toggles or use their previous confirmation behavior.

## Deployment
Back up the live server database and config first. Extract this archive over the source checkout (do not delete .git, .env, data, or backups). Run deploy.bat. Existing Render environment remains unchanged. Verify /version shows STABLE FULL 1.4, /menu, and one read-only action per role. Verify a test approval/permission change before wider deployment.

## Tests and limits
46 offline unit tests passed on Linux, including existing 38 and 8 new UI tests. New tests cover role filtering, live permission rechecks, route validation, callback data length, actor identity and confirmation expiry/replay. Python compilation passed. No live Telegram or Render test, no Windows execution, and no aiogram/Telethon integration test in the build environment. The data store remains SQLite/config.json; free Render deployments may lose persistent state. Existing metadata inventory scope and safety filters remain unchanged. The previous encrypted backup facility is still available; this update does not add durable external storage.
