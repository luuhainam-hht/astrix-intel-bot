# V50 preview — incremental upgrade from V30

Implemented: approval buttons (owner notification), member expiry reminders (3 days), bulk expiry assignment, one-use renewal codes (24-hour validity, approved members with finite expiry only), support tickets, 7/30 day aggregate statistics, owner-only retry of failed automatic scan reports (up to 3 attempts), basic cloud status, offline configuration check and GitHub Actions unit tests.

Commands: /enterprise, /licensecode 30, /redeem CODE, /revokecodes confirm, /reminders on|off, /bulkdays 30 ID ID, /support TEXT, /tickets, /closeticket ID, /periodstats, /cloudcheck. Send private commands only. Do not include secrets in support tickets. Closing a ticket erases its body. Renewal codes are hashed in SQLite. No new environment variables required. Run `python check_config.py` with environment loaded for basic preflight; `python -m unittest -v test_enterprise_v50` for offline tests.

Still SQLite: PostgreSQL, remote backup/restore, custom granular permission policies, membership packages, complete hierarchical menus, source-quality scoring and independent uptime monitoring are NOT implemented. Existing local backup and recovery remain. Render Free storage is ephemeral; use a persistent disk for durable membership, config and reports. No new collection of source files or content. Automated reminders are attempted once per expiry; report retries may duplicate delivery after ambiguous network failure. GitHub Actions workflow is included but has not run on GitHub. Telegram/Render/Windows integration has not been tested.

## Previous documentation (V30)

# Astrix Cloud V20.1 - Telegram Admin Center

Một tiến trình duy nhất, tích hợp các chức năng tích lũy của V19. Chỉ theo dõi nhóm được phép; nội dung gửi Gemini cần được chủ nhóm cho phép. Không tải file đính kèm hoặc lưu hướng dẫn khai thác.

## Deploy
1. Clone repository https://github.com/luuhainam-hht/astrix-intel-bot.git nếu đã có lịch sử commit. Chép các file trong ZIP vào thư mục clone.
2. Chạy deploy.bat. Không force push. Không đưa token, session, config thật hay database vào Git.
3. Render: New Blueprint, chọn repository, nhánh main. Blueprint mặc định Starter và disk 1 GB (có phí). Bật Auto Deploy.
4. Chạy session_setup.py trên máy cá nhân sau khi cài telethon; giữ kín StringSession.
5. Điền biến môi trường theo .env.example trên Render; ASTRIX_DATA_DIR=/var/data, PORT do Render cấp. Chỉ giữ /healthz; không có dashboard web hoặc mật khẩu web.
6. Dừng bot Windows trước khi chạy cloud. Kiểm tra /healthz, /version, /testai, /configcheck. Thêm nhóm được phép bằng /addgroup hoặc /addall.

## Dữ liệu
Database và config lưu trên persistent disk. Không tự di chuyển dữ liệu Windows. Recovery: chạy recovery_v19.py TEN_BACKUP.db với ASTRIX_DATA_DIR trỏ tới thư mục dữ liệu; tạo file riêng, không ghi đè database gốc. Dừng bot trước khi phục hồi.

## Kiểm thử và giới hạn
Đã kiểm tra cú pháp và đối chiếu các lệnh Command trong source V2-V19. Chưa chạy tích hợp Telegram/Gemini/Render hoặc BAT trên Windows. Không bao gồm watchdog BAT cũ (Render quản lý tiến trình), Mini App hoặc kiểm tra cập nhật trực tuyến.

## Lệnh Telegram
- /addall
- /addgroup
- /backup
- /backups
- /blocklist
- /blockword
- /category
- /catscore
- /clearall
- /configcheck
- /cve
- /daily
- /dbcheck
- /dedup
- /delgroup
- /delkeyword
- /diagnose
- /export
- /filefilter
- /filestats
- /filterstats
- /find
- /health
- /help
- /integrity
- /keyword
- /keywords
- /latest
- /listgroups
- /managegroups
- /managewords
- /menu
- /month
- /outbox
- /profile
- /profiles
- /quiet
- /quota
- /rdcsv
- /rddaily
- /rdexport
- /rdmode
- /rdmonth
- /rdtrend
- /recoveryplan
- /reliable
- /report
- /reporthour
- /resourcealert
- /resources
- /retention
- /riskreport
- /riskstats
- /save
- /saved
- /score
- /search
- /start
- /stats
- /syncgroups
- /sysreport
- /system
- /testai
- /threatstats
- /unblockword
- /unsave
- /version
- /web
- /week

## Đối chiếu source V2-V19
- V2: 13 lệnh; thiếu trong Cloud: không
- V3: 21 lệnh; thiếu trong Cloud: không
- V4: 27 lệnh; thiếu trong Cloud: không
- V5: 33 lệnh; thiếu trong Cloud: không
- V6: 37 lệnh; thiếu trong Cloud: không
- V7: 41 lệnh; thiếu trong Cloud: không
- V8: 42 lệnh; thiếu trong Cloud: không
- V9: 44 lệnh; thiếu trong Cloud: không
- V10: 46 lệnh; thiếu trong Cloud: không
- V11: 49 lệnh; thiếu trong Cloud: không
- V12: 52 lệnh; thiếu trong Cloud: không
- V13: 54 lệnh; thiếu trong Cloud: không
- V14: 57 lệnh; thiếu trong Cloud: không
- V15: 58 lệnh; thiếu trong Cloud: không
- V16: 62 lệnh; thiếu trong Cloud: không
- V17: 65 lệnh; thiếu trong Cloud: không
- V18: 67 lệnh; thiếu trong Cloud: không
- V19: 69 lệnh; thiếu trong Cloud: không

## V20: Duyệt tài khoản, nhóm và quyền sử dụng
- Owner là OWNER_ID, không thể đổi qua Telegram. Admin và Manager chỉ được Owner bổ nhiệm bằng /setrole ID admin hoặc /setrole ID manager. /setrole ID user hạ quyền.
- Thành viên nhắn /start trong chat riêng. Owner nhận ID, dùng /approve ID hoặc /reject ID. /pending và /users xem danh sách. Admin được duyệt, từ chối và khóa thành viên thường; Manager được duyệt/từ chối, không khóa. /ban ID khóa; /unban ID chuyển về chờ duyệt. Chỉ Owner quản lý vai trò cấp cao.
- Thêm bot vào nhóm, cấp quyền quản trị phù hợp để kiểm tra tư cách admin Telegram (không cần quyền xóa tin, cấm người dùng). Admin Telegram của nhóm gửi /grouprequest. Owner/Admin/Manager bot dùng /approvegroup ID_NHOM trong chat riêng. /revokegroup ID_NHOM thu hồi. Từng người vẫn phải được duyệt riêng. Nhóm sử dụng bot không tự trở thành nguồn thu thập.
- Owner xem tin bằng /latest; chỉ sau khi kiểm tra tính an toàn, quyền chia sẻ và không có thông tin riêng tư mới dùng /publish ID. Chỉ các nhóm TUT/TRICK/TOOL/UPDATE đủ điều kiện; không tự động công bố dữ liệu nhóm nguồn. /unpublish ID gỡ. Người dùng xem /latest, /search, lưu riêng qua /save ID, /saved, /unsave ID.
- /license hiển thị thông báo quyền sử dụng, không phải giấy phép pháp lý hoặc DRM. /audit xem lịch sử thao tác (Owner). Không có thanh toán hoặc mã kích hoạt.
- Mọi lệnh quản trị hệ thống cũ vẫn dành riêng cho Owner trong chat riêng. /admin mở trung tâm quản trị cho Owner/Admin/Manager theo quyền. /groupusers và /userstats xem danh sách nhóm sử dụng và thống kê quyền. /web chỉ thông báo web đã tắt.
- SQLite tự tạo bảng v20_* khi chạy, không xóa bảng cũ. Render Free có thể mất dữ liệu, gồm quyền thành viên, sau restart/redeploy; dùng disk bền vững để vận hành thực tế. Không cần thêm biến môi trường.
- Bản V20.1 kiểm tra cú pháp; chưa kiểm thử tích hợp thực tế. Chưa kiểm thử Telegram, aiogram thực tế, Render hoặc Windows BAT.

## V20.1
Xóa ASTRIX_WEB_PASSWORD khỏi Environment sau khi deploy thành công. Không thay đổi OWNER_ID, bot token hoặc session. Không có HTTP quản trị; mọi đường dẫn ngoài /healthz trả 404. Các bí mật triển khai vẫn quản lý tại Render, phục hồi database vẫn chạy offline bằng recovery_v19.py. /admin, /groupusers, /userstats chỉ dùng trong chat riêng của quản trị viên.

## V21-V23 (combined)
- Owner/Admin/Manager share one benign keyword configuration and aggregate R&D reports, via private Telegram chat only.
- /keywords, /keyword, /delkeyword, /keywordcatalog, /sharedstats, /rdlabels, /rdlabel.
- Owner/Admin: /sharedaudit. Role assignments, private source groups, publication, system settings and backups remain Owner-only.
- First start migrates keyword settings to the supported safe vocabulary, adds defaults once, and retains existing access tables. Unsupported old keywords are removed from active filters.
- Risk labels are manually counted only; they do not trigger source scanning, forwarding or download. Existing AI safety checks remain enabled.
- Persistent disk is required for durable access records and config. No new environment variables. Keep /healthz. No web admin.

## V24 - Lich kiem ke file 72 gio

Owner: `/scanon confirm` (chi khi duoc phep kiem ke cac nhom nguon), `/scanoff`, `/scannow`. Owner/Admin/Manager: `/scanhour 20:00`, `/scanstatus`. Mac dinh tat, 20:00 UTC+7. Bao cao chi gui Owner, mot lan moi ngay, neu khoi dong muon se chay bu trong cung ngay. Gio va trang thai luu SQLite. Quet metadata tai lieu, khong tai file, khong luu ten, link, ID tin nhan, caption hoac noi dung. Gioi han 50 nhom, 200 tai lieu/nhom, 120 giay/toan lan; bao cao co the thieu. Neu gui loi, khong tu gui lai trong ngay; dung /scannow. Render Free co the mat SQLite va bo lo lich khi ngu.

## V25: lịch sử kiểm kê
- /scanhistory: Owner/Admin/Manager xem trạng thái 10 lượt gần nhất trong chat riêng.
- /scanlast: Owner xem báo cáo tổng hợp gần nhất, kể cả khi gửi tự động thất bại.
- Lưu tối đa 30 báo cáo metadata trong SQLite. Không tải file hay lưu tên, link, nội dung.
- Lượt tự động bị ngắt được đánh dấu interrupted khi khởi động lại; không tự quét lại cùng ngày. Trạng thái pending có thể là lần gửi bị ngắt. Không tự gửi lại để tránh trùng.
- Không đổi biến môi trường, phạm vi 72 giờ hoặc quyền bật/tắt quét. Render Free không đảm bảo lưu dữ liệu qua redeploy.

## V30 (V26–V30 cumulative update)
- `/scanmenu`: schedule presets; `/scantimes 08:00 20:00`: up to three daily slots, Vietnam time. `/scanhour` replaces all slots with one. A slot missed by 15 minutes is skipped; no burst catch-up. Existing schedule migrates automatically. Owner still controls enabling and manual census.
- `/filterquality`: seven-day aggregate operational counts, not measured classification accuracy. New counters start at upgrade.
- `/grantdays ID 30`: owner or admin sets approved membership duration (0 removes expiry); admin can only modify regular members. `/myexpiry`: current expiry. Expiry denies access immediately at subsequent role checks; no automatic notification.
- No new environment variables. Existing persistent SQLite required to retain configuration. No expanded source collection. Telegram/Render live testing is still required.

## V60 administrative update

- `/admin60` lists new commands; all new management commands are private-chat only.
- Owner: `/cap ID members|groups|keywords on|off` restricts existing admin/manager rights for membership decisions and expiry changes, group decisions, or keyword edits. It does not grant new rights or affect read-only stats. Existing privileges stay unchanged by default.
- Owner/Admin: `/setplan ID basic|vip|premium` sets a maximum of 5/8/10 commands per minute for active ordinary members. Unassigned members retain the existing limit. No payment system or additional collection privileges.
- `/myplan`, `/mytickets`, `/auditpage 1` (Owner/Admin), `/storagecheck` (management). Audit pagination covers the existing access audit table, not every action.
- Hourly housekeeping removes old rate records, stale retry references and expired activation/reminder records. Interrupted pending reports are marked failed; automatic retry remains limited by V50 rules. Daily maintenance now uses Vietnam time.
- `python backup_v60.py --data-dir PATH` creates a private verified snapshot of SQLite and config together, offline with bot stopped. No token, session or .env is copied. Snapshots remain local; do not commit or publish them. Copy to authorized durable storage separately. No automatic restore or PostgreSQL migration.
- Existing Render environment variables remain unchanged. Render Free does not guarantee durable local storage. A persistent mount or separately planned database migration remains necessary.
- Offline tests: `python -m unittest discover -v`. Live Telegram, Gemini, Render and Windows deploy not verified.
