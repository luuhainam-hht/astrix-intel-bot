# Astrix Cloud V19 - Full

Một tiến trình duy nhất, tích hợp các chức năng tích lũy của V19. Chỉ theo dõi nhóm được phép; nội dung gửi Gemini cần được chủ nhóm cho phép. Không tải file đính kèm hoặc lưu hướng dẫn khai thác.

## Deploy
1. Clone repository https://github.com/mhugivvvv/astrix-intel-bot.git nếu đã có lịch sử commit. Chép các file trong ZIP vào thư mục clone.
2. Chạy deploy.bat. Không force push. Không đưa token, session, config thật hay database vào Git.
3. Render: New Blueprint, chọn repository, nhánh main. Blueprint mặc định Starter và disk 1 GB (có phí). Bật Auto Deploy.
4. Chạy session_setup.py trên máy cá nhân sau khi cài telethon; giữ kín StringSession.
5. Điền biến môi trường theo .env.example trên Render; ASTRIX_DATA_DIR=/var/data, PORT do Render cấp. Dashboard username astrix, mật khẩu ASTRIX_WEB_PASSWORD.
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
