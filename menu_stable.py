"""Menu definitions; navigation never executes a privileged command."""
TITLE = 'ASTRIX INTEL | STABLE FULL 1.3'
PAGES = {
 'news': ('Tin và thư viện', [('Tin mới','latest'),('Tin đã lưu','saved'),('Danh mục','categories'),('Thống kê','stats')], '/search từ khóa | /save ID | /publish ID | /unpublish ID'),
 'sources': ('Nhóm nguồn', [('Nhóm theo dõi','groups'),('Danh sách nhóm','listgroups'),('Thêm hàng loạt','addall'),('Xóa hàng loạt','clearall'),('Quản lý nhóm','gm:0')], '/addgroup ID | /delgroup ID | /syncgroups'),
 'words': ('Từ khóa chung', [('Danh sách','keywords'),('Quản lý từ khóa','kw:0'),('Từ khóa loại trừ','blocklist'),('Hồ sơ bộ lọc','profiles')], '/keyword | /delkeyword | /keywordcatalog | /sharedaudit'),
 'members': ('Thành viên và quyền', [('Chờ duyệt','accessui:page:pending:0'),('Nhóm sử dụng','accessui:page:groups:0'),('Thành viên','accessui:page:users:0')], '/pending | /users | /groupusers | /userstats\n/approve ID | /reject ID | /approvegroup ID | /revokegroup ID\n/ban ID | /unban ID | /setrole ID admin|manager|user\n/cap | /cmdcap | /cmdcaps | /auditpage 1'),
 'license': ('Bản quyền và hỗ trợ', [], '/enterprise | /licensecode 30 | /revokecodes confirm\n/grantdays ID 30 | /bulkdays | /setplan ID vip\n/tickets | /closeticket ID'),
 'scan': ('Lịch kiểm kê file', [('Kiểm kê ngay','stable_scan:ask')], '/scanmenu | /scanstatus | /scantimes 08:00 20:00\n/scanon confirm | /scanoff | /scannow confirm | /scanhistory | /scanlast'),
 'ai': ('AI và thông báo', [('Cài đặt','settings'),('Bật/tắt AI','ai'),('Bật/tắt thông báo','alerts'),('Kiểm tra Gemini','testai'),('Hạn mức','quota'),('Giờ yên lặng','quiet')], '/score 65 | /quota | /reporthour | /outbox | /reliable | /dedup'),
 'reports': ('Báo cáo và R&D', [('Báo cáo','report'),('Báo cáo tuần','week'),('Báo cáo tháng','month'),('Xuất CSV','export'),('Báo cáo tự động','daily')], '/filterquality | /periodstats | /rdtrend | /rdmonth | /rdcsv | /rdexport | /cve | /filestats'),
 'storage': ('Lưu trữ và hệ thống', [('Sao lưu','backup'),('Kiểm tra database','integrity'),('Tình trạng máy','system'),('Trạng thái','health'),('Chẩn đoán','diagnose'),('Phiên bản','version'),('Trợ giúp','help')], '/backupcloud confirm | /backupauto on|off | /storagecheck\n/cloudcheck | /configcheck | /recoveryplan | /backups'),
}
LABELS = [('Tin và thư viện','news'),('Nhóm nguồn','sources'),('Từ khóa chung','words'),('Thành viên và quyền','members'),('Bản quyền và hỗ trợ','license'),('Lịch kiểm kê 72h','scan'),('AI và thông báo','ai'),('Báo cáo R&D','reports'),('Lưu trữ và hệ thống','storage')]

def owner_rows():
    buttons=[(label,'stable:'+key) for label,key in LABELS]
    return [buttons[i:i+2] for i in range(0,len(buttons),2)]

def page_rows(key):
    title, buttons, guide=PAGES[key]
    rows=[buttons[i:i+2] for i in range(0,len(buttons),2)]
    return title+'\n\n'+guide, rows+[[('Về menu chính','home')]]
