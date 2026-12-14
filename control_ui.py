"""Declarative Telegram controls. No new source collection or permission grants."""
from dataclasses import dataclass
import secrets
import time

OWNER = ('owner',)
STAFF = ('owner','admin','manager')
ADMIN = ('owner','admin')
ALL = STAFF + ('user',)

@dataclass(frozen=True)
class Route:
    label: str
    command: str
    handler: str
    roles: tuple = OWNER
    arg: str = ''
    confirm: bool = False
    prompt: str = ''
    cap: str = ''

R = Route
ROUTES = {
    'scan_status': R('Trạng thái kiểm kê','scanstatus','scan_command',STAFF),
    'scan_history': R('Lịch sử kiểm kê','scanhistory','scan_command',STAFF),
    'scan_last': R('Báo cáo gần nhất','scanlast','scan_command'),
    'scan_on': R('Bật lịch tự động','scanon','scan_command',OWNER,'confirm',True),
    'scan_off': R('Tắt lịch tự động','scanoff','scan_command',OWNER,'',True),
    'scan_now': R('Kiểm kê ngay (72 giờ)','scannow','scan_command',OWNER,'confirm',True),
    'scan_custom': R('Nhập giờ khác (tối đa 3)','scantimes','v30_command',STAFF,prompt='Nhập 1–3 giờ Việt Nam, ví dụ 08:00 12:30 20:00.'),
    'word_list': R('Từ khóa đang dùng','keywords','shared_command',STAFF),
    'word_audit': R('Nhật ký từ khóa','sharedaudit','shared_command',ADMIN),
    'word_add': R('Thêm từ khóa kỹ thuật','keyword','shared_command',STAFF,prompt='Nhập một từ khóa kỹ thuật trong danh mục được hỗ trợ.',cap='keywords'),
    'word_del': R('Xóa từ khóa','delkeyword','shared_command',STAFF,prompt='Nhập từ khóa đang dùng.',cap='keywords'),
    'word_catalog': R('Danh mục được hỗ trợ','keywordcatalog','shared_command',STAFF),
    'shared_stats': R('Thống kê chung','sharedstats','shared_command',STAFF),
    'user_stats': R('Thống kê thành viên','userstats','multi',STAFF),
    'filter_quality': R('Chỉ số bộ lọc','filterquality','v30_command',STAFF),
    'period_stats': R('Báo cáo 7/30 ngày','periodstats','enterprise_command',STAFF),
    'cloud': R('Kiểm tra Cloud','cloudcheck','enterprise_command',STAFF),
    'storage': R('Dung lượng lưu trữ','storagecheck','admin60_command',STAFF),
    'audit': R('Nhật ký quản trị','auditpage','admin60_command',ADMIN,'1'),
    'tickets': R('Yêu cầu hỗ trợ đang mở','tickets','enterprise_command',ADMIN),
    'my_tickets': R('Yêu cầu của tôi','mytickets','admin60_command',ALL),
    'support': R('Gửi yêu cầu hỗ trợ','support','enterprise_command',ALL,prompt='Nhập nội dung hỗ trợ (tối đa 300 ký tự). Không gửi thông tin bí mật.'),
    'redeem': R('Nhập mã gia hạn','redeem','enterprise_command',ALL,prompt='Nhập mã gia hạn của bạn.'),
    'expiry': R('Thời hạn của tôi','myexpiry','v30_command',ALL),
    'myplan': R('Gói của tôi','myplan','admin60_command',ALL),
    'remind_on': R('Bật nhắc hết hạn','reminders','enterprise_command',ALL,'on',True),
    'remind_off': R('Tắt nhắc hết hạn','reminders','enterprise_command',ALL,'off',True),
    'revoke_codes': R('Thu hồi mã chưa dùng','revokecodes','enterprise_command',OWNER,'confirm',True),
    'backup_cloud': R('Sao lưu mã hóa ngay','backupcloud','full_command',OWNER,'confirm',True),
    'backup_on': R('Bật sao lưu mã hóa tự động','backupauto','full_command',OWNER,'on',True),
    'backup_off': R('Tắt sao lưu mã hóa tự động','backupauto','full_command',OWNER,'off',True),
    'backups': R('Kiểm tra bản sao lưu','backups','v13_tools'),
    'config': R('Kiểm tra cấu hình','configcheck','v19_tools'),
    'recovery': R('Kiểm tra khả năng phục hồi','recoveryplan','v19_tools'),
    'dbcheck': R('Kiểm tra SQLite đầy đủ','dbcheck','v12_files'),
    'resources': R('CPU / RAM','resources','v13_tools'),
    'sync': R('Đồng bộ nhóm đã chọn','syncgroups','command'),
    'search': R('Tìm kiếm','search','command',OWNER,prompt='Nhập từ khóa tìm kiếm (tối đa 100 ký tự).'),
    'public_search': R('Tìm kiếm thư viện','search','multi',('admin','manager','user'),prompt='Nhập từ khóa tìm kiếm (tối đa 100 ký tự).'),
    'public_latest': R('Tin mới đã công bố','latest','multi',('admin','manager','user')),
    'public_saved': R('Tin đã lưu','saved','multi',('admin','manager','user')),
    'public_profile': R('Hồ sơ tài khoản','profile','multi',('admin','manager','user')),
    'cve': R('Tra cứu CVE công khai','cve','v18_tools',OWNER,prompt='Nhập mã CVE, ví dụ CVE-YYYY-NNNN.'),
    'rd_stats': R('Thống kê R&D','threatstats','rd_tools'),
    'rd_trend': R('Xu hướng R&D','rdtrend','v18_tools'),
    'rd_csv': R('Xuất CSV R&D','rdcsv','rd_v17'),
    'rd_json': R('Xuất JSON R&D','rdexport','rd_tools'),
    'file_stats': R('Thống kê metadata file','filestats','v12_files'),
    'outbox': R('Hàng đợi thông báo','outbox','v11_command'),
    'filter_stats': R('Thống kê quảng cáo/spam','filterstats','filterstats'),
}
for key,label,cmd,handler in (
    ('rd_toggle','Bật/tắt thống kê R&D','rdmode','rd_tools'),
    ('rd_daily','Bật/tắt báo cáo R&D ngày','rddaily','rd_v17'),
    ('reliable','Bật/tắt gửi lại thông báo','reliable','v11_command'),
    ('dedup','Bật/tắt lọc gần trùng','dedup','v11_command'),
    ('file_toggle','Bật/tắt thống kê file','filefilter','v12_files'),
    ('resource_alert','Bật/tắt cảnh báo tài nguyên','resourcealert','v14_tools'),
): ROUTES[key]=R(label,cmd,handler,OWNER,'',True)
for key,slots in [('morning','08:00'),('noon','12:00'),('evening','20:00'),('twice','08:00 20:00'),('thrice','08:00 12:00 20:00')]:
    ROUTES['slot_'+key]=R(slots,'scantimes','v30_command',STAFF,slots,True)
for n in (50,65,75,85,90): ROUTES['score_'+str(n)]=R(str(n)+'/100','score','command',OWNER,str(n),True)
for n in (50,100,200,500,1000): ROUTES['quota_'+str(n)]=R(str(n)+' lượt/ngày','quota','new_command',OWNER,str(n),True)
for n in (8,12,18,20,22): ROUTES['hour_'+str(n)]=R(f'{n:02}:00','reporthour','v5_command',OWNER,str(n),True)
for n in (7,15,30,90,180,365): ROUTES['code_'+str(n)]=R(str(n)+' ngày','licensecode','enterprise_command',OWNER,str(n),True)

SECTIONS = {
    'scan': ('Kiểm kê metadata file 72 giờ', ['scan_status','scan_now','scan_history','scan_last','scan_on','scan_off'], [('Chọn khung giờ','ui:page:slots')]),
    'slots': ('Lịch kiểm kê (giờ Việt Nam)', ['slot_morning','slot_noon','slot_evening','slot_twice','slot_thrice','scan_custom'], []),
    'words': ('Từ khóa kỹ thuật dùng chung', ['word_list','word_catalog','word_add','word_del','word_audit','shared_stats'], [('Chọn từ khóa để thêm','ui:pick:addword:0'),('Chọn từ khóa để xóa','ui:pick:delword:0')]),
    'members': ('Thành viên và quyền', ['user_stats','audit'], [('Chờ duyệt','accessui:page:pending:0'),('Thành viên','accessui:page:users:0'),('Nhóm sử dụng','accessui:page:groups:0'),('Cấp thời hạn / gói','ui:pick:member:0'),('Quyền Admin / Manager','ui:pick:staff:0')]),
    'license': ('Bản quyền và hỗ trợ', ['expiry','myplan','my_tickets','support','remind_on','remind_off','redeem','revoke_codes','tickets'], [('Tạo mã gia hạn','ui:page:codes'),('Cấp thời hạn / gói','ui:pick:member:0'),('Đóng yêu cầu hỗ trợ','ui:pick:ticket:0')]),
    'codes': ('Tạo mã gia hạn dùng một lần', ['code_'+str(n) for n in (7,15,30,90,180,365)], []),
    'ai': ('Cấu hình AI và thông báo', ['outbox','reliable','dedup','file_toggle','resource_alert'], [('Điểm tối thiểu','ui:page:scores'),('Hạn mức API','ui:page:quotas'),('Giờ báo cáo','ui:page:hours')]),
    'scores': ('Điểm lọc tối thiểu', ['score_'+str(n) for n in (50,65,75,85,90)], []),
    'quotas': ('Hạn mức nội bộ Gemini', ['quota_'+str(n) for n in (50,100,200,500,1000)], []),
    'hours': ('Giờ báo cáo hằng ngày', ['hour_'+str(n) for n in (8,12,18,20,22)], []),
    'reports': ('Báo cáo và R&D', ['filter_quality','period_stats','filter_stats','rd_stats','rd_trend','rd_csv','rd_json','file_stats','rd_toggle','rd_daily','cve'], []),
    'storage': ('Lưu trữ và hệ thống', ['cloud','storage','resources','config','dbcheck','backups','backup_cloud','backup_on','backup_off','recovery'], []),
    'news': ('Thư viện và tài khoản', ['public_latest','public_saved','public_search','public_profile','search','expiry','myplan'], []),
    'sources': ('Nhóm nguồn đã cấu hình', ['sync'], []),
}
SECTION_ROLES = {k:STAFF for k in ('scan','slots','words','members','reports','storage')}
SECTION_ROLES.update(license=ALL,news=ALL,codes=OWNER,ai=OWNER,scores=OWNER,quotas=OWNER,hours=OWNER,sources=OWNER)
PARENTS = {'slots':'scan','codes':'license','scores':'ai','quotas':'ai','hours':'ai'}


def allowed(route, actor, access, restrictions):
    return access.role(actor) in route.roles and restrictions.allows(actor,route.command) and (not route.cap or access.can(actor,route.cap))


def root_rows(role):
    keys=('news','sources','words','members','license','scan','ai','reports','storage')
    return [[(SECTIONS[k][0], 'ui:page:'+k)] for k in keys if role in SECTION_ROLES[k]]


class Pending:
    """One active interaction per user; short expiry; confirmation tokens are single-use."""
    def __init__(self, clock=time.monotonic): self.clock=clock; self.items={}
    def put(self,uid,kind,key,arg='',prompt_id=None):
        now=self.clock()
        self.items={u:v for u,v in self.items.items() if v[0]>now}
        if len(self.items)>=512: self.items.pop(next(iter(self.items)))
        token=secrets.token_hex(8)
        self.items[uid]=(now+300,token,kind,key,arg,prompt_id)
        return token
    def get(self,uid):
        v=self.items.get(uid)
        if v and v[0]>self.clock(): return v
        self.items.pop(uid,None); return None
    def take(self,uid,token):
        v=self.get(uid)
        if not v or v[1]!=token: return None
        return self.items.pop(uid)
    def cancel(self,uid): self.items.pop(uid,None)


class Invocation:
    """Adapt a validated UI action to an existing command handler; actor is never the bot."""
    def __init__(self,message,actor,command,arg=''):
        self.chat=message.chat; self.from_user=actor; self.sender_chat=None
        self.text='/'+command+(' '+arg if arg else '')
        self.answer=message.answer; self.answer_document=message.answer_document


def resolve(key, safe_words):
    if key in ROUTES: return ROUTES[key]
    parts=key.split('.')
    if len(parts)==3 and parts[0]=='word' and parts[1] in ('add','del'):
        if not parts[2].isascii() or not parts[2].isdigit() or len(parts[2])>4: return None
        index=int(parts[2]); words=sorted(safe_words)
        if index>=len(words): return None
        word=words[index]; add=parts[1]=='add'
        return R(('Thêm: ' if add else 'Xóa: ')+word,'keyword' if add else 'delkeyword','shared_command',STAFF,word,True,cap='keywords')
    if len(parts)==4 and parts[0] in ('cap','cmdcap'):
        kind,ident,name,state=parts
        if not ident.isascii() or not ident.isdigit() or len(ident)>19 or not 0<int(ident)<2**63 or state not in ('on','off'): return None
        from full_admin import DELEGATED
        if name not in (('members','groups','keywords') if kind=='cap' else DELEGATED): return None
        return R(('Cho phép' if state=='on' else 'Thu hồi')+' '+name+' | '+ident,kind,'admin60_command' if kind=='cap' else 'full_command',OWNER,ident+' '+name+' '+state,True)
    if len(parts) in (2,3) and parts[0] in ('days','plan','ticket'):
        ident=parts[1]
        if not ident.isascii() or not ident.isdigit() or len(ident)>19 or not 0<int(ident)<2**63: return None
        if parts[0]=='ticket' and len(parts)==2:
            return R('Đóng yêu cầu #'+ident,'closeticket','enterprise_command',ADMIN,ident,True)
        if len(parts)!=3: return None
        value=parts[2]
        if parts[0]=='days' and value in ('0','7','30','90','180','365'):
            return R('Cấp thời hạn '+('không giới hạn' if value=='0' else value+' ngày')+' | '+ident,'grantdays','v30_command',ADMIN,ident+' '+value,True,cap='members')
        if parts[0]=='plan' and value in ('basic','vip','premium'):
            return R('Gói '+value.upper()+' | '+ident,'setplan','admin60_command',ADMIN,ident+' '+value,True,cap='members')
    return None
