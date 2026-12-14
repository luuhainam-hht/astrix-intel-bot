"""Button-based access administration; no source collection permissions changed."""

class ApprovalUI:
    def __init__(self, access, restrictions):
        self.access, self.restrictions = access, restrictions
        self.db = access.db

    def permitted(self, actor, action):
        role = self.access.role(actor)
        if role not in ('owner', 'admin', 'manager'):
            return False
        if action == 'setrole':
            return role == 'owner'
        if action in ('ban', 'unban') and role == 'manager':
            return False
        cap = 'groups' if action in ('approvegroup', 'revokegroup') else 'members'
        return self.access.can(actor, cap) and self.restrictions.allows(actor, action)

    def actions(self, actor, kind, target):
        if kind == 'g':
            row = self.db.execute('SELECT status FROM v20_groups WHERE id=?', (target,)).fetchone()
            if not row: return []
            options = [('Duyệt nhóm','approvegroup'),('Từ chối','rejectgroup')] if row[0]=='pending' else ([('Thu hồi quyền nhóm','revokegroup')] if row[0]=='approved' else [])
        elif kind == 'u':
            if target == self.access.owner: return []
            row = self.db.execute('SELECT status,role FROM v20_users WHERE id=?',(target,)).fetchone()
            if not row: return []
            status, role = row
            if role in ('admin','manager') and actor != self.access.owner: return []
            options = {'pending':[('Duyệt','approve'),('Từ chối','reject')], 'approved':[('Khóa tài khoản','ban')], 'banned':[('Mở khóa','unban')], 'rejected':[('Khóa tài khoản','ban')]}.get(status,[])
            if status=='approved' and actor==self.access.owner:
                options += [(label, 'role_'+r) for label,r in [('Admin','admin'),('Manager','manager'),('Thành viên','user')] if r!=role]
        else: return []
        return [(label, f'accessui:ask:{kind}:{target}:{action}') for label,action in options if self.permitted(actor,'setrole' if action.startswith('role_') else 'revokegroup' if action=='rejectgroup' else action)]

    def apply(self, actor, kind, target, action):
        # Recompute allowed actions at click time, including current state and permissions.
        if not any(data == f'accessui:ask:{kind}:{target}:{action}' for _,data in self.actions(actor,kind,target)):
            return False
        if kind=='g': return self.access.group_change(actor,target,action=='approvegroup')
        return self.access.change(actor,target,action.removeprefix('role_'))

    def page(self, actor, mode, offset=0):
        required={'pending':'pending','groups':'groupusers','users':'users'}.get(mode)
        if not required or self.access.role(actor) not in ('owner','admin','manager') or not self.restrictions.allows(actor,required):
            return 'Không có quyền.', []
        if not 0<=offset<=100000: return 'Trang không hợp lệ.', []
        queries={
            'pending':"SELECT 'u',id,status FROM v20_users WHERE status='pending' UNION ALL SELECT 'g',id,status FROM v20_groups WHERE status='pending' ORDER BY 1,2 LIMIT 11 OFFSET ?",
            'groups':"SELECT 'g',id,status FROM v20_groups ORDER BY id LIMIT 11 OFFSET ?",
            'users':"SELECT 'u',id,status FROM v20_users ORDER BY id LIMIT 11 OFFSET ?"}
        items=self.db.execute(queries[mode],(offset,)).fetchall()
        rows=[]
        for kind,target,status in items[:10]:
            label=('Nhóm ' if kind=='g' else 'TK ')+str(target)+' | '+status
            rows.append([(label,f'accessui:detail:{mode}:{kind}:{target}')])
        nav=[]
        if offset: nav.append(('Trang trước',f'accessui:page:{mode}:{max(0,offset-10)}'))
        if len(items)>10: nav.append(('Trang sau',f'accessui:page:{mode}:{offset+10}'))
        if nav: rows.append(nav)
        rows.append([('Chờ duyệt','accessui:page:pending:0'),('Nhóm','accessui:page:groups:0'),('Thành viên','accessui:page:users:0')])
        return {'pending':'Yêu cầu chờ duyệt','groups':'Nhóm sử dụng bot','users':'Thành viên'}[mode]+f' | Trang {offset//10+1}'+ ('\nKhông có dữ liệu.' if not items else '\nChọn một mục để quản lý.'), rows
