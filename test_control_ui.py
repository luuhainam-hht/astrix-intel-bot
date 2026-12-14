import ast
import sqlite3
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock
from access_v20 import Access
from full_admin import CommandRestrictions, DELEGATED
from shared_v23 import SAFE_WORDS
import control_ui as ui


class UITests(unittest.TestCase):
    def setUp(self):
        self.db=sqlite3.connect(':memory:')
        self.a=Access(self.db,1); self.r=CommandRestrictions(self.db,self.a)
        for uid in (2,3,4):
            self.a.request(uid); self.a.change(1,uid,'approve')
        self.a.change(1,2,'admin'); self.a.change(1,3,'manager')
    def tearDown(self): self.db.close()
    def test_role_navigation(self):
        self.assertIn('ui:page:scan',[k for row in ui.root_rows('admin') for _,k in row])
        self.assertEqual({k for row in ui.root_rows('user') for _,k in row},{'ui:page:news','ui:page:license'})
        for role in ('admin','manager','user'):
            self.assertNotIn('ui:page:sources',[k for row in ui.root_rows(role) for _,k in row])
        self.assertEqual(ui.root_rows(None),[])
    def test_owner_only_actions(self):
        for k in ('scan_now','scan_on','backup_cloud','code_30','revoke_codes','score_65','sync'):
            route=ui.resolve(k,SAFE_WORDS)
            self.assertTrue(ui.allowed(route,1,self.a,self.r))
            for uid in (2,3,4,999): self.assertFalse(ui.allowed(route,uid,self.a,self.r))
    def test_live_permission_checks(self):
        route=ui.resolve('word.add.0',SAFE_WORDS)
        self.assertTrue(ui.allowed(route,2,self.a,self.r))
        self.r.set(1,2,'keyword',False)
        self.assertFalse(ui.allowed(route,2,self.a,self.r))
        self.r.set(1,2,'keyword',True)
        self.db.execute("INSERT INTO v60_denials VALUES(2,'keywords')")
        self.assertFalse(ui.allowed(route,2,self.a,self.r))
        self.a.change(1,3,'ban')
        self.assertFalse(ui.allowed(ui.ROUTES['scan_status'],3,self.a,self.r))
    def test_targeted_routes_and_bounds(self):
        for key in ('days.4.30','plan.4.vip','ticket.4'):
            route=ui.resolve(key,SAFE_WORDS)
            self.assertTrue(route.confirm)
            self.assertTrue(ui.allowed(route,2,self.a,self.r))
            self.assertFalse(ui.allowed(route,3,self.a,self.r))
        for key in ('cap.2.members.off','cmdcap.2.approve.on'):
            route=ui.resolve(key,SAFE_WORDS)
            self.assertTrue(route.confirm)
            self.assertFalse(ui.allowed(route,2,self.a,self.r))
        for key in ('days.0.30','days.-4.30','days.9223372036854775808.30','days.4.999','plan.4.admin','ticket.4.5','cmdcap.2.setrole.on','cap.2.owner.on','word.add.9999','word.add.-1','word.add.١'):
            self.assertIsNone(ui.resolve(key,SAFE_WORDS),key)
    def test_tokens_expire_and_cannot_replay(self):
        now=[0]; p=ui.Pending(lambda:now[0])
        token=p.put(2,'confirm','scan_status')
        self.assertIsNone(p.take(3,token)); self.assertIsNotNone(p.take(2,token)); self.assertIsNone(p.take(2,token))
        old=p.put(2,'confirm','scan_status'); new=p.put(2,'confirm','scan_history')
        self.assertIsNone(p.take(2,old)); self.assertIsNotNone(p.get(2)); now[0]=301
        self.assertIsNone(p.take(2,new))
        p.put(2,'input','word_add',prompt_id=123); p.cancel(2); self.assertIsNone(p.get(2))
    def test_callback_size_and_handlers(self):
        source=Path(__file__).with_name('main.py').read_text(encoding='utf-8')
        tree=ast.parse(source); names={n.name for n in ast.walk(tree) if isinstance(n,ast.AsyncFunctionDef)}
        for key,route in ui.ROUTES.items():
            self.assertIn(route.handler,names)
            self.assertLessEqual(len(('ui:act:'+key).encode()),64)
        for key,(_,routes,buttons) in ui.SECTIONS.items():
            self.assertTrue(all(r in ui.ROUTES for r in routes))
            for _,callback in buttons: self.assertLessEqual(len(callback.encode()),64)
        for name in DELEGATED:
            self.assertLessEqual(len(f'ui:act:cmdcap.{2**63-1}.{name}.off'.encode()),64)
    def test_invocation_uses_actor_not_message_author(self):
        msg=SimpleNamespace(chat=SimpleNamespace(type='private'),from_user=SimpleNamespace(id=999),answer=AsyncMock(),answer_document=AsyncMock())
        actor=SimpleNamespace(id=2,is_bot=False)
        inv=ui.Invocation(msg,actor,'keyword','python')
        self.assertEqual(inv.from_user.id,2); self.assertEqual(inv.text,'/keyword python'); self.assertIs(inv.answer,msg.answer)
        self.assertIsNone(inv.sender_chat)


class IntegrationTests(unittest.IsolatedAsyncioTestCase):
    async def test_invoke_rechecks_permission_and_dispatches_actor(self):
        tree=ast.parse(Path(__file__).with_name('main.py').read_text(encoding='utf-8'))
        fn=next(n for n in ast.walk(tree) if isinstance(n,ast.AsyncFunctionDef) and n.name=='ui_invoke')
        db=sqlite3.connect(':memory:'); self.addCleanup(db.close)
        a=Access(db,1); r=CommandRestrictions(db,a); a.request(2); a.change(1,2,'approve'); a.change(1,2,'admin')
        mock=AsyncMock(); msg=SimpleNamespace(chat=SimpleNamespace(type='private'),answer=AsyncMock(),answer_document=AsyncMock()); actor=SimpleNamespace(id=2,is_bot=False)
        scope=dict(ui=ui,SAFE_WORDS=SAFE_WORDS,access=a,restrictions=r,owner=1,ui_handlers={'shared_command':mock},ui_rate_handlers={'shared_command'},ui_root=lambda role:None)
        exec(compile(ast.Module(body=[fn],type_ignores=[]),'ui_invoke','exec'),scope)
        await scope['ui_invoke'](msg,actor,'word_add','python')
        mock.assert_awaited_once(); self.assertEqual(mock.call_args.args[0].from_user.id,2)
        r.set(1,2,'keyword',False)
        await scope['ui_invoke'](msg,actor,'word_add','python'); mock.assert_awaited_once()
        await scope['ui_invoke'](msg,actor,'scan_now'); mock.assert_awaited_once()
