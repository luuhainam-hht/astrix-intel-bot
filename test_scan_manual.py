import unittest
import ast
from pathlib import Path
from menu_stable import page_rows

class ManualScanTests(unittest.IsolatedAsyncioTestCase):
    async def test_manual_no_schedule_and_no_groups(self):
        import asyncio
        from types import SimpleNamespace
        from unittest.mock import AsyncMock, Mock
        tree=ast.parse(Path(__file__).with_name('main.py').read_text(encoding='utf-8'))
        fn=next(n for n in ast.walk(tree) if isinstance(n,ast.AsyncFunctionDef) and n.name=='manual_scan')
        scope=dict(scan_lock=asyncio.Lock(),allowed=set(),cfg={'groups':[1]},client=SimpleNamespace(is_connected=lambda:True),census=AsyncMock(return_value='report'),InputMessagesFilterDocument=lambda:None,scan_schedule=SimpleNamespace(record=Mock(return_value=1),delivery=Mock()))
        exec(compile(ast.Module(body=[fn],type_ignores=[]),'manual_scan','exec'),scope)
        msg=SimpleNamespace(answer=AsyncMock())
        await scope['manual_scan'](msg)
        scope['census'].assert_not_awaited()
        self.assertIn('Không có nhóm',msg.answer.call_args.args[0])
        scope['allowed'].add(1)
        await scope['manual_scan'](msg)
        scope['census'].assert_awaited_once()
        scope['scan_schedule'].record.assert_called_once_with('manual','report')
        scope['scan_schedule'].delivery.assert_called_once_with(1,'sent')
        self.assertFalse(scope['scan_lock'].locked())
        async with scope['scan_lock']:
            await scope['manual_scan'](msg)
        self.assertIn('không chạy trùng',msg.answer.call_args.args[0])
        scope['census'].assert_awaited_once()
    def test_menu_has_manual_button(self):
        _,rows=page_rows('scan')
        self.assertIn('stable_scan:ask',[k for row in rows for _,k in row])
