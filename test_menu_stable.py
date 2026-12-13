import unittest
from menu_stable import TITLE, PAGES, owner_rows, page_rows
class MenuTests(unittest.TestCase):
    def test_navigation(self):
        self.assertEqual({k.split(':')[1] for row in owner_rows() for _,k in row},set(PAGES))
    def test_back(self):
        for key in PAGES:
            text,rows=page_rows(key)
            self.assertTrue(text)
            self.assertEqual(rows[-1][0][1],'home')
            self.assertTrue(all(len(k.encode())<=64 for row in rows for _,k in row))
    def test_title(self):
        self.assertNotIn('V50',TITLE)
