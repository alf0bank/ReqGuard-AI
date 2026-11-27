import importlib.util
import unittest
from pathlib import Path
from unittest.mock import patch

@unittest.skipUnless(importlib.util.find_spec('streamlit'), 'Streamlit not installed')
class WebSmoke(unittest.TestCase):
    def test_initial_view(self):
        from streamlit.testing.v1 import AppTest
        with patch.dict('os.environ', {'GEMINI_API_KEY':'fake-key-for-local-smoke-test','AUDIT_ACCESS_CODE':''}):
            app=AppTest.from_file(str(Path(__file__).resolve().parents[1]/'app.py'), default_timeout=20).run()
            self.assertFalse(app.exception)
            self.assertTrue(any('Новый аудит' in x.value for x in app.subheader))
            self.assertTrue(any(x.label=='Запустить аудит' and x.disabled for x in app.button))
