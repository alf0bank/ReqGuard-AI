import io
import json
import unittest
from unittest.mock import patch
from agent import call_model


def reply(text, reason='STOP'):
    return io.BytesIO(json.dumps({'candidates':[{'finishReason':reason,'content':{'parts':[{'text':text}]}}]}).encode())


class ModelResponse(unittest.TestCase):
    def setUp(self):
        env=patch.dict('os.environ',{'GEMINI_API_KEY':'fake','GEMINI_FALLBACK_MODEL':''})
        env.start(); self.addCleanup(env.stop)

    def test_valid_no_retry(self):
        with patch('agent.urllib.request.urlopen',return_value=reply('{"checks":[]}')) as request:
            self.assertEqual(call_model('audit','mock'),{'checks':[]})
            self.assertEqual(request.call_count,1)

    def test_malformed_then_valid(self):
        with patch('agent.urllib.request.urlopen',side_effect=[reply('{"checks": ['),reply('{"checks":[]}')]) as request:
            self.assertEqual(call_model('audit','mock'),{'checks':[]})
            self.assertEqual(request.call_count,2)
            self.assertIn('корректный JSON',json.loads(request.call_args.args[0].data)['contents'][0]['parts'][0]['text'])

    def test_truncated_then_valid(self):
        with patch('agent.urllib.request.urlopen',side_effect=[reply('{','MAX_TOKENS'),reply('{"defects":[]}')]) as request:
            self.assertEqual(call_model('audit','mock'),{'defects':[]})
            self.assertEqual(request.call_count,2)

    def test_exhausted_retries(self):
        with patch('agent.urllib.request.urlopen',side_effect=[reply('{'),reply('[]'),reply('invalid')]) as request:
            with self.assertRaisesRegex(RuntimeError,'3 попытки'):
                call_model('audit','mock')
            self.assertEqual(request.call_count,3)

    def test_incomplete_envelope(self):
        with patch('agent.urllib.request.urlopen',side_effect=[io.BytesIO(b'{"candidates":[]}'),reply('{"requirements":[]}')]) as request:
            self.assertEqual(call_model('audit','mock'),{'requirements':[]})
            self.assertEqual(request.call_count,2)

    def test_safety_stop_not_retried(self):
        with patch('agent.urllib.request.urlopen',return_value=reply('','SAFETY')) as request:
            with self.assertRaisesRegex(RuntimeError,'не завершила'):
                call_model('audit','mock')
            self.assertEqual(request.call_count,1)
