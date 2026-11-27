import tempfile
import unittest
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch
from agent import DocumentError, diagnostic, diagnostic_report, read_document, run


class InputDiagnostics(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)

    def check(self, name, content, code):
        p=self.root/name
        if content is not None: p.write_bytes(content)
        with patch('agent.audit') as audit:
            with self.assertRaises(DocumentError) as caught: run(p,'mock')
            audit.assert_not_called()
        self.assertEqual(caught.exception.code,code)
        d=diagnostic(caught.exception,name,'mock')
        self.assertIsNone(d['score'])
        self.assertEqual(d['ai_calls'],0)
        self.assertIn(code,diagnostic_report(d))
        self.assertIn('Аудит не выполнен',diagnostic_report(d))

    def test_empty(self): self.check('empty.md',b'','EMPTY_FILE')
    def test_whitespace(self): self.check('empty.txt',b' \n\t','NO_TEXT')
    def test_missing(self): self.check('missing.md',None,'FILE_NOT_FOUND')
    def test_encoding(self): self.check('bad.txt',b'\xff\xfe','INVALID_ENCODING')
    def test_binary(self): self.check('bad.md',b'a\x00b','INVALID_TEXT')
    def test_format(self): self.check('bad.exe',b'abc','UNSUPPORTED_FORMAT')
    def test_pdf(self): self.check('broken.pdf',b'not a pdf','UNREADABLE_FILE')
    def test_docx(self): self.check('broken.docx',b'not a zip','UNREADABLE_FILE')
    def test_large(self): self.check('large.txt',b'a'*(10*1024*1024+1),'FILE_TOO_LARGE')
    def test_text_limit(self): self.check('large.md',b'a'*120001,'TEXT_TOO_LARGE')
    def test_pdf_without_text(self):
        from pypdf import PdfWriter
        p=self.root/'blank.pdf'; w=PdfWriter(); w.add_blank_page(width=100,height=100); w.write(p)
        self.check(p.name,p.read_bytes(),'NO_TEXT')
    def test_encrypted_pdf(self):
        from pypdf import PdfWriter
        p=self.root/'encrypted.pdf'; w=PdfWriter(); w.add_blank_page(width=100,height=100); w.encrypt('secret'); w.write(p)
        self.check(p.name,p.read_bytes(),'ENCRYPTED_PDF')
    def test_valid_document(self):
        p=self.root/'valid.md'; p.write_text('Система отвечает за 2 секунды.',encoding='utf-8')
        self.assertEqual(read_document(p),{'P001L0001':'Система отвечает за 2 секунды.'})
    def test_cli_writes_diagnostic(self):
        p=self.root/'bad.md'; p.write_bytes(b'')
        out=self.root/'reports'/'audit.md'
        result=subprocess.run([sys.executable,str(Path(__file__).resolve().parents[1]/'agent.py'),str(p),str(out)],capture_output=True,text=True)
        self.assertEqual(result.returncode,2)
        self.assertNotIn('Traceback',result.stderr)
        self.assertIn('EMPTY_FILE',out.read_text(encoding='utf-8'))
    def test_cli_does_not_overwrite_input(self):
        p=self.root/'same.md'; p.write_text('original',encoding='utf-8')
        result=subprocess.run([sys.executable,str(Path(__file__).resolve().parents[1]/'agent.py'),str(p),str(p)],capture_output=True,text=True)
        self.assertEqual(result.returncode,2)
        self.assertEqual(p.read_text(), 'original')
