import unittest
from agent import report

class ReportLayout(unittest.TestCase):
    def test_executive_findings_precede_registry(self):
        r=dict(mode='deep',requirements=[],defects=[],counts=dict(critical=0,major=0,minor=0),score=100,rejected=0,verdict='Готово к экспертному согласованию',checks=[],global_assessment='Тест',global_defects=[],questions=[],registry_cache_hit=True,base_cache_hit=False)
        md=report(r,'synthetic.md','mock','test-hash')
        self.assertLess(md.index('Приоритет исправлений'),md.index('Реестр требований'))
        self.assertIn('Кеш реестра: да; кеш базового анализа: нет',md)
        self.assertIn('SHA256: test-hash',md)
