import unittest
from agent import audit,evidence_valid
class Tests(unittest.TestCase):
    def test_fast(self):
        lines={'P001L0001':'Система отвечает быстро.'}
        d=dict(ids=['R001'],lines=list(lines),criterion='Проверяемость',severity='major',problem='Нет порога',fix='Указать порог',risk='Задержки',root_cause='latency')
        responses=iter([{'requirements':[dict(summary='Время ответа',lines=list(lines))]},{'checks':[dict(id='R001',assessment='Нет порога')],'defects':[d,d.copy()]}])
        r=audit(lines,'mock',lambda p,m:next(responses),mode='fast'); self.assertEqual(len(r['defects']),1); self.assertEqual(r["score"],93)
    def test_evidence(self):
        self.assertFalse(evidence_valid({'line':'x','quote':'fake'},{'x':'real'}))
    def test_registry_cache(self):
        lines={'P001L0001':'Система отвечает быстро.'}; cache={}; calls=[]
        def ask(p,m):
            calls.append(p)
            if 'Извлеки' in p: return {'requirements':[dict(summary='Время ответа',lines=list(lines))]}
            return {'checks':[dict(id='R001',assessment='OK')],'defects':[]}
        a=audit(lines,'mock',ask,mode='fast',cache=cache)
        b=audit(lines,'mock',ask,mode='fast',cache=cache)
        self.assertEqual(a['requirements'],b['requirements']); self.assertEqual(len(calls),3)
    def test_rules(self):
        from rules import rule_findings,merge_findings
        lines={'a':'| **REST type** | GET |','b':'4. Заменить настройку и вернуть результат.','c':'#### 200. Successful — Created'}
        reqs=[dict(id='R001',evidence=[dict(line=k,quote=v)]) for k,v in lines.items()]
        d=rule_findings(lines,reqs); self.assertEqual(len(d),2); self.assertEqual(d[0]['severity'],'critical'); self.assertEqual(len(merge_findings(d+d)),2)
    def test_deep(self):
        lines={'P001L0001':'Система отвечает быстро.'}
        responses=iter([{'requirements':[dict(summary='Время ответа',lines=list(lines))]},{'checks':[dict(id='R001',assessment='OK')],'defects':[]},{'defects':[]},{'defects':[]}])
        r=audit(lines,'mock',lambda p,m:next(responses),mode='deep'); self.assertEqual(r['score'],100)
