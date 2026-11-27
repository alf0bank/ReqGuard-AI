import unittest
from rules import rule_findings
from agent import audit

def findings(*texts):
    lines={str(i):t for i,t in enumerate(texts)}
    reqs=[dict(id=k,evidence=[dict(line=k,quote=v)]) for k,v in lines.items()]
    return {d['root_cause'] for d in rule_findings(lines,reqs)}

class Regression(unittest.TestCase):
    def test_limit(self):
        self.assertIn('notification_limit_conflict',findings('Максимум один push за месяц.','При изменении порога отправить push независимо от истории.'))
    def test_limit_negative(self):
        self.assertNotIn('notification_limit_conflict',findings('Максимум один push за месяц.','При изменении порога учитывать историю push.'))
    def test_period(self):
        self.assertIn('period_basis_conflict',findings('Месяц определяется по дате совершения покупки.','| Покупка 30 апреля | Провести 1 мая | Майский счётчик вырос |'))
    def test_period_negative(self):
        self.assertNotIn('period_basis_conflict',findings('Месяц определяется по дате совершения покупки.','| Покупка 30 апреля | Провести 1 мая | Апрельский счётчик вырос |'))
    def test_http(self):
        self.assertIn('success_error_contract',findings('200 — успешный.','#### 200 OK','{"result":"ERROR"}'))
    def test_http_negative(self):
        self.assertNotIn('success_error_contract',findings('200 — успешный.','#### 400 Bad Request','{"result":"ERROR"}'))
    def test_missing_checks(self):
        lines={'a':'Требование.'}
        responses=iter([{'requirements':[{'summary':'Требование','lines':['a']}]},{'checks':[],'defects':[]}])
        r=audit(lines,'mock',lambda p,m:next(responses),mode='fast')
        self.assertEqual(r['rejected'],1)
        self.assertIn('не получена',r['checks'][0]['assessment'])
    def test_header_filtered(self):
        lines={'a':'| Исходные условия | Действие | Ожидаемый результат |','b':'Система сохраняет данные.'}
        responses=iter([{'requirements':[{'summary':v,'lines':[k]} for k,v in lines.items()]},{'checks':[{'id':'R001','assessment':'OK'}],'defects':[]}])
        r=audit(lines,'mock',lambda p,m:next(responses),mode='fast')
        self.assertEqual(len(r['requirements']),1)
        self.assertEqual(r['requirements'][0]['source_id'],'b')
    def test_distinct_causes(self):
        from rules import merge_findings
        a=dict(ids=['R001'],lines=['a'],evidence=[dict(line='a',quote='GET')],severity='major',problem='GET сохраняет данные',root_cause='mutation',review='AI')
        b=dict(a,problem='GET описание чтения не совпадает с сохранением',root_cause='description')
        self.assertEqual(len(merge_findings([a,b])),2)
