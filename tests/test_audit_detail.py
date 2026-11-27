import unittest
from agent import audit, report
from rules import split_findings

class AuditDetail(unittest.TestCase):
    def test_source_identifiers_and_model_assessment(self):
        lines={'a':'* **Ф-7.** Сервис отвечает в течение 2 секунд.', 'b':'| `result` | string | OK / ERROR | Исход операции | — |'}
        def ask(prompt,model):
            if 'Извлеки' in prompt: return {'requirements':[{'summary':'Время ответа 2 секунды','lines':['a']}]}
            return {'checks':[{'id':'R001','assessment':'Проверяемость: установлен предел 2 секунды.'},{'id':'R002','assessment':'Однозначность: указаны два исхода.'}],'defects':[]}
        result=audit(lines,'mock',ask,mode='fast')
        self.assertEqual(len(result['requirements']),2)
        self.assertEqual(result['requirements'][0]['original_ids'],['Ф-7'])
        self.assertIn('2 секунды',result['checks'][0]['model_assessment'])
        md=report(result,'doc.md','mock','hash')
        self.assertIn('Ф-7 / a',md)
        self.assertIn('Проверяемость: установлен предел 2 секунды.',md)
        self.assertIn('Предварительная индивидуальная оценка LLM',md)
        self.assertEqual(result['score'],100)
    def test_no_false_success_error_for_multiple_success_codes(self):
        d=dict(root_cause='success_error_contract',ids=['R001'],lines=['a','b'],evidence=[dict(line='a',quote='200 или 201 — успешный.'),dict(line='b',quote='#### 200. Successful — Created')],problem='Указаны 201 Created и пример 200 OK.',criterion='Полнота',severity='major',fix='Уточнить',risk='Неясность',review='AI')
        defects,questions=split_findings([d])
        self.assertFalse(defects)
        self.assertEqual(questions[0]['root_cause'],'success_status_clarification')
    def test_actual_error_stays_defect(self):
        d=dict(root_cause='success_error_contract',ids=['R001'],lines=['a','b','c'],evidence=[dict(line='a',quote='200 или 201 — успешный.'),dict(line='b',quote='#### 200 OK'),dict(line='c',quote='{"result":"ERROR"}')],problem='200 и 201 успешны, но 200 содержит ERROR.',criterion='Согласованность',severity='major',fix='Уточнить',risk='Неясность',review='AI')
        defects,questions=split_findings([d])
        self.assertEqual(len(defects),1)
        self.assertFalse(questions)
    def test_missing_model_assessment_not_fabricated(self):
        lines={'a':'Система сохраняет данные.'}
        responses=iter([{'requirements':[{'summary':lines['a'],'lines':['a']}]},{'checks':[{'id':'R001','assessment':'  '}],'defects':[]}])
        result=audit(lines,'mock',lambda p,m:next(responses),mode='fast')
        self.assertIsNone(result['checks'][0]['model_assessment'])
        self.assertIn('не получена',result['checks'][0]['assessment'])

if __name__=='__main__': unittest.main()
