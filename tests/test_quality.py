import json
import unittest
from rules import split_findings, rule_findings
from agent import audit, report

def finding(key, refs, problem, quotes=None, severity='major', rule=False, ids=None, **extra):
    return dict(root_cause=key, ids=ids or ['R001'], lines=refs, evidence=[dict(line=k,quote=v) for k,v in zip(refs,quotes or refs)], problem=problem, criterion='Корректность', severity=severity, fix='Уточнить контракт',risk='Риск интеграции',scenario='Проверка',review='Программная проверка' if rule else 'AI',**extra)

class QualityTests(unittest.TestCase):
    def test_merge_ai_and_rule(self):
        a=finding('unsafe_get_method',['a','b'],'GET изменяет состояние',severity='critical',rule=True)
        b=finding('state_changing_get',['a','b'],'GET сохраняет запись')
        d,q=split_findings([a,b]); self.assertEqual(len(d),1); self.assertEqual(len(q),0)
        self.assertEqual(d[0]['severity'],'critical');self.assertEqual(set(d[0]['origins']),{'ai','rule'});self.assertEqual(d[0]['merged_count'],2)
    def test_single_get_anchor_merges_with_rule(self):
        method='| **REST type** | GET |'
        a=finding('unsafe_get_method',['a','b'],'GET выполняет изменение',quotes=[method,'Заменить настройку.'],severity='critical',rule=True,ids=['R016','R022'])
        b=finding('state_changing_get',['a'],'GET сохраняет настройки',quotes=[method],severity='critical',ids=['R016'])
        for inputs in ([a,b],[b,a]):
            d,q=split_findings(inputs)
            self.assertEqual(len(d),1);self.assertFalse(q)
            self.assertEqual(d[0]['ids'],['R016','R022'])
            self.assertEqual(d[0]['lines'],['a','b'])
            self.assertEqual(d[0]['severity'],'critical')
            self.assertEqual(set(d[0]['origins']),{'ai','rule'})
            self.assertEqual(d[0]['merged_count'],2)
    def test_single_mutation_anchor_does_not_merge_distinct_get(self):
        method='| **REST type** | GET |'
        a=finding('unsafe_get_method',['a','b'],'GET меняет настройки',quotes=[method,'Заменить настройку.'],rule=True)
        b=finding('unsafe_get_method',['c','b'],'GET меняет ресурс',quotes=[method,'Заменить настройку.'])
        self.assertEqual(len(split_findings([a,b])[0]),2)
        c=finding('unsafe_get_method',['b'],'Небезопасная запись',quotes=['Заменить настройку.'])
        self.assertEqual(len(split_findings([a,c])[0]),2)
    def test_single_get_anchor_keeps_other_endpoint(self):
        method='| **REST type** | GET |'
        a=finding('unsafe_get_method',['a','b'],'GET выполняет изменение',quotes=[method,'Заменить настройку.'],rule=True)
        b=finding('unsafe_get_method',['c'],'GET сохраняет настройки',quotes=[method])
        self.assertEqual(len(split_findings([a,b])[0]),2)
    def test_two_endpoints_separate(self):
        a=finding('unsafe_get_method',['a','b'],'GET изменяет состояние',rule=True)
        b=finding('state_changing_get',['c','d'],'GET изменяет состояние')
        self.assertEqual(len(split_findings([a,b])[0]),2)
    def test_status_label_and_business_error_separate(self):
        a=finding('success_error_contract',['a','b','c'],'200 успех, ERROR',rule=True)
        b=finding('http_status_label',['b'],'200 назван Created',rule=True)
        c=finding('incorrect_http_status_mapping',['a','b'],'200 успешный содержит ERROR и Created')
        self.assertEqual(len(split_findings([a,b,c])[0]),2)
    def test_error_example_anchor_merges_different_context(self):
        example='{"result":"ERROR","message":"Invalid amount"}'
        a=finding('success_error_contract',['a','b','e'],'200 успех, ERROR',quotes=['200 или 201 — успешный','#### 200. Successful — Created',example],rule=True,ids=['R001','R002'])
        b=finding('success_error_contract',['c','e'],'200 возвращает ERROR',quotes=['200 — успешный ответ',example],ids=['R003','R002'])
        for inputs in ([a,b],[b,a]):
            d,q=split_findings(inputs)
            self.assertEqual(len(d),1)
            self.assertEqual(d[0]['lines'],['a','b','c','e'])
            self.assertEqual(set(d[0]['origins']),{'rule','ai'})
            self.assertEqual(d[0]['merged_count'],2)
    def test_distinct_error_examples_not_merged(self):
        example='{"result":"ERROR"}'
        a=finding('success_error_contract',['a','b','e'],'200 успех, ERROR',quotes=['200 успешный','Общее описание',example],rule=True)
        b=finding('success_error_contract',['a','b','f'],'200 успех, ERROR',quotes=['200 успешный','Общее описание',example])
        self.assertEqual(len(split_findings([a,b])[0]),2)
    def test_error_example_not_merged_with_status_label(self):
        a=finding('success_error_contract',['a','b'],'200 успех, ERROR',quotes=['#### 200. Successful — Created','{"result":"ERROR"}'],rule=True)
        b=finding('http_status_label',['a'],'200 назван Created',quotes=['#### 200. Successful — Created'],severity='minor',rule=True)
        self.assertEqual(len(split_findings([a,b])[0]),2)
    def test_get_two_different_supporting_lines(self):
        method='| **REST type** | GET |'
        a=finding('unsafe_get_method',['a','b'],'GET изменяет состояние',quotes=[method,'Заменить настройку.'],severity='critical',rule=True)
        b=finding('state_changing_get',['a','c'],'GET сохраняет настройки',quotes=[method,'| Request URL | /settings/save |'])
        for inputs in ([a,b],[b,a]):
            d,q=split_findings(inputs)
            self.assertEqual(len(d),1)
            self.assertEqual(d[0]['severity'],'critical')
            self.assertEqual(d[0]['lines'],['a','b','c'])
            self.assertEqual(set(d[0]['origins']),{'rule','ai'})
    def test_status_label_with_context(self):
        heading='#### 200. Successful — Created'
        a=finding('http_status_label',['a','b'],'200 назван Created',quotes=['200 — успешный',heading])
        b=finding('http_status_label',['b'],'Статус 200 назван Created',quotes=[heading],severity='minor',rule=True)
        for inputs in ([a,b],[b,a]):
            d,q=split_findings(inputs)
            self.assertEqual(len(d),1)
            self.assertEqual(d[0]['severity'],'minor')
            self.assertEqual(d[0]['lines'],['a','b'])
    def test_distinct_status_headings_with_shared_context(self):
        heading='#### 200. Successful — Created'
        a=finding('http_status_label',['a','b'],'200 назван Created',quotes=['Общие статусы',heading])
        b=finding('http_status_label',['a','c'],'200 назван Created',quotes=['Общие статусы',heading])
        self.assertEqual(len(split_findings([a,b])[0]),2)
    def test_distinct_get_with_same_problem_and_shared_mutation(self):
        method='| **REST type** | GET |'
        a=finding('unsafe_get_method',['a','b'],'GET меняет данные',quotes=[method,'Обновить данные.'])
        b=finding('unsafe_get_method',['c','b'],'GET меняет данные',quotes=[method,'Обновить данные.'])
        self.assertEqual(len(split_findings([a,b])[0]),2)
    def test_access_masking_question(self):
        a=finding('status_code_contradiction',['a','b'],'403 и 404 конфликтуют',['403 доступ запрещён','Для чужого ресурса возвращается 404, как и для отсутствующего'])
        d,q=split_findings([a]);self.assertFalse(d);self.assertEqual(len(q),1)
        self.assertIn('допустим',q[0]['problem'])
    def test_explicit_status_conflict_not_hidden(self):
        a=finding('status_code_contradiction',['a','b'],'403 и 404 конфликтуют',['Для заблокированной записи всегда 403','Для заблокированной записи всегда 404'])
        self.assertEqual(len(split_findings([a])[0]),1)
    def test_content_type_question(self):
        a=finding('conflicting_request_body_specs',['a','b'],'Content-Type и тело не используется',['Content-Type: application/json','Тело не используется'])
        self.assertEqual(len(split_findings([a])[1]),1)
    def test_recommendation_not_scored(self):
        a=finding('formatting',['a'],'Переименовать поле',kind='recommendation')
        self.assertEqual(len(split_findings([a])[1]),1)
    def test_explicit_notification_exception(self):
        lines={'a':'Максимум один push за месяц, кроме изменения порога.','b':'При изменении порога отправить push независимо от истории.'}
        reqs=[dict(id=k,evidence=[dict(line=k,quote=v)]) for k,v in lines.items()]
        self.assertFalse(rule_findings(lines,reqs))
    def test_nonincrementing_month(self):
        lines={'a':'Месяц определяется по дате совершения покупки.','b':'| Покупка 31 января | Провести 1 февраля | Февральский счётчик не вырос |'}
        reqs=[dict(id=k,evidence=[dict(line=k,quote=v)]) for k,v in lines.items()]
        self.assertFalse(rule_findings(lines,reqs))
    def test_deep_reuses_fast_base_and_generates_report(self):
        lines={'a':'Система возвращает ответ за 2 секунды.'};cache={};calls=[]
        def ask(p,m):
            calls.append(p)
            if 'Извлеки' in p:return {'requirements':[dict(summary=lines['a'],lines=['a'])]}
            if 'Проверь каждое' in p:return {'checks':[dict(id='R001',assessment='OK')],'defects':[]}
            return {'defects':[]}
        fast=audit(lines,'mock',ask,mode='fast',cache=cache)
        deep=audit(lines,'mock',ask,mode='deep',cache=cache)
        self.assertEqual(fast['requirements'],deep['requirements']);self.assertTrue(deep['base_cache_hit']);self.assertEqual(len(calls),4);self.assertEqual(deep['ai_calls'],2)
        md=report(deep,'synthetic.md','mock','hash');self.assertIn(__import__('agent').VERSION,md);self.assertIn('Вопросы для согласования',md);self.assertEqual(deep['score'],100)
    def test_questions_excluded_from_score(self):
        lines={'a':'Content-Type: application/json','b':'Тело не используется'}
        def ask(p,m):
            if 'Извлеки' in p:return {'requirements':[dict(summary=v,lines=[k]) for k,v in lines.items()]}
            return {'checks':[dict(id='R001',assessment='OK'),dict(id='R002',assessment='OK')], 'defects':[dict(ids=['R001','R002'],lines=['a','b'],criterion='Однозначность',severity='major',problem='Content-Type и тело не используется',fix='Уточнить',risk='Интеграция',root_cause='conflicting_request_body_specs')]}
        r=audit(lines,'mock',ask,mode='fast');self.assertEqual(r['score'],100);self.assertFalse(r['defects']);self.assertEqual(len(r['questions']),1);self.assertIn('Q001',report(r,'x','mock','hash'))

if __name__=='__main__': unittest.main()
