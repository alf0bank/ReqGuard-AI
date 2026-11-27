"""Conservative, source-grounded HTTP checks; no document-specific answers."""
import re

def rule_findings(lines, reqs):
    out=[]
    def add(refs, key, severity, problem, fix, risk, scenario):
        ids=[r['id'] for r in reqs if any(e['line'] in refs for e in r['evidence'])]
        if not ids: return
        out.append(dict(ids=ids,lines=refs,evidence=[dict(line=x,quote=lines[x]) for x in refs],root_cause=key,criterion=key,severity=severity,problem=problem,fix=fix,risk=risk,scenario=scenario,review='Программная проверка исходных строк; требуется экспертное согласование.'))
    items=list(lines.items())
    for i,(k,t) in enumerate(items):
        if re.search(r'\|\s*(?:\*\*)?(?:REST type|HTTP method|Метод HTTP)(?:\*\*)?\s*\|\s*GET\s*\|',t,re.I):
            for j,u in items[i+1:i+35]:
                if re.search(r'\|.*(?:REST type|HTTP method|Метод HTTP).*\|',u,re.I): break
                if re.search(r'^(?:\d+\.\s*)?(?:Заменить|Сохранить|Удалить|Обновить)\s+(?:настройк|запис|данн|ресурс)',u,re.I):
                    add([k,j],'unsafe_get_method','critical','GET выполняет явно указанную операцию изменения состояния.','Использовать подходящий POST, PUT или PATCH; согласовать контракт и примеры.','Непреднамеренное изменение состояния при повторе или предварительной загрузке.','Клиент выполняет GET, сервер изменяет сохранённое состояние.'); break
        if re.search(r'^#+\s*200\b.*\bCreated\b',t,re.I):
            add([k],'http_status_label','minor','Статус 200 назван Created (название статуса 201).','Указать 200 OK либо согласовать использование 201 Created.','Неоднозначность документации и тестов.','Разработчик сопоставляет числовой код с названием статуса.')
    # Conservative lexical candidates: require explicit conflicting statements.
    for i,(a,t) in enumerate(items):
        if re.search(r'(?:максимум|не более|не больше)\s+(?:один|одно|1)\s+.{0,35}(?:push|уведомлен)',t,re.I) and re.search(r'месяц',t,re.I):
            for b,u in items:
                if a!=b and re.search(r'независимо от истории',u,re.I) and re.search(r'push|уведомлен',u,re.I) and re.search(r'порог|лимит',u,re.I) and not re.search(r'исключени|кроме|за исключением|приоритет|с уч[её]том месячн|если не.*уведомлен',t+' '+u,re.I):
                    add([a,b],'notification_limit_conflict','critical','Месячный лимит уведомлений конфликтует с повторным достижением изменённого порога.','Вариант A: на карту не более одного push за месяц независимо от изменения порога. Вариант B: после изменения порога разрешён новый push; месячный лимит действует на одну настройку. Согласовать вариант с владельцем продукта и обновить тесты.','Разные реализации повторного уведомления.','В одном месяце отправить уведомление, повысить порог и снова достичь его: лимит запрещает второй push, другое правило требует его.')
        if re.search(r'месяц.{0,35}по дате совершения',t,re.I):
            for b,u in items:
                months=[('января','январ'),('февраля','феврал'),('марта','март'),('апреля','апрел'),('мая','май'),('июня','июн'),('июля','июл'),('августа','август'),('сентября','сентябр'),('октября','октябр'),('ноября','ноябр'),('декабря','декабр')]
                parts=u.split('|')
                dates=[next((idx for idx,(m,_) in enumerate(months) if re.search(r'\b\d{1,2}\s+'+m+r'\b',part,re.I)),None) for part in parts[1:3]]
                if a!=b and len(parts)>=5 and len(dates)==2 and None not in dates and dates[0]!=dates[1] and re.search(r'покупк',parts[1],re.I) and re.search(r'провест|проведен',parts[2],re.I) and months[dates[1]][1] in parts[3].lower() and re.search(r'счётчик|счетчик|расход',parts[3],re.I) and not re.search(r'не (?:вырос|увелич|измен|учит)|без изменен|не меня',parts[3],re.I):
                    add([a,b],'period_basis_conflict','critical','Критерий приёмки относит покупку к месяцу проведения, а правило — к месяцу совершения.','Вариант A: учитывать проведённую покупку в месяце её совершения; исправить ожидаемый месяц теста. Вариант B: учитывать месяц проведения; обновить правило и согласовать обработку возвратов. Выбор за владельцем продукта.','Некорректный месячный счётчик.','Дата покупки и дата проведения относятся к разным месяцам: правило увеличивает счётчик месяца покупки, тест — месяца проведения.')
        if re.search(r'^#+\s*200\b',t):
            for b,u in items[i+1:i+12]:
                if re.search(r'^#+|^\*\*\d{3}',u): break
                if re.search(r'"result"\s*:\s*"ERROR"',u):
                    for c,v in items:
                        if re.search(r'200.{0,30}успешн',v,re.I):
                            add([c,a,b],'success_error_contract','major','Документ определяет 200 как успех, но пример 200 содержит ERROR.','Уточнить семантику HTTP и бизнес-результата, согласовать обработку ошибок.','Клиент может принять отклонённую операцию за успешную.','Получить HTTP 200 с result=ERROR и сравнить с правилом успешности.'); break
    return out

# Canonical categories are intentionally narrow. Matching also requires shared
# source evidence, so two endpoints with the same issue remain separate.
TITLES = {
    'unsafe_get_method': 'GET изменяет состояние системы',
    'period_basis_conflict': 'Конфликт расчётного периода',
    'notification_limit_conflict': 'Конфликт ограничения уведомлений',
    'success_error_contract': 'Успешный HTTP-статус против результата ошибки',
    'http_status_label': 'Несоответствие названия HTTP-статуса',
    'success_status_clarification': 'Уточнение условий успешных HTTP-статусов',
    'missing_api_contract': 'Отсутствует контракт операции API',
    'access_status_clarification': 'Уточнение кодов доступа 403 и 404',
    'request_body_clarification': 'Уточнение описания тела запроса',
}
ALIASES = {
    'state_changing_get': 'unsafe_get_method',
    'http_method_state_mutation': 'unsafe_get_method',
    'get_state_mutation': 'unsafe_get_method',
    'unsafe_get': 'unsafe_get_method',
    'incorrect_http_status_mapping': 'success_error_contract',
    'status_code_contradiction': 'access_status_clarification',
    'inconsistent_error_status_codes': 'access_status_clarification',
    'method_state_change_vs_status_conflict': 'access_status_clarification',
    'conflicting_request_body_specs': 'request_body_clarification',
    'conflicting_request_payload_definition': 'request_body_clarification',
}

def _canonical(d):
    raw = str(d.get('root_cause') or '').strip().casefold()
    text = str(d.get('problem','')).casefold()
    source=' '.join(str(e.get('quote','')) for e in d.get('evidence',[])).casefold()
    # A general success list containing 200 and 201 is not contradicted by
    # an example of 200 alone. Do not classify this as a business ERROR.
    if raw in ('success_error_contract','incorrect_http_status_mapping') and re.search(r'\b201\b',text) and re.search(r'\b200\b',text) and re.search(r'\b200\s*(?:или|or|/)\s*201\b',source) and 'error' not in source and 'error' not in text:
        return 'success_status_clarification'
    masking = bool(re.search(r'404.{0,100}(?:как и|так же|скры|сокры|не раскры|mask|conceal)|(?:скры|сокры|не раскры|mask|conceal).{0,100}404',source))
    if masking and re.search(r'\b403\b', text) and re.search(r'\b404\b', text):
        # A broad prohibition and a specific 404 masking exception are not
        # inherently incompatible; ask for the mapping rather than change it.
        return 'access_status_clarification'
    if 'content-type' in text and re.search(r'тел[оа]|body|payload', text) and re.search(r'не используется|отсутств|без тела|нет тела|не отправ|no body|without', text):
        return 'request_body_clarification'
    if raw == 'incorrect_http_status_mapping' and not ('error' in text and '200' in text):
        return 'http_status_label' if 'created' in text else raw
    if raw in ALIASES:
        mapped=ALIASES[raw]
        if mapped=='access_status_clarification' and not masking: return raw
        if mapped=='request_body_clarification' and not ('content-type' in source and re.search(r'тел[оа]|body|payload', source) and re.search(r'не используется|отсутств|без тела|нет тела|no body|without', source)): return raw
        return mapped
    if raw in TITLES: return raw
    if re.search(r'\bget\b', text) and re.search(r'изменен|изменя|модификац|замен|сохран|удален|запис|mutat|state.chang', text) and not re.search(r'отсутствует.*(?:чтени|read)|нет.*(?:чтени|read)', text):
        if re.search(r'наруш|не должен|не предназнач|небезопас|unsafe|violat', text): return 'unsafe_get_method'
    if '200' in text and 'error' in text and re.search(r'успех|успеш|success', text): return 'success_error_contract'
    if '200' in text and 'created' in text and 'error' not in text: return 'http_status_label'
    return raw

def _norm(s):
    return ' '.join(re.findall(r'[\w]+',str(s).casefold()))

def _anchors(d, pattern):
    return {e['line'] for e in d.get('evidence', [])
            if re.search(pattern, e.get('quote', ''), re.I)}


def _same(a,b):
    x,y=set(a['lines']),set(b['lines'])
    if not x & y: return False
    ka,kb=a['root_cause'],b['root_cause']
    if ka and kb and ka!=kb: return False
    if ka==kb and ka in ('unsafe_get_method','http_status_label','success_error_contract'):
        # Anchor at the actual declaration, not at the surrounding context.
        # The same declaration may be cited with different supporting lines.
        pattern={
            'unsafe_get_method': r'\|\s*(?:\*\*)?(?:REST type|HTTP method|Метод HTTP)(?:\*\*)?\s*\|\s*GET\s*\|',
            'http_status_label': r'^#+\s*200\b.*\bCreated\b',
            'success_error_contract': r'"result"\s*:\s*"ERROR"',
        }[ka]
        aa,bb=_anchors(a,pattern),_anchors(b,pattern)
        if aa or bb:
            return bool(aa & bb) if aa and bb else False
        # Without a recognized declaration, identical evidence is safer.
        if ka!='success_error_contract': return x==y
        # Preserve conservative overlap matching for non-JSON error formats.
    if _norm(a['problem'])==_norm(b['problem']): return True
    if not ka or ka!=kb: return False
    if ka not in TITLES: return x==y and set(a['ids'])==set(b['ids'])
    return len(x & y)>=min(2,len(x),len(y)) and (len(x & y)>=2 or x==y)

def merge_findings(defects):
    """Deduplicate evidence-linked findings, retaining traceability.

    Rule-backed findings retain rule severity; uncertain contractual questions
    stay outside the scored defect list via split_findings().
    """
    out=[]
    rank={'critical':0,'major':1,'minor':2}
    for original in defects:
        d=dict(original)
        d['root_cause']=_canonical(d)
        origin='rule' if d.get('review','').startswith('Программная') else 'ai'
        d['origins']=list(d.get('origins') or [origin])
        d['merged_count']=int(d.get('merged_count',1))
        d['title']=TITLES.get(d['root_cause'],d.get('criterion') or 'Замечание к требованиям')
        match=next((i for i,x in enumerate(out) if _same(x,d)),None)
        if match is None: out.append(d); continue
        old=out[match]
        # Prefer a rule's supported finding to a broader model paraphrase.
        best=min((old,d),key=lambda v:('rule' not in v['origins'],rank[v['severity']]))
        ev={e['line']:e for e in old['evidence']+d['evidence']}
        out[match]=dict(best,ids=sorted(set(old['ids']+d['ids'])),lines=sorted(set(old['lines']+d['lines'])),evidence=[ev[k] for k in sorted(ev)],origins=sorted(set(old['origins']+d['origins'])),merged_count=old['merged_count']+d['merged_count'])
    return out

def split_findings(defects):
    scored,questions=[],[]
    for d in merge_findings(defects):
        key=d['root_cause']
        if key=='access_status_clarification':
            d.update(problem='В контракте упомянуты 403 и 404 для сценариев ограничения доступа. Возврат 404 для сокрытия существования ресурса допустим; следует уточнить, в каких случаях используется каждый код.',fix='Зафиксировать условия возврата каждого статуса и соответствующие схемы ответов. Сохранить согласованную политику сокрытия ресурса.',risk='Неоднозначная обработка ошибок клиентом при неполной документации.',scenario='Сравнить ответ для чужого ресурса, отсутствующего ресурса и остальных случаев отказа в доступе.')
        elif key=='request_body_clarification':
            d.update(problem='Указан Content-Type при отсутствии тела запроса. Это само по себе не нарушение HTTP.',fix='Уточнить, требуется ли заголовок при пустом теле; привести описание и пример запроса к одному контракту.',risk='Возможная путаница при интеграции.',scenario='Выполнить запрос без тела и проверить документированные требования к заголовкам.')
        elif key=='success_status_clarification':
            d.update(problem='Перечислены успешные статусы 200 и 201, но пример одного из них сам по себе не доказывает противоречие. Следует уточнить, в каких условиях возвращается каждый статус.',fix='Определить условия создания и обновления ресурса и соответствующие коды ответа; согласовать примеры.',risk='Неоднозначная обработка успешного ответа клиентом.',scenario='Сравнить ответы при создании и обновлении ресурса.')
        if key in ('access_status_clarification','request_body_clarification','success_status_clarification') or d.get('kind') in ('question','recommendation'):
            d['kind']='question'; d['question_id']=f'Q{len(questions)+1:03d}'; questions.append(d)
        else:
            d['kind']='defect'; scored.append(d)
    return scored,questions
