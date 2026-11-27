"""ReqGuard web workspace. Rose Edition with input diagnostics."""
import base64
import hashlib
import hmac
import json
import os
import tempfile
from pathlib import Path

import altair as alt
import pandas as pd
import streamlit as st
from dotenv import load_dotenv
from agent import VERSION, run, report, DocumentError, diagnostic, diagnostic_report

ROOT = Path(__file__).resolve().parent
load_dotenv(ROOT / '.env', override=False)
st.set_page_config(page_title='ReqGuard AI | Quality workspace', page_icon=str(ROOT / 'assets' / 'favicon.png'), layout='wide')
# Root-level Streamlit secrets are also exported as environment variables.
def setting(name, default=''):
    value = os.getenv(name)
    if value:
        return value
    try:
        return str(st.secrets.get(name, default))
    except (FileNotFoundError, KeyError):
        return default

model = setting('GEMINI_MODEL', 'gemini-3.5-flash-lite')
api_key = setting('GEMINI_API_KEY')
if api_key:
    os.environ['GEMINI_API_KEY'] = api_key  # server configuration only, never a visitor input
access_code = setting('AUDIT_ACCESS_CODE')

# Local brand assets, no external fonts, scripts or tracking.
mark_data = base64.b64encode((ROOT / 'assets' / 'favicon.png').read_bytes()).decode('ascii')
mark_html = '<div class="rg-mark" aria-hidden="true"><img alt="" src="data:image/png;base64,' + mark_data + '"></div>'
css = (ROOT / 'assets' / 'theme.css').read_text(encoding='utf-8')
st.markdown('<style>' + css + '</style>', unsafe_allow_html=True)

with st.sidebar:
    st.markdown('<div class="rg-brandrow">' + mark_html + '<div><div class="rg-brand">ReqGuard<span> AI</span></div><div class="rg-sub">REQUIREMENTS INTELLIGENCE</div></div></div>', unsafe_allow_html=True)
    st.caption('Contest edition · Engine '+VERSION)
    if api_key:
        st.success('Gemini настроен на сервере')
    else:
        st.warning('Gemini не настроен')
    st.caption('Модель: '+model)
    st.divider()
    st.markdown('**Рабочий процесс**')
    st.markdown('01 · Извлечение требований\n\n02 · Аудит и контрпримеры\n\n03 · Проверка API и правил\n\n04 · Рецензия и Quality Gate')
    st.divider()
    st.caption('AI + программные эвристики. Индекс качества не является сертификацией, а выводы требуют экспертной проверки.')
    if st.button('Очистить историю сессии', use_container_width=True):
        for key in ('history','registry_cache','input_diagnostic'):
            st.session_state.pop(key, None)
        st.rerun()

st.markdown('<div class="rg-hero">' + mark_html + '''<div class="rg-kicker"><span class="rg-dot"></span> REQUIREMENTS INTELLIGENCE / AUDIT WORKSPACE</div><h1>Контроль качества<br> <span>требований</span></h1><p>От требований к уверенным решениям. Выявляйте противоречия, проверяйте доказательства и оценивайте риски до начала разработки.</p></div>
<div class="rg-flow"><div class="rg-step"><small>01 / INPUT <i>↳</i></small><b>Документ</b><span>PDF · DOCX · MD · TXT</span></div><div class="rg-step"><small>02 / ANALYSIS <i>✳</i></small><b>AI + Rules</b><span>Бизнес-логика и API</span></div><div class="rg-step"><small>03 / EVIDENCE <i>≋</i></small><b>Доказательства</b><span>Цитаты и связи</span></div><div class="rg-step"><small>04 / DECISION <i>✓</i></small><b>Quality Gate</b><span>Приоритеты исправлений</span></div></div>''', unsafe_allow_html=True)

st.subheader('01 · Новый аудит')
left, right = st.columns([1.65,1], gap='large')
with left:
    f = st.file_uploader('Загрузите техническое задание', type=['pdf','md','docx','txt'], help='До 10 МБ и 120 000 извлечённых символов. PDF должен содержать текстовый слой.')
    consent = st.checkbox('Документ разрешено передавать в Gemini API', help='Не загружайте секреты, персональные данные и внутренние документы без разрешения.')
with right:
    mode = st.radio('Глубина проверки', ['Быстрый','Глубокий'], index=1, horizontal=True)
    st.caption('Глубокий режим: специализированные проверки бизнес-логики и API, рецензия выводов.')
    supplied = st.text_input('Код доступа к запуску', type='password') if access_code else ''
    allowed = not access_code or hmac.compare_digest(supplied.encode(), access_code.encode())
    if not api_key: st.info('Для живого аудита настройте ключ Gemini на сервере.')
    if access_code and not allowed: st.caption('Для запуска требуется код организатора демонстрации.')
    clicked = st.button('Запустить аудит', type='primary', use_container_width=True, disabled=not (f is not None and consent and api_key and allowed))

if clicked:
    st.session_state.pop('input_diagnostic',None)
    raw = b''
    bar = st.progress(0, text='Подготовка документа')
    try:
        raw = f.getvalue()
        if len(raw)>10*1024*1024: raise DocumentError('FILE_TOO_LARGE','Документ превышает 10 МБ.','Разделите документ на части.')
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)/('input'+Path(f.name).suffix.lower())
            p.write_bytes(raw)
            r = run(p, model, lambda n,label: bar.progress(n,text=label), mode='fast' if mode=='Быстрый' else 'deep', cache=st.session_state.setdefault('registry_cache',{}))
        digest = hashlib.sha256(raw).hexdigest()
        item = dict(result=r,name=Path(f.name).name,digest=digest,model=model,md=report(r,Path(f.name).name,model,digest))
        history = st.session_state.setdefault('history',[])
        history.append(item)
        del history[:-5]
        # Keep only a bounded number of cached records in the visitor's session.
        cache=st.session_state['registry_cache']
        while len(cache)>12: cache.pop(next(iter(cache)))
        st.success('Аудит завершён. Отчёт автоматически сформирован.')
    except DocumentError as exc:
        st.session_state['input_diagnostic']=diagnostic(exc,f.name,model,hashlib.sha256(raw).hexdigest(), 'fast' if mode=='Быстрый' else 'deep')
    except (ValueError, RuntimeError) as exc:
        # Error strings may contain provider output; redact the server secret.
        msg = str(exc).replace(api_key,'[секрет скрыт]') if api_key else str(exc)
        st.error('Аудит не завершён: '+msg[:500])
    except Exception:
        st.error('Аудит не завершён. Проверьте формат документа, доступность Gemini и повторите запуск.')
    finally:
        bar.empty()

d = st.session_state.get('input_diagnostic')
if d and f is not None and d['document']==Path(f.name).name and d['sha256']==hashlib.sha256(f.getvalue()).hexdigest():
    st.error('Аудит не выполнен: '+d['message'])
    st.info(d['action']+' Индекс качества не рассчитан; запросов к Gemini: 0.')
    dx,dy=st.columns(2)
    dx.download_button('Скачать диагностику · Markdown',diagnostic_report(d),'reqguard-diagnostic.md','text/markdown',use_container_width=True)
    dy.download_button('Скачать диагностику · JSON',json.dumps(d,ensure_ascii=False,indent=2),'reqguard-diagnostic.json','application/json',use_container_width=True)
    st.stop()

h = st.session_state.get('history',[])
if not h:
    st.divider()
    st.subheader('02 · Результат проверки')
    st.markdown('<div class="rg-empty"><b>Ожидаем первый аудит</b>Загрузите ТЗ, выберите режим и запустите анализ. Здесь появятся вердикт, риски, реестр требований, карта связей и экспорт отчёта.</div>', unsafe_allow_html=True)
else:
    item=h[-1]; r=item['result']
    st.divider(); st.subheader('02 · Результат проверки')
    if f is not None and hashlib.sha256(f.getvalue()).hexdigest()!=item['digest']:
        st.warning('Показан предыдущий аудит. Для нового файла запустите проверку.')
    st.caption(f"{item['name']} · {r['mode'].upper()} · {r['elapsed_seconds']} с · {r.get('ai_calls',0)} AI-запросов (логических) · SHA256 {item['digest'][:12]}…")
    if r.get('base_cache_hit'): st.caption('Базовый анализ повторно использован из кеша текущей сессии.')
    a,b,c,d=st.columns(4)
    a.metric('Индекс качества ТЗ',f"{r['score']}/100")
    b.metric('Требования',len(r['requirements']))
    c.metric('Уникальные дефекты',len(r['defects']))
    d.metric('Критические',r['counts']['critical'])
    critical, major = r['counts']['critical'], r['counts']['major']
    if critical or major:
        gate_color, gate_title = '#f09b9d', 'Вердикт по ТЗ: не рекомендуется передавать в разработку'
    elif r['verdict']=='Готово к экспертному согласованию':
        gate_color, gate_title = '#8bd5ac', 'Вердикт по ТЗ: готово к экспертному согласованию'
    else:
        gate_color, gate_title = '#efc17c', 'Вердикт по ТЗ: требуется перепроверка'
    st.markdown(f'<div class="rg-gate" style="--gate:{gate_color}"><small>QUALITY GATE / ОЦЕНКА ДОКУМЕНТА</small><b>{gate_title}</b><p>Критические дефекты: {int(critical)} · Существенные: {int(major)}. Оценивается загруженное ТЗ, а не готовность ReqGuard AI.</p></div>', unsafe_allow_html=True)
    st.caption(f"Объединено повторов: {r.get('merged_duplicates',0)} · Отклонено выводов: {r['rejected']} · На согласование: {len(r.get('questions',[]))}. Индекс — эвристика, не точность AI.")
    dl1, dl2=st.columns(2)
    dl1.download_button('Скачать отчёт · Markdown',item['md'],'reqguard-report.md','text/markdown',use_container_width=True)
    dl2.download_button('Скачать данные · JSON',json.dumps(dict(r,document=item['name'],sha256=item['digest'],model=item['model']),ensure_ascii=False,indent=2),'reqguard-audit.json','application/json',use_container_width=True)
    tabs=st.tabs(['Риски и дефекты','Реестр','Карта связей','На согласование','Сравнение','Отчёт'])
    with tabs[0]:
        severity_names={'critical':'Критические','major':'Существенные','minor':'Малые'}
        col1,col2=st.columns([1,1.5],gap='large')
        with col1:
            st.markdown('**Профиль рисков**')
            data=pd.DataFrame({'severity':list(severity_names.values()),'count':[r['counts'][k] for k in severity_names]})
            if sum(data['count']):
                ring=alt.Chart(data).mark_arc(innerRadius=64,outerRadius=92,stroke='#242027',strokeWidth=3,cornerRadius=4).encode(theta='count:Q',color=alt.Color('severity:N',scale=alt.Scale(domain=list(data['severity']),range=['#e27e86','#e5b36c','#aaa0b5']),legend=alt.Legend(title=None,orient='bottom',labelColor='#bbaab6')),tooltip=[alt.Tooltip('severity:N',title='Уровень'),alt.Tooltip('count:Q',title='Дефекты')])
                total=alt.Chart(pd.DataFrame({'total':[int(sum(data['count']))]})).mark_text(fontSize=34,fontWeight='bold',color='#f1e7ed',dy=-8).encode(text='total:Q')
                label=alt.Chart(pd.DataFrame({'label':['дефектов']})).mark_text(fontSize=12,color='#bbaab6',dy=18).encode(text='label:N')
                chart=(ring+total+label).properties(height=245).configure_view(stroke=None).configure(background='transparent')
                st.altair_chart(chart,use_container_width=True)
            else: st.info('В выполненных проверках дефекты не обнаружены.')
        with col2:
            st.markdown('**Приоритет исправлений**')
            st.dataframe([{'ID':x['defect_id'],'Уровень':severity_names[x['severity']],'Дефект':x['title']} for x in r['defects']],hide_index=True,use_container_width=True)
        selected=st.multiselect('Фильтр критичности',list(severity_names),default=list(severity_names),format_func=lambda k:severity_names[k])
        for defect in r['defects']:
            if defect['severity'] not in selected: continue
            icon={'critical':'🔴','major':'🟠','minor':'⚪'}[defect['severity']]
            with st.expander(f"{icon} {defect['defect_id']} · {defect['title']} · {', '.join(defect['ids'])}",expanded=defect['defect_id']=='D001'):
                st.write(defect['problem'])
                x,y=st.columns(2)
                with x:
                    st.markdown('**Бизнес-риск**'); st.write(defect['risk'])
                with y:
                    st.markdown('**Рекомендация**'); st.write(defect['fix'])
                st.markdown('**Сценарий воспроизведения**'); st.write(defect.get('scenario') or 'Не указан')
                st.caption('Источник: '+', '.join({'rule':'программное правило','ai':'AI'}.get(x,x) for x in defect.get('origins',[])))
                for e in defect['evidence']: st.code(e['line']+': '+e['quote'],language=None)
                st.caption('Верификация: '+defect['review'])
        with st.expander('Отклонённые выводы рецензии'): st.write(r['review_notes'] or 'Нет подробностей.')
    with tabs[1]:
        search=st.text_input('Поиск по требованиям, ID и источнику').casefold()
        rows=[{'ID':q['id'],'Требование':q['summary'],'Источник':', '.join(e['line'] for e in q['evidence'])} for q in r['requirements'] if search in (q['id']+' '+q['summary']+' '+q.get('source_id','')).casefold()]
        st.caption(f'Показано {len(rows)} из {len(r["requirements"])}')
        st.dataframe(rows,use_container_width=True,hide_index=True)
    with tabs[2]:
        st.caption('Связи между дефектами и требованиями по ID. Красные узлы — критические, жёлтые — существенные, серые — малые.')
        nodes=[]; edges=[]
        for x in r['defects']:
            did=json.dumps(x['defect_id']); color={'critical':'#a53c40','major':'#946014','minor':'#696674'}[x['severity']]
            nodes.append(f'{did} [shape=box,fillcolor="{color}",fontcolor="white"];')
            for rid in x['ids']: edges.append(f'{did} -- {json.dumps(rid)};')
        if edges: st.graphviz_chart('graph G { graph [bgcolor="#171419",rankdir=LR]; node [style=filled,fillcolor="#382c37",fontcolor="#f1e7ed",color="#a47e95"]; edge [color="#b296a6"]; '+' '.join(nodes+edges)+'}')
        else: st.info('Связи не обнаружены в принятых выводах.')
        st.markdown('**Легенда дефектов**')
        for x in r['defects']: st.write(x['defect_id']+' — '+x['title'])
    with tabs[3]:
        st.caption('Вопросы не считаются доказанными дефектами и не снижают индекс.')
        if not r.get('questions'): st.info('Вопросов в этом прогоне нет.')
        for q in r.get('questions',[]):
            with st.expander(q['question_id']+' · '+q['title']):
                st.write(q['problem']); st.write(q['fix']); st.caption(q['review'])
                for e in q['evidence']: st.code(e['line']+': '+e['quote'],language=None)
    with tabs[4]:
        if len(h)<2: st.info('Запустите второй аудит для сравнения. Используйте тот же режим для новой версии ТЗ.')
        else:
            idx=st.selectbox('Базовый аудит',range(len(h)-1),format_func=lambda i:f"{i+1}: {h[i]['name']} · {h[i]['result']['mode']}")
            old=h[idx]['result']
            if old.get('mode')!=r.get('mode'): st.warning('Разные режимы: разница не доказывает изменение качества ТЗ.')
            if h[idx]['digest']==item['digest']: st.info('Один документ: сравниваются прогоны, а не исправления.')
            x,y=st.columns(2); x.metric('Индекс',r['score'],r['score']-old['score']); y.metric('Дефекты',len(r['defects']),len(r['defects'])-len(old['defects']),delta_color='inverse')
            st.caption('Результаты AI могут различаться даже на одинаковых документах.')
    with tabs[5]:
        st.caption('Отчёт создан агентом автоматически. Исходные цитаты и хеш документа включены.')
        st.markdown(item['md'])

st.divider()
with st.expander('03 · Симуляция бизнес-сценария (иллюстрация)'):
    st.caption('Учебный пример повторного push, не результат нового AI-аудита.')
    x,y=st.columns(2)
    with x: threshold=st.number_input('Новый порог, ₸',min_value=50001,max_value=1000000,value=80000,step=1000)
    with y: purchase=st.number_input('Следующая покупка, ₸',min_value=0,max_value=1000000,value=30000,step=1000)
    st.write(f'Расходы после покупки: {50000+purchase:,} ₸. Ранее отправлен 1 push.')
    if 50000+purchase>=threshold:
        x,y=st.columns(2); x.metric('Месячный лимит', '1 push'); y.metric('Сброс после смены порога','2 push'); st.warning('Одинаковый вход — разные ожидаемые результаты. Нужен выбор владельца продукта.')
    else: st.info('Новый порог ещё не достигнут.')
st.caption('ReqGuard AI · конкурсный MVP · проверяемость выводов важнее количества замечаний.')
