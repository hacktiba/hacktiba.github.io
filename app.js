/* Hacktiba Labs — interface de consultas documentais.
 * Dados externos são renderizados como texto; nenhum HTML remoto é executado.
 * O Gateway continua responsável pela autorização, validação e consultas reais.
 */
(() => {
  'use strict';
  const $ = id => document.getElementById(id);
  const config = window.HACKTIBA_CONFIG || {};
  const API = 'https://hacktiba-gateway-private.hacktiba.workers.dev';
  // Apenas evita o uso acidental da interface em outro domínio.
  // Não é um controle de autorização: o Worker deve validar cada requisição.
  const SITE_ORIGIN = 'https://hacktiba.github.io';
  const officialOrigin = window.location.origin === SITE_ORIGIN;
  const siteKey = typeof config.turnstileSiteKey === 'string' ? config.turnstileSiteKey : '';
  const configured = officialOrigin && typeof config.apiBase === 'string' && config.apiBase.replace(/\/+$/, '') === API && /^[A-Za-z0-9_-]{8,100}$/.test(siteKey) && !siteKey.includes('CONFIGURAR');
  const limits = Object.freeze({ context: 64, cve: 64, malware: 90, ioc: 250, feed: 64 }); // limites atuais; revisar junto com Worker
  const ecosystems = new Set(['npm', 'PyPI', 'Packagist']);
  const kinds = new Set(['auto', 'hash', 'ip', 'domain', 'url', 'artifact']);
  const modes = new Set(['feed', 'context', 'cve', 'malware', 'ioc']);
  const paths = new Set(['search', 'plugin', 'cve', 'malware', 'ioc', 'feed']);
  const sources = new Set(['blog.sucuri.net', 'threatfox.abuse.ch', 'urlhaus.abuse.ch']);
  const severities = new Set(['critical', 'high', 'medium', 'low', 'none', 'unknown']);
  const malId = /^MAL-\d{4}-\d+$/i;
  let session = '', widgetId = null, acquiring = false, authEpoch = 0, widgetTimer = null;
  let revision = 0, selected = null, timer = null, controller = null, busy = false, feedBusy = false;
  const mode = () => { const m = document.querySelector('input[name="mode"]:checked')?.value; return modes.has(m) ? m : 'feed'; };
  const text = v => typeof v === 'string' ? v : typeof v === 'number' && Number.isFinite(v) ? String(v) : '';
  const record = v => v !== null && typeof v === 'object' && !Array.isArray(v);
  const present = v => text(v) !== '';
  function node(tag, cls = '', value = '') {
    const el = document.createElement(tag);
    if (cls) el.className = cls;
    el.textContent = text(value);
    return el;
  }
  function field(parent, label, value, cls = '') {
    if (!present(value)) return;
    const p = node('p', cls);
    if (label) p.append(node('b', '', label + ': '));
    p.append(document.createTextNode(text(value)));
    parent.append(p);
  }
  function list(v) { return Array.isArray(v) ? v.map(text).filter(Boolean).join(', ') : ''; }
  function records(v) { return Array.isArray(v) && v.every(record); }
  function responseObject(v) { if (!record(v) || v.error || v.success === false || v.ok === false) throw new Error('Resposta de consulta inválida ou fonte indisponível.'); return v; }
  function items(data) { if (!records(data.items)) throw new Error('Resposta inválida: lista de resultados ausente ou incorreta.'); return data.items; }
  function message(value, kind = 'warn') {
    $('message').className = kind === 'error' ? 'status error' : 'status warn';
    $('message').textContent = text(value);
    $('message').hidden = false;
  }
  function clearMessage() { $('message').hidden = true; $('message').textContent = ''; }
  function hideResults() { $('results').hidden = true; $('findings').replaceChildren(); $('summary').replaceChildren(); $('summary').hidden = true; }
  // Bearer token opaco: não interpretar seu conteúdo nem expor em logs.
  function validSession(value) { return typeof value === 'string' && value.length > 0 && value.length <= 8192 && /^[A-Za-z0-9._~+/-]+=*$/.test(value) && !/\s/.test(value); }
  function validChallenge(value) { return typeof value === 'string' && value.length > 0 && value.length <= 2048 && !/[^!-~]/.test(value); }
  function validInput(value, max) { return value.length > 0 && value.length <= max && !/[\u0000-\u001f\u007f]/.test(value); }
  function validPlugin(p) { return record(p) && typeof p.slug === 'string' && /^[a-z0-9][a-z0-9_-]{0,199}$/i.test(p.slug) && typeof p.name === 'string' && p.name.trim() !== ''; }
  function invalidate() {
    ++revision; clearTimeout(timer); timer = null;
    controller?.abort(); controller = null; busy = false; feedBusy = false;
  }
  function begin() { invalidate(); controller = new AbortController(); return { stamp: revision, signal: controller.signal }; }
  function current(job) { return job.stamp === revision && !job.signal.aborted; }
  function canAnalyze() {
    const m = mode(), q = $('plugin').value.trim();
    if (!configured || !session || busy) return false;
    if (m === 'cve') return !!selected && !$('version').disabled && !!$('version').value;
    if (m === 'ioc') return validInput(q, limits.ioc) && kinds.has($('iocKind').value);
    if (m === 'malware') {
      const ver = $('malVersion').value.trim();
      return validInput(q, limits.malware) && (!ver || validInput(ver, 35)) && (malId.test(q) || ecosystems.has($('ecosystem').value));
    }
    return false;
  }
  function update() {
    const m = mode(), mal = m === 'malware', ioc = m === 'ioc', catalog = m === 'context' || m === 'cve';
    document.body.classList.toggle('feed-mode', m === 'feed');
    $('globalFeed').hidden = m !== 'feed';
    $('malwareExtra').hidden = !mal; $('iocExtra').hidden = !ioc;
    $('stepTitle').textContent = m === 'context' ? 'Conhecer um plugin' : ioc ? 'Pesquisar indicador' : mal ? 'Pesquisar malware' : 'Pesquisar plugin e versão';
    $('pluginLabel').textContent = ioc ? 'Hash, IP, domínio, URL ou artefato' : mal ? 'Nome exato do pacote ou identificador MAL' : 'Buscar plugin no catálogo';
    $('plugin').placeholder = ioc ? 'Informe o indicador' : mal ? 'Nome do pacote ou identificador MAL' : 'Nome ou slug do plugin';
    // Não truncar silenciosamente: validar antes de enviar, informando o limite.
    $('lookupStatus').hidden = !catalog;
    $('selection').hidden = !catalog || !selected;
    $('pluginOverview').hidden = m !== 'context' || !selected;
    $('versionWrap').hidden = m !== 'cve' || !selected;
    $('clearQuery').hidden = !$('plugin').value;
    $('analyze').hidden = m === 'context' || m === 'feed';
    $('analyze').textContent = busy ? 'Pesquisando...' : ioc ? 'Pesquisar IOC' : mal ? 'Pesquisar malware' : 'Pesquisar vulnerabilidades';
    $('plugin').disabled = !session;
    $('refreshFeed').disabled = !session || feedBusy;
    $('analyze').disabled = !canAnalyze();
  }
  function reset() {
    invalidate(); selected = null;
    $('plugin').value = ''; $('ecosystem').value = ''; $('malVersion').value = ''; $('iocKind').value = 'auto';
    $('version').replaceChildren(new Option('Selecione um plugin', '')); $('version').disabled = true;
    $('versionHelp').textContent = 'O histórico de versões pode ser incompleto.';
    $('suggestions').replaceChildren(); $('suggestions').hidden = true;
    $('selection').replaceChildren(); $('contextDescription').replaceChildren();
    $('lookupStatus').textContent = 'Digite pelo menos 2 caracteres para pesquisar.';
    hideResults(); clearMessage(); update();
  }
  function access(reason) {
    authEpoch++; session = ''; reset();
    $('globalFeedItems').replaceChildren(); $('globalFeedStatus').textContent = 'Aguardando verificação de acesso.';
    $('accessPanel').hidden = false; $('accessStatus').textContent = reason; $('retryAccess').hidden = false;
  }
  async function readJson(res) {
    try { return await res.json(); } catch (_) { throw new Error('Resposta inválida do Gateway.'); }
  }
  async function request(path, params, job) {
    if (!configured || !validSession(session) || !paths.has(path)) throw new Error('Consulta não autorizada.');
    const token = session, epoch = authEpoch, url = new URL('/api/' + path, API);
    const isIoc = path === 'ioc';
    if (!isIoc) for (const [key, value] of Object.entries(params || {})) url.searchParams.set(key, String(value));
    const ctrl = new AbortController(), abort = () => ctrl.abort();
    job.signal.addEventListener('abort', abort, { once: true });
    if (job.signal.aborted) ctrl.abort();
    const timeout = setTimeout(abort, 27000);
    try {
      const res = await fetch(url, {
        method: isIoc ? 'POST' : 'GET', mode: 'cors', credentials: 'omit', redirect: 'error', cache: 'no-store', referrerPolicy: 'no-referrer', signal: ctrl.signal,
        headers: { Accept: 'application/json', Authorization: `Bearer ${token}`, ...(isIoc ? { 'Content-Type': 'application/json' } : {}) },
        ...(isIoc ? { body: JSON.stringify({ value: params.value, kind: params.kind }) } : {})
      });
      if (!current(job) || epoch !== authEpoch) throw new Error('Consulta cancelada.');
      if (res.status === 401) { access('Sessão expirada. Confirme o acesso novamente.'); throw new Error('Sessão expirada.'); }
      if (res.status === 403) { access('Acesso recusado pelo Gateway. Confirme o acesso novamente; se persistir, verifique a configuração do serviço.'); throw new Error('Acesso recusado.'); }
      if (res.status === 429) throw new Error('Limite de consultas atingido. Tente novamente mais tarde.');
      if (!res.ok) throw new Error(`Gateway ou fonte indisponível (HTTP ${res.status}).`);
      const data = responseObject(await readJson(res));
      if (!current(job) || epoch !== authEpoch) throw new Error('Consulta cancelada.');
      return data;
    } catch (e) {
      if (e.name === 'AbortError') throw new Error('Consulta cancelada ou tempo limite excedido.');
      if (e instanceof TypeError) throw new Error('Falha de comunicação com o Gateway.');
      throw e;
    } finally { clearTimeout(timeout); job.signal.removeEventListener('abort', abort); }
  }
  window.hacktibaTurnstileReady = () => {
    clearTimeout(widgetTimer);
    if (!configured) return;
    if (!window.turnstile) { access('Verificação de acesso indisponível. Tente novamente.'); return; }
    if (widgetId !== null) return;
    try {
      widgetId = window.turnstile.render('#turnstileWidget', {
        sitekey: siteKey, action: 'hacktiba_access',
        callback: async token => {
          if (!configured || acquiring || session) return;
          if (!validChallenge(token)) { access('Verificação inválida. Tente novamente.'); return; }
          acquiring = true; const epoch = authEpoch;
          $('accessStatus').textContent = 'Validando acesso...'; $('retryAccess').hidden = true;
          const ctrl = new AbortController(), timeout = setTimeout(() => ctrl.abort(), 12000);
          try {
            const res = await fetch(API + '/api/session', { method: 'POST', mode: 'cors', headers: { 'Content-Type': 'application/json', Accept: 'application/json' }, body: JSON.stringify({token}), credentials: 'omit', redirect: 'error', cache: 'no-store', referrerPolicy: 'no-referrer', signal: ctrl.signal });
            if (epoch !== authEpoch) return;
            if (res.status === 429) { access('Limite de verificações atingido. Tente novamente mais tarde.'); return; }
            if (res.status === 403) { access('Verificação de acesso recusada pelo Gateway.'); return; }
            if (!res.ok) throw new Error('Não foi possível validar o acesso.');
            const data = responseObject(await readJson(res));
            if (epoch !== authEpoch) return;
            if (!validSession(data.session)) throw new Error('Sessão inválida.');
            session = data.session; $('accessPanel').hidden = true; update();
            if (mode() === 'feed') void loadFeed();
          } catch (_) { if (epoch === authEpoch) access('Falha na validação. Tente novamente.'); }
          finally { clearTimeout(timeout); acquiring = false; }
        },
        'expired-callback': () => { if (!session && !acquiring) access('Verificação expirada. Tente novamente.'); },
        'error-callback': () => { if (!session && !acquiring) access('Falha ao carregar a verificação. Tente novamente.'); }
      });
    } catch (_) { $('accessStatus').textContent = 'Não foi possível iniciar a verificação.'; $('retryAccess').hidden = false; }
  };
  $('retryAccess').addEventListener('click', () => {
    if (!configured || acquiring) return;
    if (widgetId === null || !window.turnstile) { window.location.reload(); return; }
    $('accessStatus').textContent = 'Confirme o acesso para continuar.';
    try { window.turnstile.reset(widgetId); } catch (_) { window.location.reload(); }
  });
  async function loadFeed() {
    if (!session || mode() !== 'feed' || feedBusy) return;
    const job = begin(); feedBusy = true; update();
    $('globalFeedItems').replaceChildren(); $('globalFeedStatus').textContent = 'Consultando atualizações...';
    try {
      const data = await request('feed', {}, job), rows = items(data);
      const frag = document.createDocumentFragment();
      for (const item of rows) {
        const article = node('article', 'global-feed-item'), left = node('div', 'feed-entry');
        const label = text(item.name) || text(item.slug);
        if (validPlugin(item)) {
          const btn = node('button', '', label); btn.type = 'button';
          btn.addEventListener('click', () => { if (!session) return; document.querySelector('input[name="mode"][value="context"]').checked = true; reset(); void choose(item); }); left.append(btn);
        } else left.append(node('b', '', label));
        left.append(node('p', '', item.note), node('small', '', [present(item.version) ? `v${text(item.version)}` : '', text(item.updated)].filter(Boolean).join(' · ')));
        article.append(left); frag.append(article);
      }
      if (!current(job)) return;
      $('globalFeedItems').replaceChildren(frag);
      $('globalFeedStatus').textContent = [text(data.notice), rows.length ? 'Feed recebido do Gateway.' : 'Nenhum item retornado nesta consulta; isso não comprova ausência de riscos.'].filter(Boolean).join(' ');
    } catch (e) { if (current(job)) $('globalFeedStatus').textContent = e.message; }
    finally { if (current(job)) { feedBusy = false; update(); } }
  }
  async function searchPlugins(q) {
    if (!session || !['context','cve'].includes(mode()) || q !== $('plugin').value.trim() || q.length < 2 || !validInput(q, limits[mode()])) return;
    const job = begin(); $('lookupStatus').textContent = 'Pesquisando...';
    try {
      const data = await request('search', {q}, job), rows = items(data);
      if (!rows.every(validPlugin)) throw new Error('O catálogo retornou registros inválidos.');
      const frag = document.createDocumentFragment();
      for (const p of rows) {
        const btn = node('button', 'suggestion'); btn.type = 'button'; btn.append(node('b', '', p.name), node('small', '', p.slug));
        btn.addEventListener('click', () => void choose(p)); frag.append(btn);
      }
      if (!current(job)) return;
      $('suggestions').replaceChildren(frag); $('suggestions').hidden = !rows.length;
      $('lookupStatus').textContent = rows.length ? `${rows.length} sugestão(ões). Selecione um plugin.` : 'Nenhum plugin retornado pelo catálogo.';
    } catch (e) { if (current(job)) $('lookupStatus').textContent = e.message; }
  }
  async function choose(p) {
    if (!session || !validPlugin(p) || !['context','cve'].includes(mode())) return;
    const job = begin(); selected = { name: p.name, slug: p.slug };
    $('plugin').value = p.name; $('suggestions').hidden = true; $('suggestions').replaceChildren();
    $('selection').replaceChildren(node('span', 'pill', p.slug));
    $('lookupStatus').textContent = 'Consultando detalhes...';
    $('version').replaceChildren(new Option('Carregando versões...', '')); $('version').disabled = true;
    $('contextDescription').replaceChildren(); hideResults(); clearMessage(); update();
    try {
      const data = await request('plugin', {slug: p.slug}, job);
      if (!current(job)) return;
      if (!['description','version','updated','versions'].some(k => Object.hasOwn(data, k))) throw new Error('Detalhes do plugin ausentes na resposta.');
      const context = $('contextDescription');
      context.append(node('p', 'context-lead', text(data.description) || 'Descrição não disponível.'));
      field(context, 'Versão atual', data.version, 'context-meta'); field(context, 'Última atualização', data.updated, 'context-meta');
      for (const [key, label] of [['downloaded','Downloads'],['active_installs','Instalações ativas']]) {
        if (present(data[key])) field(context, label + ' (Gateway)', data[key], 'context-meta');
      }
      const versions = data.versions;
      if (versions !== undefined && (!Array.isArray(versions) || !versions.every(v => typeof v === 'string' && v.trim() && v !== 'all'))) throw new Error('Histórico de versões inválido.');
      const select = $('version'); select.replaceChildren(new Option('Todas as versões (sem filtro)', 'all'));
      for (const v of new Set(versions || [])) select.add(new Option(v, v));
      select.disabled = false;
      $('versionHelp').textContent = versions?.length ? `${new Set(versions).size} versões retornadas; histórico possivelmente incompleto.` : 'Histórico indisponível. Apenas consulta sem filtro de versão.';
      $('lookupStatus').textContent = 'Plugin selecionado.';
    } catch (e) {
      if (!current(job)) return;
      $('contextDescription').replaceChildren(node('p', 'help', 'Detalhes indisponíveis.'));
      $('version').replaceChildren(new Option('Todas as versões (sem filtro)', 'all')); $('version').disabled = false;
      $('versionHelp').textContent = 'Não foi possível recuperar o histórico. Somente consulta sem filtro disponível.';
      $('lookupStatus').textContent = 'Plugin selecionado; detalhes indisponíveis.'; message(e.message);
    } finally { if (current(job)) update(); }
  }
  function safeSource(raw) {
    try {
      const u = new URL(text(raw));
      return u.protocol === 'https:' && !u.username && !u.password && !u.port && sources.has(u.hostname) ? u.href : '';
    } catch (_) { return ''; }
  }
  function head(item, id, tag, cls = 'tag') {
    const h = node('div', 'finding-head'); h.append(node('b', '', id)); if (present(tag)) h.append(node('span', cls, tag)); item.append(h);
  }
  function renderCve(item, c, version) {
    const severity = text(c.severity).toLowerCase();
    head(item, c.id, c.severity, 'tag severity' + (severities.has(severity) ? ' ' + severity : ''));
    field(item, '', c.description); field(item, 'Versão selecionada', version === 'all' ? 'Todas (sem filtro)' : version);
    field(item, 'Correlação da versão', c.status); field(item, 'CVSS', c.score); field(item, 'Vetor de ataque', c.attack);
    field(item, 'Privilégios necessários', c.privileges); field(item, 'CWE', list(c.weaknesses)); field(item, 'Vetor CVSS', c.vector, 'help');
  }
  function renderMalware(item, c) {
    head(item, c.id, 'MAL'); field(item, '', c.summary); field(item, 'Pacotes', list(c.packages));
    if (present(c.details)) { const d = node('div','osv-detail'); d.append(node('b','','Detalhes técnicos publicados')); field(d,'',c.details); item.append(d); }
    field(item, 'Registro atualizado', c.updated, 'help');
    for (const a of Array.isArray(c.affected) ? c.affected.filter(record) : []) {
      const d = node('div','osv-detail'); d.append(node('b','','Versões / intervalos informados')); field(d,'Pacote',a.package); field(d,'Versões',list(a.versions)); field(d,'Intervalos',list(a.intervals)); item.append(d);
    }
  }
  function renderIoc(item, c) {
    head(item, c.value, c.type); field(item,'Plugin citado',c.plugin); field(item,'',c.description);
    field(item,'Fonte',c.source || 'Não informada','help');
    field(item,'Método',c.method === 'consulta-api' ? 'Consulta à API' : text(c.method) || 'Não informado','help'); field(item,'Observado em',c.observedAt,'help');
    const href = safeSource(c.sourceUrl);
    if (href) { const a = node('a','','Ver relatório da fonte'); a.href = href; a.target = '_blank'; a.rel = 'noopener noreferrer'; a.referrerPolicy = 'no-referrer'; const p = node('p'); p.append(a); item.append(p); }
  }
  function renderResults(data, m, version) {
    const rows = items(data), frag = document.createDocumentFragment();
    if (!rows.every(r => typeof r[m === 'ioc' ? 'value' : 'id'] === 'string' && r[m === 'ioc' ? 'value' : 'id'].trim())) throw new Error('Registros de resultado inválidos.');
    if (present(data.notice)) frag.append(node('p','result-note',data.notice));
    if (m === 'ioc' && Array.isArray(data.sources)) {
      const states = new Map([['encontrado','registro encontrado'],['sem_registro','sem registro'],['indisponivel','indisponível'],['documental','referência documental']]);
      const sourceRows = data.sources.filter(record);
      const labels = sourceRows.map(s => `${text(s.name) || 'Fonte'}: ${states.get(s.status) || 'estado desconhecido'}`);
      if (labels.length) frag.append(node('p','help','Fontes: ' + labels.join(' · ')));
    }
    if (!rows.length) frag.append(node('div','status warn','Nenhum registro retornado pelo Gateway nesta consulta. Isso não comprova ausência de vulnerabilidades ou ameaças. Verifique a disponibilidade das fontes.'));
    for (const r of rows) {
      const item = node('article','item');
      if (m === 'cve') renderCve(item,r,version); else if (m === 'malware') renderMalware(item,r); else renderIoc(item,r);
      frag.append(item);
    }
    $('findings').replaceChildren(frag); $('resultTitle').textContent = m === 'cve' ? 'Consulta de vulnerabilidades' : m === 'malware' ? 'Consulta de malware' : 'Consulta de IOC';
    $('results').hidden = false; $('results').scrollIntoView({block:'nearest'});
  }
  async function analyze() {
    if (!canAnalyze()) return;
    const m = mode(), version = $('version').value, q = $('plugin').value.trim();
    const params = m === 'cve' ? {slug:selected.slug,name:selected.name,version} : m === 'malware' ? {name:q,ecosystem:malId.test(q) ? '' : $('ecosystem').value,version:$('malVersion').value.trim()} : {value:q,kind:$('iocKind').value};
    const job = begin(); busy = true; hideResults(); clearMessage(); update();
    try { const data = await request(m,params,job); if (current(job)) renderResults(data,m,version); }
    catch (e) { if (current(job)) message(e.message,'error'); }
    finally { if (current(job)) { busy = false; update(); } }
  }
  function changed() {
    invalidate(); selected = null; hideResults(); clearMessage();
    $('suggestions').hidden = true; $('suggestions').replaceChildren(); $('contextDescription').replaceChildren();
    $('version').replaceChildren(new Option('Selecione um plugin','')); $('version').disabled = true;
    const m = mode(), q = $('plugin').value.trim(); update();
    if (q && !validInput(q,limits[m])) { message(`Entrada inválida ou superior ao limite de ${limits[m]} caracteres. Nenhuma consulta foi enviada.`); return; }
    if (!['context','cve'].includes(m)) return;
    if (q.length < 2) { $('lookupStatus').textContent = 'Digite pelo menos 2 caracteres para pesquisar.'; return; }
    if (!session) return;
    $('lookupStatus').textContent = 'Aguardando pesquisa...'; timer = setTimeout(() => void searchPlugins(q),500);
  }
  document.querySelectorAll('input[name="mode"]').forEach(t => t.addEventListener('change', () => { reset(); if (mode() === 'feed') void loadFeed(); }));
  $('plugin').addEventListener('input',changed);
  $('plugin').addEventListener('keydown', e => { if (e.key !== 'Enter' || e.isComposing) return; e.preventDefault(); if (['context','cve'].includes(mode()) && !selected) { const q=$('plugin').value.trim(); if (validInput(q,limits[mode()]) && q.length >= 2) { clearTimeout(timer); void searchPlugins(q); } } else void analyze(); });
  $('clearQuery').addEventListener('click',() => { $('plugin').value=''; changed(); $('plugin').focus(); });
  $('reset').addEventListener('click',() => { reset(); if (mode() === 'feed') void loadFeed(); });
  $('newSearch').addEventListener('click',() => { document.querySelector('input[name="mode"][value="feed"]').checked=true; reset(); void loadFeed(); window.scrollTo({top:0}); });
  $('refreshFeed').addEventListener('click',() => void loadFeed());
  $('analyze').addEventListener('click',() => void analyze());
  for (const id of ['ecosystem','iocKind','version','malVersion']) $(id).addEventListener(id === 'malVersion' ? 'input' : 'change', () => { invalidate(); hideResults(); clearMessage(); update(); });
  reset();
  if (!officialOrigin) {
    $('accessStatus').textContent = 'Esta interface deve ser acessada pelo endereço oficial https://hacktiba.github.io/. Nenhuma consulta foi enviada.';
  } else if (!configured) {
    $('accessStatus').textContent = 'Configuração do Gateway ou Turnstile inválida.';
  } else {
    widgetTimer = setTimeout(() => {
      if (widgetId === null && !session) access('Não foi possível carregar a proteção de acesso. Tente novamente.');
    }, 20000);
  }
})();
