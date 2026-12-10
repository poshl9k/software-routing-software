'use strict';
// Публичная часть vell-serv.xyz: читает только публичные API мастера
// (/api/content/{news|wiki}, /api/downloads) и рендерит их без внешних зависимостей.
// Markdown рендерится после полного экранирования HTML, поэтому разметка из БД
// не может вставить тег или скрипт; ссылки допускаются только http/https/mailto.

const app = document.getElementById('app');

function esc(value) {
  return String(value == null ? '' : value)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

function inline(text) {
  let out = esc(text);
  out = out.replace(/`([^`]+)`/g, '<code>$1</code>');
  out = out.replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>');
  out = out.replace(/(^|[\s(])\*([^*\n]+)\*/g, '$1<em>$2</em>');
  out = out.replace(/\[([^\]]+)\]\(([^)\s]+)\)/g, (whole, label, href) => {
    const url = href.replace(/&amp;/g, '&');
    if (!/^(https?:|mailto:)/i.test(url)) return label;
    return '<a href="' + esc(url) + '" rel="noopener noreferrer">' + label + '</a>';
  });
  return out;
}

function renderMarkdown(source) {
  const lines = String(source || '').replace(/\r\n?/g, '\n').split('\n');
  const out = [];
  let list = null;
  let para = [];
  let code = null;

  const flushPara = () => {
    if (para.length) { out.push('<p>' + inline(para.join(' ')) + '</p>'); para = []; }
  };
  const flushList = () => {
    if (list) { out.push('</' + list + '>'); list = null; }
  };

  for (const raw of lines) {
    const line = raw.replace(/\s+$/, '');
    if (line.startsWith('```')) {
      flushPara(); flushList();
      if (code === null) { code = []; }
      else { out.push('<pre><code>' + esc(code.join('\n')) + '</code></pre>'); code = null; }
      continue;
    }
    if (code !== null) { code.push(raw); continue; }
    if (!line.trim()) { flushPara(); flushList(); continue; }
    if (/^###\s+/.test(line)) { flushPara(); flushList(); out.push('<h3>' + inline(line.replace(/^###\s+/, '')) + '</h3>'); continue; }
    if (/^##\s+/.test(line)) { flushPara(); flushList(); out.push('<h2>' + inline(line.replace(/^##\s+/, '')) + '</h2>'); continue; }
    if (/^#\s+/.test(line)) { flushPara(); flushList(); out.push('<h2>' + inline(line.replace(/^#\s+/, '')) + '</h2>'); continue; }
    if (/^&gt;\s?/.test(line) || /^>\s?/.test(line)) {
      flushPara(); flushList();
      out.push('<blockquote>' + inline(line.replace(/^>\s?/, '')) + '</blockquote>');
      continue;
    }
    const bullet = line.match(/^\s*[-*]\s+(.*)$/);
    const ordered = line.match(/^\s*\d+[.)]\s+(.*)$/);
    if (bullet || ordered) {
      flushPara();
      const want = bullet ? 'ul' : 'ol';
      if (list !== want) { flushList(); out.push('<' + want + '>'); list = want; }
      out.push('<li>' + inline((bullet || ordered)[1]) + '</li>');
      continue;
    }
    flushList();
    para.push(line);
  }
  flushPara(); flushList();
  if (code !== null) out.push('<pre><code>' + esc(code.join('\n')) + '</code></pre>');
  return out.join('\n');
}

async function getJson(path) {
  const response = await fetch(path, { credentials: 'omit', headers: { Accept: 'application/json' } });
  if (!response.ok) throw new Error(path + ': HTTP ' + response.status);
  return response.json();
}

function dateLabel(value) {
  if (!value) return '';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return '';
  return date.toLocaleDateString('ru-RU', { day: '2-digit', month: 'long', year: 'numeric' });
}

const TITLES = { news: 'Новости', wiki: 'Инструкции' };

function showError(message) {
  app.innerHTML = '<h1>Не удалось загрузить страницу</h1>' +
    '<p class="lead">Сервер не отдал данные. Попробуйте обновить страницу позже.</p>' +
    '<div class="error">' + esc(message) + '</div>';
}

function renderHome() {
  app.innerHTML = [
    '<h1>vell-serv</h1>',
    '<p class="lead">Сервис доступа к сети. Здесь появятся новости, инструкции по подключению ' +
      'и клиенты для устройств; кабинет — в отдельном разделе.</p>',
    '<div class="actions">',
    '  <a class="btn primary" href="https://my.vell-serv.xyz/portal/">Кабинет</a>',
    '  <a class="btn" href="https://t.me/master_vsr_bot" rel="noopener">Подключиться через бота</a>',
    '  <a class="btn" href="#/downloads">Загрузки</a>',
    '</div>',
    '<h2>Порядок подключения</h2>',
    '<div class="grid">',
    '  <div class="card"><h3>1. Получить доступ</h3><p class="meta">Бот выдаёт ссылку на кабинет и профиль для первого устройства.</p></div>',
    '  <div class="card"><h3>2. Поставить клиент</h3><p class="meta">Файл для вашей платформы — в разделе «Загрузки».</p></div>',
    '  <div class="card"><h3>3. Подключиться</h3><p class="meta">Импортируйте профиль в клиент и включите соединение.</p></div>',
    '</div>'
  ].join('\n');
  setActive(null);
}

function setActive(name) {
  for (const link of document.querySelectorAll('nav a[data-nav]')) {
    link.classList.toggle('active', link.getAttribute('data-nav') === name);
  }
}

async function renderList(kind) {
  setActive(kind);
  app.innerHTML = '<h1>' + TITLES[kind] + '</h1><p class="lead">Загружаем…</p>';
  let items;
  try {
    items = await getJson('/api/content/' + kind);
  } catch (error) {
    showError(error.message);
    return;
  }
  const body = items.length
    ? '<div class="grid">' + items.map((item) =>
        '<a class="card" href="#/' + kind + '/' + encodeURIComponent(item.slug) + '">' +
        '<h3>' + esc(item.title) + '</h3>' +
        '<time>' + esc(dateLabel(item.published_at)) + '</time>' +
        '</a>').join('\n') + '</div>'
    : '<div class="empty">Пока ничего не опубликовано.</div>';
  app.innerHTML = '<h1>' + TITLES[kind] + '</h1>' +
    '<p class="lead">' + (kind === 'news'
      ? 'Изменения в сервисе и заметки о работе.'
      : 'Пошаговые руководства по подключению и настройке.') + '</p>' + body;
}

async function renderArticle(kind, slug) {
  setActive(kind);
  app.innerHTML = '<h1>Загружаем…</h1>';
  let item;
  try {
    item = await getJson('/api/content/' + kind + '/' + encodeURIComponent(slug));
  } catch (error) {
    app.innerHTML = '<a class="back" href="#/' + kind + '">← ' + TITLES[kind] + '</a>' +
      '<h1>Материал не найден</h1><p class="lead">Возможно, он снят с публикации.</p>' +
      '<div class="error">' + esc(error.message) + '</div>';
    return;
  }
  app.innerHTML = '<article>' +
    '<a class="back" href="#/' + kind + '">← ' + TITLES[kind] + '</a>' +
    '<h1>' + esc(item.title) + '</h1>' +
    '<p class="meta">' + esc(dateLabel(item.published_at)) + '</p>' +
    '<div class="body">' + renderMarkdown(item.body) + '</div>' +
    '</article>';
}

async function renderDownloads() {
  setActive('downloads');
  app.innerHTML = '<h1>Загрузки</h1><p class="lead">Загружаем…</p>';
  let data;
  try {
    data = await getJson('/api/downloads');
  } catch (error) {
    showError(error.message);
    return;
  }
  const platforms = Object.keys(data).sort();
  if (!platforms.length) {
    app.innerHTML = '<h1>Загрузки</h1>' +
      '<p class="lead">Готовых публичных сборок пока нет.</p>' +
      '<div class="empty">Как только сборка проверена, она появится здесь.</div>';
    return;
  }
  const blocks = platforms.map((platform) => {
    const rows = data[platform].map((release) => {
      const size = release.size_bytes
        ? (release.size_bytes / 1048576).toFixed(1) + ' МиБ' : '';
      return '<div class="row"><div><strong>' + esc(release.version) + '</strong>' +
        '<div class="meta">' + esc(release.filename) + (size ? ' · ' + esc(size) : '') + '</div></div>' +
        '<a class="btn" href="/api/downloads/releases/' + encodeURIComponent(release.id) + '">Скачать</a></div>';
    }).join('\n');
    return '<h2>' + esc(platform) + '</h2><div class="grid">' + rows + '</div>';
  }).join('\n');
  app.innerHTML = '<h1>Загрузки</h1>' +
    '<p class="lead">Текущая и предыдущая версии для каждой платформы. Контрольные суммы — в описании релиза.</p>' +
    blocks;
}

function route() {
  const hash = (location.hash || '#/').replace(/^#/, '');
  const parts = hash.split('/').filter(Boolean).map(decodeURIComponent);
  if (!parts.length) { renderHome(); return; }
  const [head, slug] = parts;
  if ((head === 'news' || head === 'wiki') && slug) { renderArticle(head, slug); return; }
  if (head === 'news' || head === 'wiki') { renderList(head); return; }
  if (head === 'downloads') { renderDownloads(); return; }
  renderHome();
}

window.addEventListener('hashchange', route);
route();
