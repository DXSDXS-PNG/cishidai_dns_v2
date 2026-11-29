const $ = selector => document.querySelector(selector);
const $$ = selector => document.querySelectorAll(selector);
const state = {
  domains: [],
  selectedDomainId: '',
  checkedHost: '',
  checkedDomainId: '',
  tenant: null,
  sessionToken: '',
  creditLogs: [],
  tenantRecords: [],
  editingRecordId: '',
  siteSettings: {}
};

const SESSION_KEY = 'dnsTenantSession';
const RENTALS_KEY = 'dnsTenantRentals';
const RECHARGE_KEY = 'dnsTenantRecharges';

function esc(value) {
  return String(value ?? '').replace(/[&<>"']/g, s => ({
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#39;'
  }[s]));
}

/**
 * 结果卡片弹窗（成功 / 失败 / 信息）
 * showCard({ title, message, items: [{label,value}], type: 'success'|'error'|'info', duration })
 */
function showCard({ title, message = '', items = [], type = 'success', duration = 0 } = {}) {
  const overlay = document.createElement('div');
  overlay.className = 'dns-card-overlay';
  const iconPath = type === 'success'
    ? '<path d="M20 6 9 17l-5-5"/>'
    : (type === 'error'
      ? '<circle cx="12" cy="12" r="9"/><path d="M12 8v5"/><path d="M12 16.5h.01"/>'
      : '<circle cx="12" cy="12" r="9"/><path d="M12 11v5"/><path d="M12 8h.01"/>');
  const list = items.length
    ? `<div class="dns-card-list">${items.map(item => `<div><dt>${esc(item.label)}</dt><dd>${esc(item.value)}</dd></div>`).join('')}</div>`
    : '';
  overlay.innerHTML = `
    <div class="dns-card dns-card-${type}">
      <div class="dns-card-icon"><svg viewBox="0 0 24 24" aria-hidden="true">${iconPath}</svg></div>
      <h3>${esc(title || '')}</h3>
      ${message ? `<p class="dns-card-msg">${esc(message)}</p>` : ''}
      ${list}
      <button type="button" class="primary-btn dns-card-close">知道了</button>
    </div>`;
  document.body.appendChild(overlay);
  let closed = false;
  const close = () => {
    if (closed) return;
    closed = true;
    overlay.classList.add('dns-card-out');
    setTimeout(() => overlay.remove(), 200);
  };
  overlay.querySelector('.dns-card-close').addEventListener('click', close);
  overlay.addEventListener('click', event => { if (event.target === overlay) close(); });
  if (duration > 0) setTimeout(close, duration);
  return close;
}

function platformName(platform) {
  return ({ aliyun: '阿里云', tencent: '腾讯云' }[platform] || platform || '默认平台');
}
function normalizeAccount(account) {
  if (!account) return null;
  const credits = Number(account.credits ?? account.balance ?? 0);
  return {
    credits: Number.isFinite(credits) ? credits : 0,
    contact: '',
    ...account
  };
}

function getSessionToken() {
  try {
    const session = JSON.parse(localStorage.getItem(SESSION_KEY) || 'null');
    return session?.sessionToken || '';
  } catch {
    return '';
  }
}

function updateTenant(patch) {
  if (!state.tenant) return;
  state.tenant = normalizeAccount({ ...state.tenant, ...patch });
  const token = state.sessionToken || getSessionToken();
  localStorage.setItem(SESSION_KEY, JSON.stringify({ tenant: state.tenant, sessionToken: token, loggedAt: new Date().toISOString() }));
}

function getCurrentTenant() {
  try {
    const session = JSON.parse(localStorage.getItem(SESSION_KEY) || 'null');
    if (!session?.tenant?.username) return null;
    if (session.sessionToken) state.sessionToken = session.sessionToken;
    return normalizeAccount(session.tenant);
  } catch {
    return null;
  }
}

function setSession(account, sessionToken = '') {
  const tenant = normalizeAccount(account);
  if (sessionToken) state.sessionToken = sessionToken;
  const token = state.sessionToken || getSessionToken();
  localStorage.setItem(SESSION_KEY, JSON.stringify({ tenant, sessionToken: token, loggedAt: new Date().toISOString() }));
  state.tenant = tenant;
}

function clearSession() {
  localStorage.removeItem(SESSION_KEY);
  state.tenant = null;
  state.sessionToken = '';
}

function randomHex(bytes = 16) {
  const values = new Uint8Array(bytes);
  if (window.crypto?.getRandomValues) {
    window.crypto.getRandomValues(values);
  } else {
    for (let i = 0; i < values.length; i += 1) values[i] = Math.floor(Math.random() * 256);
  }
  return Array.from(values, v => v.toString(16).padStart(2, '0')).join('');
}

async function hashPassword(password, salt) {
  const text = `${salt}:${password}`;
  if (window.crypto?.subtle && window.TextEncoder) {
    const bytes = new TextEncoder().encode(text);
    const digest = await window.crypto.subtle.digest('SHA-256', bytes);
    return Array.from(new Uint8Array(digest), v => v.toString(16).padStart(2, '0')).join('');
  }
  return btoa(unescape(encodeURIComponent(text)));
}

function setMessage(selector, message, type = '') {
  const el = $(selector);
  if (!el) return;
  el.textContent = message;
  el.className = `hint ${type}`;
}

function formatLocalDateTime(value) {
  if (!value) return '-';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return String(value);
  const pad = number => String(number).padStart(2, '0');
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())} ${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())}`;
}

function splitContact(contact) {
  const value = String(contact || '').trim();
  return {
    email: value.includes('@') ? value : '',
    phone: value && !value.includes('@') ? value : ''
  };
}

function renderAvatar(target, avatar) {
  const el = $(target);
  if (!el) return;
  const avatarUrl = avatar || state.siteSettings.defaultAvatarUrl || '';
  if (avatarUrl) {
    el.classList.remove('avatar-placeholder');
    el.innerHTML = `<img src="${esc(avatarUrl)}" alt="头像">`;
  } else {
    el.classList.add('avatar-placeholder');
    el.innerHTML = '<svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="8" r="4"/><path d="M4 21a8 8 0 0 1 16 0"/></svg>';
  }
}

function readRentals() {
  try {
    const rentals = JSON.parse(localStorage.getItem(RENTALS_KEY) || '[]');
    return Array.isArray(rentals) ? rentals : [];
  } catch {
    return [];
  }
}

function writeRentals(rentals) {
  localStorage.setItem(RENTALS_KEY, JSON.stringify(rentals));
}

function readRecharges() {
  try {
    const recharges = JSON.parse(localStorage.getItem(RECHARGE_KEY) || '[]');
    return Array.isArray(recharges) ? recharges : [];
  } catch {
    return [];
  }
}

function writeRecharges(recharges) {
  localStorage.setItem(RECHARGE_KEY, JSON.stringify(recharges));
}

async function loadCredits() {
  if (!state.tenant?.username) return Number(state.tenant?.credits || 0);
  const data = await api(`/api/public/credits?username=${encodeURIComponent(state.tenant.username)}`);
  const credits = Number(data.credits || 0);
  const patch = { credits: Number.isFinite(credits) ? credits : 0 };
  updateTenant(patch);
  renderDashboard();
  return Number(state.tenant.credits || 0);
}

async function loadCreditLogs() {
  if (!state.tenant?.username) return [];
  const data = await api(`/api/public/credit-logs?username=${encodeURIComponent(state.tenant.username)}`);
  state.creditLogs = Array.isArray(data.logs) ? data.logs : [];
  renderDashboard();
  return state.creditLogs;
}


async function syncTenantUser(account) {
  if (!account?.username) return null;
  const data = await api('/api/public/tenant-users', {
    method: 'POST',
    body: JSON.stringify({
      id: account.id,
      username: account.username,
      name: account.name || '',
      contact: account.contact || '',
      phone: account.phone || '',
      email: account.email || '',
      password: account.password || ''
    })
  });
  return data || null;
}

let captchaId = '';

async function loadCaptcha() {
  const img = $('#captchaImg');
  const input = $('#captchaCode');
  if (!img) return;
  try {
    const data = await api('/api/public/captcha');
    captchaId = data?.id || '';
    if (data?.image) img.src = data.image;
  } catch {
    captchaId = '';
  }
  if (input) input.value = '';
}

async function fetchTenantUser(username) {
  try {
    const data = await api(`/api/public/tenant-users/${encodeURIComponent(username)}`);
    return data.user || null;
  } catch {
    return null;
  }
}

async function updateTenantUserProfile(account) {
  if (!account?.username) return null;
  try {
    const data = await api(`/api/public/tenant-users/${encodeURIComponent(account.username)}`, {
      method: 'PATCH',
      body: JSON.stringify({
        name: account.name || '',
        contact: account.contact || '',
        phone: account.phone || '',
        email: account.email || ''
      })
    });
    return data.user || null;
  } catch {
    return null;
  }
}

async function tenantLogin(username, password, cid = '', ccode = '') {
  const data = await api('/api/public/tenant-login', {
    method: 'POST',
    body: JSON.stringify({ username, password, captchaId: cid, captchaCode: ccode })
  });
  if (data?.sessionToken) state.sessionToken = data.sessionToken;
  return data || null;
}

async function changeTenantPassword(username, currentPassword, newPassword) {
  const data = await api('/api/public/tenant-password', {
    method: 'POST',
    body: JSON.stringify({ username, currentPassword, newPassword })
  });
  return data.user || null;
}

function applyAuthImage(url) {
  const value = String(url || '').trim();
  const el = document.querySelector('.auth-copy');
  if (!el || !value) return;
  const image = new Image();
  image.onload = () => {
    el.style.backgroundImage = `url("${value.replace(/"/g, '\\"')}")`;
    el.classList.add('has-custom-image');
  };
  image.src = value;
}

async function loadSiteSettings() {
  try {
    const settings = await api('/api/public/site-settings');
    state.siteSettings = settings || {};
    applyAuthImage(settings.authImageUrl);
    renderNotices();
    if (state.tenant) renderDashboard();
  } catch {
  }
}

function renderNotices() {
  const listEl = $('#noticeList');
  if (!listEl) return;
  const notices = Array.isArray(state.siteSettings.userNotices) ? state.siteSettings.userNotices : [];
  const active = notices.filter(item => (item.status || 'active') === 'active');
  if (!active.length) {
    listEl.innerHTML = '<div class="notice-empty"><strong>暂无公告</strong><span>平台通知会显示在这里。</span></div>';
    return;
  }
  listEl.innerHTML = active.map(item => {
    const level = item.level || 'info';
    const levelText = {info:'通知',success:'公告',warning:'提醒',danger:'重要'}[level] || '通知';
    const time = item.createdAt || item.created_at || '';
    return '<article class="notice-item notice-' + esc(level) + '">'
      + '<div class="notice-main">'
      + '<div class="notice-icon">' + esc(levelText.slice(0, 1)) + '</div>'
      + '<div class="notice-content">'
      + '<div class="notice-title-row"><h3>' + esc(item.title || '平台通知') + '</h3><span class="notice-pill">' + esc(levelText) + '</span></div>'
      + '<div class="notice-meta">' + esc(time || '刚刚发布') + '</div>'
      + '<p>' + esc(item.body || '') + '</p>'
      + '</div>'
      + '</div>'
      + '</article>';
  }).join('');
}

function applyRechargeReturn() {
  if (!state.tenant) return;
  const params = new URLSearchParams(window.location.search);
  const tradeNo = params.get('trade_no') || params.get('out_trade_no') || '';
  if (params.get('recharge') !== 'success' && !tradeNo) return;
  const recharges = readRecharges();
  const recharge = recharges.find(item => item.tradeNo === tradeNo && item.tenantId === state.tenant.id);
  setMessage('#rechargeMsg', '已返回支付页面，正在同步支付结果...', '');
  pollRecharge(tradeNo, 30, recharge).catch(error => setMessage('#rechargeMsg', error.message, 'bad'));
  window.history.replaceState({}, document.title, window.location.pathname);
}

async function settleRecharge(recharge) {
  const remote = await api(`/api/public/recharge/${encodeURIComponent(recharge.tradeNo)}`);
  if (remote.status !== 'paid') return false;
  const totalCredits = Number(remote.credits || 0);
  const addedCredits = Number(remote.addedCredits || recharge.credits || remote.amount || 0);
  if (!Number.isFinite(totalCredits)) throw new Error('服务器返回的积分余额异常，请联系管理员。');
  updateTenant({ credits: totalCredits });
  const recharges = readRecharges();
  writeRecharges(recharges.map(item => item.tradeNo === recharge.tradeNo ? { ...item, status: 'paid', paidAt: remote.paidAt || new Date().toISOString() } : item));
  setMessage('#rechargeMsg', `支付成功，到账 ${addedCredits.toFixed(0)} 积分，当前积分 ${totalCredits.toFixed(0)}。`, 'ok');
  renderDashboard();
  loadCreditLogs().catch(() => {});
  return true;
}

async function pollRecharge(tradeNo, maxTimes = 80, fallbackRecharge = null) {
  for (let i = 0; i < maxTimes; i += 1) {
    const recharge = readRecharges().find(item => item.tradeNo === tradeNo && item.tenantId === state.tenant.id && item.status === 'pending') ||
      fallbackRecharge ||
      { tradeNo, tenantId: state.tenant.id, credits: 0 };
    if (!recharge) return;
    try {
      if (await settleRecharge(recharge)) return;
      await loadCredits();
      setMessage('#rechargeMsg', '等待支付平台回调，回调成功后积分会自动同步...', '');
    } catch (error) {
      setMessage('#rechargeMsg', error.message, 'bad');
      return;
    }
    await new Promise(resolve => setTimeout(resolve, i < 10 ? 1000 : 3000));
  }
  await loadCredits().catch(() => {});
  setMessage('#rechargeMsg', '暂未收到支付平台回调，请稍后刷新页面，系统会从数据库同步积分余额。', 'bad');
}

function currentRentals() {
  if (!state.tenant) return [];
  return readRentals().filter(item => item.tenantId === state.tenant.id);
}

async function loadTenantRecords() {
  if (!state.tenant?.username) {
    state.tenantRecords = [];
    return;
  }
  try {
    const list = await api('/api/public/tenant-records?username=' + encodeURIComponent(state.tenant.username));
    state.tenantRecords = Array.isArray(list) ? list : [];
  } catch {
    state.tenantRecords = [];
  }
}

const PANEL_TITLES = {
  dashboardPanel: '控制台',
  domainsPanel: '解析管理',
  orderPanel: '充值积分',
  historyPanel: '使用记录',
  noticePanel: '消息通知',
  profilePanel: '个人资料'
};

function setActivePanel(panelId) {
  const target = document.getElementById(panelId);
  if (!target) return;
  document.querySelectorAll('.panel-section').forEach(section => {
    section.classList.toggle('active', section.id === panelId);
  });
  document.querySelectorAll('.nav-item').forEach(item => {
    item.classList.toggle('active', item.dataset.panel === panelId);
  });
  const titleEl = $('#crumbTitle');
  if (titleEl) titleEl.textContent = PANEL_TITLES[panelId] || '控制台';
  closeSidebar();
  window.scrollTo({ top: 0, behavior: 'smooth' });
  const body = document.querySelector('.app-content');
  if (body) body.scrollTop = 0;
}

function openSidebar() {
  document.body.classList.add('sidebar-open');
  const mask = $('#sidebarMask');
  if (mask) mask.hidden = false;
}

function closeSidebar() {
  document.body.classList.remove('sidebar-open');
  const mask = $('#sidebarMask');
  if (mask) mask.hidden = true;
}

function renderDashboard() {
  if (!state.tenant) return;
  const localRentals = currentRentals();
  const serverRentals = (state.tenantRecords || []).map(item => ({
    id: item.id,
    fullDomain: item.fullDomain,
    recordType: item.recordType,
    recordValue: item.recordValue,
    status: item.status,
    rawStatus: item.rawStatus,
    graceDaysLeft: item.graceDaysLeft,
    expiresAt: item.expiresAt,
    fromServer: true
  }));
  // 以服务端绑定关系为准（管理员在后台绑定到他账号下的解析也能看到）
  const rentals = serverRentals.length ? serverRentals : localRentals;
  const credits = Number(state.tenant.credits ?? state.tenant.balance ?? 0);
  const displayName = state.tenant.name || state.tenant.username;
  const contact = splitContact(state.tenant.contact);
  $('#statCredits').textContent = credits.toFixed(0);
  $('#statRecords').textContent = rentals.length;
  $('#statUsername').textContent = displayName;
  $('#overviewUsername').textContent = displayName;
  $('#overviewCredits').textContent = credits.toFixed(0);
  $('#overviewRecords').textContent = rentals.length;
  $('#overviewContact').textContent = state.tenant.contact || '-';
  $('#currentBalance').textContent = credits.toFixed(0);
  $('#profileCardName').textContent = displayName;
  $('#profileCardUsername').textContent = state.tenant.username;
  $('#profileMetaUsername').textContent = displayName;
  $('#profileMetaEmail').textContent = contact.email || state.tenant.contact || '-';
  $('#profileMetaCreated').textContent = formatLocalDateTime(state.tenant.createdAt);
  $('#profileUsernameInput').value = state.tenant.username || '';
  $('#profileNameInput').value = state.tenant.name || state.tenant.username || '';
  $('#profilePhoneInput').value = state.tenant.phone || contact.phone || '';
  $('#profileEmailInput').value = state.tenant.email || contact.email || '';
  renderAvatar('#topAvatar', state.tenant.avatar);
  renderAvatar('#sideAvatar', state.tenant.avatar);
  renderAvatar('#profileAvatarPreview', state.tenant.avatar);
  const heroNameEl = $('#heroName');
  if (heroNameEl) heroNameEl.textContent = displayName;
  const sideCreditsEl = $('#sideCredits');
  if (sideCreditsEl) sideCreditsEl.textContent = credits.toFixed(0) + ' 积分';
  const logList = $('#creditLogList');
  if (logList) {
    logList.innerHTML = state.creditLogs.length ? state.creditLogs.slice(0, 12).map(log => {
      const amount = Number(log.amount || 0);
      const positive = amount > 0;
      const title = log.remark || (positive ? '积分充值' : '积分消费');
      return `
        <article class="credit-log-item ${positive ? 'plus' : 'minus'}">
          <div>
            <strong>${esc(title)}</strong>
            <span>${esc(log.created_at || '-')}</span>
          </div>
          <b>${positive ? '+' : ''}${amount.toFixed(0)}</b>
        </article>`;
    }).join('') : '<div class="credit-empty">暂无积分记录</div>';
  }

  $('#recentRows').innerHTML = rentals.length ? rentals.slice(0, 20).map(item => {
    const paused = item.rawStatus === 'paused' || item.status === '已到期暂停';
    const grace = item.graceDaysLeft;
    const statusHtml = paused
      ? `<span class="badge warn">已到期暂停${grace != null ? `（${grace} 天后回收）` : ''}</span>`
      : `<span class="badge good">${esc(item.status || '已租赁')}</span>`;
    const action = paused
      ? '<span class="muted">续费后恢复</span>'
      : (item.fromServer ? `<button type="button" class="outline-btn js-edit-record" data-id="${esc(item.id)}">修改</button>` : '<span class="muted">-</span>');
    return `
    <tr>
      <td>${esc(item.fullDomain)}</td>
      <td>${esc(item.recordType || '-')}</td>
      <td class="mono">${esc(item.recordValue || '-')}</td>
      <td>${statusHtml}</td>
      <td>${esc(String(item.expiresAt || '-').slice(0, 10))}</td>
      <td>${action}</td>
    </tr>`;
  }).join('') : '<tr><td colspan="6" class="empty-cell">暂无数据</td></tr>';

}

function switchAuth(mode) {
  const isLogin = mode === 'login';
  $('#loginTab').classList.toggle('active', isLogin);
  $('#registerTab').classList.toggle('active', !isLogin);
  $('#loginForm').classList.toggle('hidden', !isLogin);
  $('#registerForm').classList.toggle('hidden', isLogin);
  setMessage('#loginMsg', '');
  setMessage('#registerMsg', '');
}

function showAuth() {
  $('#authView').classList.remove('hidden');
  $('#rentView').classList.add('hidden');
  closeSidebar();
  loadCaptcha();
}

function showRent() {
  $('#authView').classList.add('hidden');
  $('#rentView').classList.remove('hidden');
  $('#tenantName').textContent = state.tenant.name || state.tenant.username;
  renderDashboard();
  loadTenantRecords().then(() => renderDashboard()).catch(() => {});
  loadCredits().catch(() => setMessage('#rechargeMsg', '积分同步失败，请稍后刷新或联系管理员。', 'bad'));
  loadCreditLogs().catch(() => {});
  if (!state.domains.length) loadCatalog().catch(showCatalogError);
}

function getSelectedDomain() {
  return state.domains.find(domain => domain.id === state.selectedDomainId);
}

function calcPrice() {
  const months = parseInt($('#monthsSelect').value, 10) || 1;
  const domain = getSelectedDomain();
  const monthPrice = parseFloat(domain?.pricePerMonth ?? domain?.plans?.[0]?.price ?? 29);
  return Number((monthPrice * months).toFixed(2));
}

function formatPrice(value) {
  const num = Number(value) || 0;
  return Number.isInteger(num) ? String(num) : num.toFixed(2);
}

function updatePrice() {
  $('#priceText').textContent = formatPrice(calcPrice());
}

function openRentModal() {
  $('#rentModal')?.classList.remove('hidden');
  $('#orderResult')?.classList.add('hidden');
  document.body.style.overflow = 'hidden';
}

function closeRentModal() {
  $('#rentModal')?.classList.add('hidden');
  document.body.style.overflow = '';
}

function openRecordModal(item) {
  if (!item) return;
  state.editingRecordId = item.id;
  const domainEl = $('#recordFullDomain');
  const typeEl = $('#recordTypeSelect');
  const valueEl = $('#recordValueInput');
  if (domainEl) domainEl.value = item.fullDomain || '';
  if (typeEl) typeEl.value = String(item.recordType || 'A').toUpperCase();
  if (valueEl) valueEl.value = item.recordValue || '';
  setMessage('#recordEditMsg', '');
  $('#recordModal')?.classList.remove('hidden');
  document.body.style.overflow = 'hidden';
}

function closeRecordModal() {
  $('#recordModal')?.classList.add('hidden');
  state.editingRecordId = '';
  document.body.style.overflow = '';
}

async function handleRecordEditSubmit(event) {
  event.preventDefault();
  const id = state.editingRecordId;
  if (!id) return;
  if (!state.tenant?.username) {
    setMessage('#recordEditMsg', '请先登录。', 'bad');
    return;
  }
  const type = String($('#recordTypeSelect').value || 'A').toUpperCase();
  const value = String($('#recordValueInput').value || '').trim();
  if (value === '') {
    setMessage('#recordEditMsg', '请填写解析目标。', 'bad');
    return;
  }
  try {
    setMessage('#recordEditMsg', '正在保存...', '');
    const res = await api('/api/public/tenant-records/' + encodeURIComponent(id), {
      method: 'PATCH',
      body: JSON.stringify({ username: state.tenant.username, type, value })
    });
    const rec = res.record || {};
    closeRecordModal();
    await loadTenantRecords().catch(() => {});
    renderDashboard();
    showCard({
      type: 'success',
      title: '解析已更新',
      items: [
        { label: '域名', value: rec.fullDomain || '' },
        { label: '解析类型', value: rec.recordType || type },
        { label: '解析目标', value: rec.recordValue || value }
      ]
    });
  } catch (error) {
    setMessage('#recordEditMsg', error.message, 'bad');
    showCard({ type: 'error', title: '修改失败', message: error.message || '请稍后重试。' });
  }
}

function selectDomainForRent(domainId, jumpToRent = false) {
  if (!domainId) return;
  state.selectedDomainId = domainId;
  state.checkedHost = '';
  state.checkedDomainId = '';
  $('#domainSelect').value = domainId;
  setCheck('提交租赁时会自动查重。', '');
  renderDomains();
  if (jumpToRent) {
    openRentModal();
    setTimeout(() => $('#hostInput')?.focus(), 120);
  }
}

async function api(path, opts = {}) {
  const request = async target => {
    const headers = {
      'Content-Type': 'application/json',
      ...(opts.headers || {})
    };
    const tenantToken = state.sessionToken || getSessionToken();
    if (tenantToken) headers['X-Tenant-Token'] = tenantToken;
    const response = await fetch(target, {
      ...opts,
      headers
    });
    const text = await response.text();
    let data = {};
    try {
      data = text ? JSON.parse(text) : {};
    } catch {
      const error = new Error('服务器返回的数据格式无效');
      error.status = response.status;
      error.nonJson = true;
      throw error;
    }
    if (!response.ok) {
      const error = new Error(data.error || '请求失败');
      error.status = response.status;
      throw error;
    }
    return data;
  };
  try {
    return await request(path);
  } catch (error) {
    if ((error.status === 404 || error.nonJson) && path.startsWith('/api/')) {
      return request(`/api.php?route=${encodeURIComponent(path)}`);
    }
    throw error;
  }
}

function renderDomains() {
  if (!state.selectedDomainId && state.domains[0]) state.selectedDomainId = state.domains[0].id;

  $('#domainSelect').innerHTML = state.domains.map(domain => {
    return `<option value="${esc(domain.id)}">${esc(domain.domain)}</option>`;
  }).join('');

  $('#domainSelect').disabled = state.domains.length === 0;
  $('#domainSelect').value = state.selectedDomainId;
  updatePrice();
  renderDashboard();

  $('#domainGrid').innerHTML = state.domains.length ? state.domains.map(domain => {
    const price = parseFloat(domain.pricePerMonth ?? domain.plans?.[0]?.price ?? 29).toFixed(2);
    const active = domain.id === state.selectedDomainId ? ' active' : '';
    return `
      <article class="domain-card${active}" data-id="${esc(domain.id)}">
        <h3>${esc(domain.domain)}</h3>
        <div class="domain-meta">
          <span class="badge good">${platformName(domain.platform)}</span>
          <span class="badge">${esc(domain.group || '默认分组')}</span>
        </div>
        <div class="plans">
          <div class="plan">
            <strong><span>月租</span><span>￥${price}/月</span></strong>
            <p>${esc(domain.plans?.[0]?.desc || '按月出租，适合各类业务场景')}</p>
          </div>
        </div>
        <button class="pick-btn" type="button" data-id="${esc(domain.id)}">选择该域名</button>
      </article>`;
  }).join('') : '<div class="empty">暂无可租域名，请联系管理员上架域名。</div>';

  document.querySelectorAll('.domain-card,.pick-btn').forEach(el => {
    el.addEventListener('click', event => {
      event.preventDefault();
      event.stopPropagation();
      const id = event.currentTarget.dataset.id;
      selectDomainForRent(id, true);
    });
  });
}

function setCheck(message, type) {
  const el = $('#checkResult');
  el.textContent = message;
  el.className = `hint ${type}`;
}

async function loadCatalog() {
  $('#domainGrid').innerHTML = '<div class="empty">正在加载可租域名...</div>';
  const data = await api('/api/public/catalog');
  state.domains = data.domains || [];
  if (!state.domains.some(domain => domain.id === state.selectedDomainId)) {
    state.selectedDomainId = state.domains[0]?.id || '';
  }
  renderDomains();
}

function showCatalogError(error) {
  $('#domainGrid').innerHTML = `<div class="empty">${esc(error.message)}</div>`;
}

function isValidEmail(value) {
  return /^[a-z0-9._%+-]+@[a-z0-9-]+(\.[a-z0-9-]+)+$/i.test(String(value || '').trim());
}

async function handleRegister(event) {
  event.preventDefault();
  const formEl = event.currentTarget;
  const form = Object.fromEntries(new FormData(formEl).entries());
  const username = String(form.username || '').trim().toLowerCase();
  const password = String(form.password || '');
  const confirmPassword = String(form.confirmPassword || '');

  if (!isValidEmail(username)) {
    const msg = '用户名必须使用邮箱地址，例如 you@example.com。';
    setMessage('#registerMsg', msg, 'bad');
    showCard({ type: 'error', title: '注册失败', message: msg });
    return;
  }
  if (password.length < 6) {
    const msg = '密码至少 6 位。';
    setMessage('#registerMsg', msg, 'bad');
    showCard({ type: 'error', title: '注册失败', message: msg });
    return;
  }
  if (password !== confirmPassword) {
    const msg = '两次输入的密码不一致。';
    setMessage('#registerMsg', msg, 'bad');
    showCard({ type: 'error', title: '注册失败', message: msg });
    return;
  }

  const salt = randomHex();
  const account = {
    id: `tenant_${Date.now()}_${randomHex(4)}`,
    username,
    name: String(form.name || '').trim(),
    contact: String(form.contact || '').trim() || username,
    credits: 0,
    salt,
    passwordHash: await hashPassword(password, salt),
    createdAt: new Date().toISOString()
  };
  let remoteUser = null;
  let regToken = '';
  try {
    setMessage('#registerMsg', '正在注册...', '');
    const regData = await syncTenantUser({ ...account, password });
    remoteUser = regData?.user || null;
    regToken = regData?.sessionToken || '';
    if (!remoteUser) throw new Error('注册失败，请稍后重试。');
  } catch (error) {
    const msg = error.message || '注册失败，请稍后重试。';
    setMessage('#registerMsg', msg, 'bad');
    showCard({ type: 'error', title: '注册失败', message: msg });
    return;
  }
  setSession(normalizeAccount({ ...account, ...remoteUser }), regToken);
  formEl.reset();
  showRent();
  showCard({
    type: 'success',
    title: '注册成功',
    message: '欢迎使用，请牢记邮箱和密码。',
    items: [
      { label: '登录邮箱', value: username },
      { label: '初始积分', value: '0' },
      { label: '下一步', value: '先到「充值积分」充值，再租赁域名' }
    ]
  });
}

async function handleLogin(event) {
  event.preventDefault();
  const formEl = event.currentTarget;
  const form = Object.fromEntries(new FormData(formEl).entries());
  const username = String(form.username || '').trim().toLowerCase();
  const password = String(form.password || '');
  if (username === '' || password === '') {
    const msg = '请输入邮箱和密码。';
    setMessage('#loginMsg', msg, 'bad');
    showCard({ type: 'error', title: '登录失败', message: msg });
    return;
  }
  let remoteUser;
  let sessionToken = '';
  const captchaCode = String(form.captchaCode || '').trim();
  if (!captchaId || captchaCode === '') {
    const msg = '请输入图形验证码。';
    setMessage('#loginMsg', msg, 'bad');
    showCard({ type: 'error', title: '登录失败', message: msg });
    loadCaptcha();
    return;
  }
  try {
    setMessage('#loginMsg', '正在登录...', '');
    const loginData = await tenantLogin(username, password, captchaId, captchaCode);
    remoteUser = loginData?.user || null;
    sessionToken = loginData?.sessionToken || '';
  } catch (error) {
    const msg = error.message || '登录失败，请检查邮箱和密码。';
    setMessage('#loginMsg', msg, 'bad');
    showCard({ type: 'error', title: '登录失败', message: msg });
    loadCaptcha();
    return;
  }

  const salt = randomHex();
  const account = normalizeAccount({
    ...(remoteUser || {}),
    id: remoteUser?.id || `tenant_${Date.now()}_${randomHex(4)}`,
    username,
    salt,
    passwordHash: await hashPassword(password, salt),
    createdAt: remoteUser?.created_at || new Date().toISOString()
  });
  setSession(account, sessionToken);
  formEl.reset();
  showRent();
  showCard({
    type: 'success',
    title: '登录成功',
    items: [
      { label: '登录邮箱', value: account.username },
      { label: '积分余额', value: Number(account.credits || 0).toFixed(0) }
    ]
  });
}

function switchProfileTab(tab) {
  const isBase = tab === 'base';
  document.querySelectorAll('[data-profile-tab]').forEach(button => {
    button.classList.toggle('active', button.dataset.profileTab === tab);
  });
  $('#profileForm').classList.toggle('hidden', !isBase);
  $('#passwordForm').classList.toggle('hidden', isBase);
  setMessage('#profileMsg', '');
  setMessage('#passwordMsg', '');
}

async function handleProfileSave(event) {
  event.preventDefault();
  const name = $('#profileNameInput').value.trim();
  const phone = $('#profilePhoneInput').value.trim();
  const email = $('#profileEmailInput').value.trim();
  updateTenant({
    name: name || state.tenant.username,
    phone,
    email,
    contact: email || phone || ''
  });
  await updateTenantUserProfile(state.tenant);
  $('#tenantName').textContent = state.tenant.name || state.tenant.username;
  renderDashboard();
  setMessage('#profileMsg', '保存成功。', 'ok');
}

async function handlePasswordSave(event) {
  event.preventDefault();
  const formEl = event.currentTarget;
  const form = Object.fromEntries(new FormData(formEl).entries());
  const currentPassword = String(form.currentPassword || '');
  const newPassword = String(form.newPassword || '');
  const confirmPassword = String(form.confirmPassword || '');
  if (newPassword !== confirmPassword) {
    setMessage('#passwordMsg', '两次输入的新密码不一致。', 'bad');
    return;
  }
  const salt = randomHex(12);
  try {
    await changeTenantPassword(state.tenant.username, currentPassword, newPassword);
    updateTenant({
      salt,
      passwordHash: await hashPassword(newPassword, salt)
    });
  } catch (error) {
    setMessage('#passwordMsg', error.message || '当前密码错误。', 'bad');
    return;
  }
  formEl.reset();
  setMessage('#passwordMsg', '密码修改成功。', 'ok');
}

function handleAvatarChange(event) {
  const file = event.target.files?.[0];
  if (!file) return;
  if (!file.type.startsWith('image/')) {
    setMessage('#profileMsg', '请选择图片文件。', 'bad');
    event.target.value = '';
    return;
  }
  if (file.size > 1024 * 1024) {
    setMessage('#profileMsg', '头像图片不能超过 1MB。', 'bad');
    event.target.value = '';
    return;
  }
  const reader = new FileReader();
  reader.onload = () => {
    updateTenant({ avatar: String(reader.result || '') });
    renderDashboard();
    setMessage('#profileMsg', '头像已更新。', 'ok');
    event.target.value = '';
  };
  reader.onerror = () => setMessage('#profileMsg', '头像读取失败，请重新选择。', 'bad');
  reader.readAsDataURL(file);
}

function bindEvents() {
  $('#loginTab').addEventListener('click', () => switchAuth('login'));
  $('#registerTab').addEventListener('click', () => switchAuth('register'));
  $('#registerForm').addEventListener('submit', handleRegister);
  $('#loginForm').addEventListener('submit', handleLogin);
  $('#logoutBtn').addEventListener('click', () => {
    clearSession();
    showAuth();
  });
  $('#captchaImgBtn')?.addEventListener('click', loadCaptcha);
  $('#captchaCode')?.addEventListener('focus', () => {
    if (!captchaId) loadCaptcha();
  });
  $('#menuToggle').addEventListener('click', openSidebar);
  $('#sidebarMask')?.addEventListener('click', closeSidebar);
  window.addEventListener('keydown', event => {
    if (event.key === 'Escape') closeSidebar();
  });
  $('#fullscreenBtn').addEventListener('click', () => {
    if (!document.fullscreenElement && document.documentElement.requestFullscreen) {
      document.documentElement.requestFullscreen().catch(() => {});
    } else if (document.exitFullscreen) {
      document.exitFullscreen().catch(() => {});
    }
  });
  document.querySelectorAll('[data-panel]').forEach(el => {
    el.addEventListener('click', () => setActivePanel(el.dataset.panel));
  });
  document.querySelectorAll('[data-profile-tab]').forEach(button => {
    button.addEventListener('click', () => switchProfileTab(button.dataset.profileTab));
  });
  $('#profileForm').addEventListener('submit', handleProfileSave);
  $('#passwordForm').addEventListener('submit', handlePasswordSave);
  $('#avatarInput').addEventListener('change', handleAvatarChange);
  $('#noticeRefresh').addEventListener('click', () => { loadSiteSettings().catch(() => {}); setActivePanel('noticePanel'); });
  $('#historyRefresh').addEventListener('click', () => {
    renderDashboard();
    loadCreditLogs().catch(() => {});
  });
  $('#rechargeForm').addEventListener('submit', async event => {
    event.preventDefault();
    const amount = Number($('#rechargeAmount').value);
    if (!Number.isFinite(amount) || amount <= 0) {
      setMessage('#rechargeMsg', '请输入正确的充值积分数量。', 'bad');
      return;
    }
    const payWindow = window.open('about:blank', '_blank');
    if (payWindow) {
      payWindow.document.write('<!doctype html><title>正在打开支付</title><p style="font:16px sans-serif;padding:24px">正在创建支付订单...</p>');
      setTimeout(() => {
        if (!payWindow.closed && payWindow.location.href === 'about:blank') {
          payWindow.document.body.innerHTML = '<p style="font:16px sans-serif;padding:24px">服务器正在创建订单，请稍候；如果长时间没有跳转，请关闭窗口后重试。</p>';
        }
      }, 800);
    }
    try {
      setMessage('#rechargeMsg', '正在创建支付订单...', '');
      const order = await api('/api/public/recharge', {
        method: 'POST',
        body: JSON.stringify({
          amount,
          username: state.tenant.username,
          customer: state.tenant.name || state.tenant.username,
          contact: state.tenant.contact || ''
        })
      });
      $('#rechargeAmount').value = '';
      const recharges = readRecharges();
      recharges.unshift({
        tradeNo: order.tradeNo,
        tenantId: state.tenant.id,
        credits: Number(order.credits || amount),
        amount: Number(order.amount || amount),
        status: 'pending',
        createdAt: new Date().toISOString()
      });
      writeRecharges(recharges);
      setMessage('#rechargeMsg', '支付订单已创建，请在打开的付款页面完成支付。', 'ok');
      if (order.payUrl) {
        if (payWindow) {
          payWindow.location.href = order.payUrl;
        } else {
          window.location.href = order.payUrl;
        }
      } else {
        throw new Error('支付链接生成失败');
      }
    } catch (error) {
      if (payWindow) payWindow.close();
      setMessage('#rechargeMsg', error.message, 'bad');
    }
  });
  $('#redeemForm').addEventListener('submit', async event => {
    event.preventDefault();
    if (!state.tenant?.username) {
      setMessage('#redeemMsg', '请先登录后再兑换卡密。', 'bad');
      return;
    }
    const code = String($('#redeemCode').value || '').trim();
    if (!code) {
      setMessage('#redeemMsg', '请输入卡密。', 'bad');
      return;
    }
    try {
      setMessage('#redeemMsg', '正在兑换...', '');
      const result = await api('/api/public/redeem', {
        method: 'POST',
        body: JSON.stringify({ username: state.tenant.username, code })
      });
      $('#redeemCode').value = '';
      const credits = Number(result.credits ?? 0);
      const added = Number(result.added || 0);
      updateTenant({ credits });
      setMessage('#redeemMsg', `兑换成功，到账 ${added.toFixed(0)} 积分，当前 ${credits.toFixed(0)} 积分。`, 'ok');
      showCard({
        type: 'success',
        title: '卡密兑换成功',
        items: [
          { label: '兑换卡密', value: result.code || code },
          { label: '到账积分', value: `+${added.toFixed(0)}` },
          { label: '当前余额', value: credits.toFixed(0) }
        ]
      });
      renderDashboard();
      loadCreditLogs().catch(() => {});
    } catch (error) {
      setMessage('#redeemMsg', error.message, 'bad');
    }
  });
  $('#reloadBtn').addEventListener('click', () => loadCatalog().catch(showCatalogError));
  $('#domainSelect').addEventListener('change', event => {
    selectDomainForRent(event.target.value, false);
  });
  $$('[data-close-rent]').forEach(el => el.addEventListener('click', closeRentModal));
  $$('[data-close-record]').forEach(el => el.addEventListener('click', closeRecordModal));
  $('#recordEditForm')?.addEventListener('submit', handleRecordEditSubmit);
  $('#recentRows')?.addEventListener('click', event => {
    const btn = event.target.closest('.js-edit-record');
    if (!btn) return;
    const item = (state.tenantRecords || []).find(r => r.id === btn.dataset.id);
    if (item) openRecordModal(item);
  });
  $('#monthsSelect').addEventListener('change', updatePrice);
  $('#hostInput').addEventListener('input', () => {
    state.checkedHost = '';
    state.checkedDomainId = '';
    setCheck('提交租赁时会自动查重。', '');
  });
  $('#checkBtn').addEventListener('click', async () => {
    try {
      const host = $('#hostInput').value.trim().toLowerCase();
      const domainId = $('#domainSelect').value;
      if (!domainId) throw new Error('请先选择主域名。');
      const result = await api('/api/public/check', {
        method: 'POST',
        body: JSON.stringify({ domainId, host })
      });
      state.checkedHost = result.ok ? host : '';
      state.checkedDomainId = result.ok ? domainId : '';
      setCheck(result.reason, result.ok ? 'ok' : 'bad');
      if (!result.ok) {
        const selDomain = getSelectedDomain();
        showCard({
          type: 'error',
          title: '该前缀不可用',
          message: (result.reason || '此前缀已有解析记录') + '。请更换其他前缀。',
          items: [{ label: '查询域名', value: selDomain ? `${host}.${selDomain.domain}` : host }]
        });
      }
    } catch (error) {
      state.checkedHost = '';
      state.checkedDomainId = '';
      setCheck(error.message, 'bad');
    }
  });
  $('#rentForm').addEventListener('submit', handleRentSubmit);
}

async function handleRentSubmit(event) {
  event.preventDefault();
  let cardShown = false;
  try {
    if (!state.tenant) throw new Error('请先登录。');
    const data = Object.fromEntries(new FormData(event.currentTarget).entries());
    data.plan = 'standard';
    data.host = String(data.host || '').trim().toLowerCase();
    data.customer = String(state.tenant.name || state.tenant.username).trim();
    data.contact = state.tenant.contact || state.tenant.email || state.tenant.phone || state.tenant.username;

    if (!data.domainId) throw new Error('请先选择主域名。');
    setCheck('正在自动查重...', '');
    const checkResult = await api('/api/public/check', {
      method: 'POST',
      body: JSON.stringify({ domainId: data.domainId, host: data.host })
    });
    state.checkedHost = checkResult.ok ? data.host : '';
    state.checkedDomainId = checkResult.ok ? data.domainId : '';
    if (!checkResult.ok) {
      const reason = checkResult.reason || '此前缀已有解析记录';
      const selDomain = getSelectedDomain();
      const fullHost = selDomain ? `${data.host}.${selDomain.domain}` : data.host;
      setCheck(reason + '（无法下单，请更换前缀后重试）', 'bad');
      const hostEl = $('#hostInput');
      if (hostEl) { hostEl.focus(); hostEl.select(); }
      showCard({
        type: 'error',
        title: '该前缀不可用',
        message: reason + '。请更换其他前缀后重新提交。',
        items: [{ label: '查询域名', value: fullHost }]
      });
      cardShown = true;
      throw new Error(reason);
    }
    setCheck('查重通过，正在创建解析...', 'ok');
    const amount = calcPrice();
    let credits = Number(state.tenant.credits ?? 0);
    if (credits + 0.000001 < amount) {
      // 页面里的积分可能是旧缓存（刚充值、后台调账后未刷新），先用服务端最新积分复核一次再判定
      const remoteUser = await fetchTenantUser(state.tenant.username);
      if (remoteUser) {
        credits = Number(remoteUser.credits ?? credits);
        setSession({ ...state.tenant, ...remoteUser });
      }
    }
    if (credits + 0.000001 < amount) {
      closeRentModal();
      setActivePanel('orderPanel');
      throw new Error(`积分不足：当前积分 ${formatPrice(credits)}，本次租赁需要 ${formatPrice(amount)}。请先充值积分。`);
    }

    const order = await api('/api/public/orders', {
      method: 'POST',
      body: JSON.stringify({
        ...data,
        username: state.tenant.username
      })
    });
    const domain = getSelectedDomain();
    const fullDomain = domain ? `${data.host}.${domain.domain}` : data.host;
    // 到期时间以后端返回为准（后端写的是"到期日 23:59:59"）；
    // 本地兜底时用本地日期拼接，不能用 toISOString（UTC 会整体早一天）
    const localYmd = d => `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
    let expiresAtText = order.expiresAt ? String(order.expiresAt).slice(0, 10) : '';
    if (!expiresAtText) {
      const tmp = new Date();
      tmp.setMonth(tmp.getMonth() + (parseInt(data.months, 10) || 1));
      expiresAtText = localYmd(tmp);
    }
    const rentals = readRentals();
    rentals.unshift({
      id: order.tradeNo || `R${Date.now()}`,
      tenantId: state.tenant.id,
      fullDomain,
      host: data.host,
      domainId: data.domainId,
      recordType: data.recordType,
      recordValue: data.recordValue,
      status: '已租赁',
      amount,
      expiresAt: expiresAtText,
      createdAt: new Date().toISOString()
    });
    writeRentals(rentals);
    const nextCredits = Number(order.credits ?? (credits - amount));
    updateTenant({ credits: nextCredits });

    closeRentModal();
    $('#orderResult').classList.add('hidden');
    showCard({
      type: 'success',
      title: '租赁成功',
      items: [
        { label: '订单号', value: order.tradeNo || '-' },
        { label: '租用域名', value: fullDomain },
        { label: '租期', value: `${data.months} 个月` },
        { label: '到期时间', value: expiresAtText },
        { label: '扣除积分', value: formatPrice(amount) },
        { label: '剩余积分', value: formatPrice(nextCredits) }
      ]
    });
    state.checkedHost = '';
    state.checkedDomainId = '';
    setCheck('租赁已完成，如需继续租用请重新查重。', 'ok');
    await loadTenantRecords().catch(() => {});
    renderDashboard();
    await loadCreditLogs().catch(() => {});
    await loadCatalog();
  } catch (error) {
    setCheck(error.message, 'bad');
    if (!cardShown) {
      showCard({ type: 'error', title: '提示', message: error.message || '请稍后重试。' });
    }
  }
}

document.addEventListener('DOMContentLoaded', async () => {
  try {
    bindEvents();
    await loadSiteSettings();
    const initialAuthMode = window.location.pathname.replace(/\/+$/, '') === '/register' ? 'register' : 'login';
    switchAuth(initialAuthMode);
    state.tenant = getCurrentTenant();
    if (state.tenant && !state.sessionToken) {
      clearSession();
      showAuth();
      setMessage('#loginMsg', '登录状态已失效，请重新登录。', 'bad');
      return;
    }
    if (state.tenant) {
      const remoteUser = await fetchTenantUser(state.tenant.username);
      if (!remoteUser || remoteUser.status === 'disabled' || remoteUser.status === 'deleted') {
        clearSession();
        showAuth();
        return;
      }
      setSession({ ...state.tenant, ...remoteUser });
      showRent();
      applyRechargeReturn();
    } else {
      showAuth();
    }
  } finally {
    document.body.classList.remove('app-initializing');
  }
});

/* ============================ 动效增强（不影响业务逻辑） ============================ */
(function () {
  const reduceMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  const finePointer = window.matchMedia('(pointer: fine)').matches;
  if (reduceMotion) return;

  /* --- 按钮涟漪（事件委托，动态元素同样生效） --- */
  const RIPPLE_SEL = '.primary-btn,.pick-btn,.outline-btn,.icon-btn,.danger-btn';
  document.addEventListener('pointerdown', event => {
    const btn = event.target.closest && event.target.closest(RIPPLE_SEL);
    if (!btn || btn.disabled) return;
    const rect = btn.getBoundingClientRect();
    const size = Math.max(rect.width, rect.height);
    const span = document.createElement('span');
    span.className = 'm-ripple';
    span.style.width = span.style.height = size + 'px';
    span.style.left = (event.clientX - rect.left - size / 2) + 'px';
    span.style.top = (event.clientY - rect.top - size / 2) + 'px';
    btn.appendChild(span);
    setTimeout(() => span.remove(), 640);
  }, { passive: true });

  /* --- 卡片光斑跟随 --- */
  const GLOW_SEL = '.board-card,.stat-card,.quick-card,.domain-card';
  let glowRaf = null;
  let glowEl = null;
  let glowPoint = null;
  document.addEventListener('pointermove', event => {
    if (!finePointer) return;
    const el = event.target.closest && event.target.closest(GLOW_SEL);
    if (!el) return;
    glowEl = el;
    glowPoint = { x: event.clientX, y: event.clientY };
    if (glowRaf) return;
    glowRaf = requestAnimationFrame(() => {
      glowRaf = null;
      if (!glowEl || !glowPoint) return;
      const rect = glowEl.getBoundingClientRect();
      if (!rect.width || !rect.height) return;
      glowEl.style.setProperty('--mx', (((glowPoint.x - rect.left) / rect.width) * 100).toFixed(1) + '%');
      glowEl.style.setProperty('--my', (((glowPoint.y - rect.top) / rect.height) * 100).toFixed(1) + '%');
    });
  }, { passive: true });

  /* --- 顶栏滚动阴影 --- */
  const topbar = document.querySelector('.app-topbar');
  if (topbar) {
    const sync = () => topbar.classList.toggle('scrolled', (window.scrollY || 0) > 6);
    window.addEventListener('scroll', sync, { passive: true });
    sync();
  }

  /* --- 面板切换错峰入场 --- */
  function stagger(scope) {
    if (!scope) return;
    Array.prototype.slice.call(scope.children, 0, 8).forEach((child, index) => {
      child.style.animation = 'none';
      void child.offsetWidth;
      child.style.animation = 'mFadeUp .5s var(--m-ease) both';
      child.style.animationDelay = (index * 0.045).toFixed(3) + 's';
    });
  }
  document.querySelectorAll('.nav-item').forEach(item => {
    item.addEventListener('click', () => {
      window.setTimeout(() => stagger(document.querySelector('.panel-section.active')), 30);
    });
  });
  window.setTimeout(() => stagger(document.querySelector('.panel-section.active')), 260);
})();
