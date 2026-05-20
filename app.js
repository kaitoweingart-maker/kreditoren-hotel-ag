/*
 * Kreditoren Hotel AG — Browser-only Tool
 * Vanilla JS, AES-GCM-verschlüsselter localStorage, PIN-Login.
 * Daten verlassen das Gerät nicht.
 */

/* ===== Konstanten ===== */
const PIN_LENGTH = 4;
const KST_OPTIONS = [
  { id: 1, label: 'KST 1 — prizeotel Affoltern' },
  { id: 2, label: 'KST 2 — Chalet Swiss (Interlaken)' },
  { id: 3, label: 'KST 3 — Mulin (Brigels)' },
  { id: 9, label: 'KST 9 — diverse' },
];
const STATUS_OPTIONS = [
  { id: 'offen',    label: 'Offen' },
  { id: 'geplant',  label: 'Geplant' },
  { id: 'bezahlt',  label: 'Bezahlt' },
];

/* ===== Crypto layer (Web Crypto API) ===== */
const Crypto = {
  enc: new TextEncoder(),
  dec: new TextDecoder(),

  async deriveKey(pin, salt) {
    const baseKey = await crypto.subtle.importKey(
      'raw', this.enc.encode(pin), 'PBKDF2', false, ['deriveKey']
    );
    return crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt, iterations: 150000, hash: 'SHA-256' },
      baseKey,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    );
  },

  async encrypt(key, plaintext) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, this.enc.encode(plaintext));
    return this.b64({ iv: Array.from(iv), ct: Array.from(new Uint8Array(ct)) });
  },

  async decrypt(key, payload) {
    const { iv, ct } = this.unb64(payload);
    const pt = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: new Uint8Array(iv) }, key, new Uint8Array(ct)
    );
    return this.dec.decode(pt);
  },

  b64(obj) { return btoa(JSON.stringify(obj)); },
  unb64(s) { return JSON.parse(atob(s)); },

  randomSalt() {
    return crypto.getRandomValues(new Uint8Array(16));
  },
};

/* ===== Auth ===== */
const Auth = {
  STORAGE_KEYS: {
    salt: 'kr_salt',
    magic: 'kr_magic',
    attempts: 'kr_attempts',
    pinChangedAt: 'kr_pinchanged',
  },
  MAGIC_PLAIN: 'KREDITOREN_HOTEL_AG_2026',
  MAX_ATTEMPTS: 5,
  IDLE_MS: 15 * 60 * 1000,
  key: null,

  isSetup() { return !!localStorage.getItem(this.STORAGE_KEYS.salt); },

  getSalt() {
    const s = localStorage.getItem(this.STORAGE_KEYS.salt);
    if (!s) return null;
    return new Uint8Array(JSON.parse(s));
  },

  setSalt(salt) {
    localStorage.setItem(this.STORAGE_KEYS.salt, JSON.stringify(Array.from(salt)));
  },

  attempts() {
    return parseInt(localStorage.getItem(this.STORAGE_KEYS.attempts) || '0', 10);
  },
  recordFail() {
    const a = this.attempts() + 1;
    localStorage.setItem(this.STORAGE_KEYS.attempts, String(a));
    if (a >= this.MAX_ATTEMPTS) this.detonate();
    return a;
  },
  detonate() {
    Store.clearAll();
    try { sessionStorage.setItem('kr_detonated', '1'); } catch (_) {}
    setTimeout(() => location.reload(), 50);
  },
  resetFails() {
    localStorage.removeItem(this.STORAGE_KEYS.attempts);
  },

  async setupPin(pin) {
    const salt = Crypto.randomSalt();
    const key = await Crypto.deriveKey(pin, salt);
    const magic = await Crypto.encrypt(key, this.MAGIC_PLAIN);
    this.setSalt(salt);
    localStorage.setItem(this.STORAGE_KEYS.magic, magic);
    localStorage.setItem(this.STORAGE_KEYS.pinChangedAt, new Date().toISOString());
    this.key = key;
    return key;
  },

  async verifyPin(pin) {
    const salt = this.getSalt();
    if (!salt) return false;
    const magic = localStorage.getItem(this.STORAGE_KEYS.magic);
    if (!magic) return false;
    try {
      const key = await Crypto.deriveKey(pin, salt);
      const plain = await Crypto.decrypt(key, magic);
      if (plain === this.MAGIC_PLAIN) {
        this.key = key;
        this.resetFails();
        return true;
      }
    } catch (_) { /* wrong PIN */ }
    this.recordFail();
    return false;
  },

  async changePin(oldPin, newPin) {
    if (!await this.verifyPin(oldPin)) throw new Error('Aktuelle PIN falsch');
    const dump = await Store.exportPlain();
    await this.setupPin(newPin);
    await Store.importPlain(dump);
  },

  lock() {
    this.key = null;
    App.locked = true;
    showLogin();
  },
};

/* ===== Store (encrypted) ===== */
const Store = {
  CACHE: {},
  STORES: ['kreditoren', 'settings', 'counters'],

  storageKey(name) { return 'kr_' + name; },

  async loadAll() {
    for (const name of this.STORES) {
      this.CACHE[name] = await this.load(name);
    }
    if (!this.CACHE.counters) this.CACHE.counters = {};
    if (!this.CACHE.settings) this.CACHE.settings = { autoLock: 15 };
  },

  async load(name) {
    const raw = localStorage.getItem(this.storageKey(name));
    if (!raw) return name === 'counters' || name === 'settings' ? null : [];
    try {
      const pt = await Crypto.decrypt(Auth.key, raw);
      return JSON.parse(pt);
    } catch (e) {
      console.error('Decrypt failed', name, e);
      return name === 'counters' || name === 'settings' ? null : [];
    }
  },

  async save(name, data) {
    this.CACHE[name] = data;
    const pt = JSON.stringify(data);
    const ct = await Crypto.encrypt(Auth.key, pt);
    localStorage.setItem(this.storageKey(name), ct);
  },

  get(name) { return this.CACHE[name]; },

  nextId(prefix) {
    const c = this.CACHE.counters || {};
    const year = new Date().getFullYear();
    const key = `${prefix}-${year}`;
    c[key] = (c[key] || 0) + 1;
    this.save('counters', c);
    return `${prefix}-${year}-${String(c[key]).padStart(4, '0')}`;
  },

  async exportPlain() {
    const out = {};
    for (const name of this.STORES) out[name] = this.CACHE[name];
    return out;
  },

  async importPlain(data) {
    for (const name of this.STORES) {
      if (data[name] !== undefined) await this.save(name, data[name]);
    }
  },

  exportEncryptedBackup() {
    const payload = {
      version: 1,
      app: 'kreditoren-hotel-ag',
      exportedAt: new Date().toISOString(),
      salt: localStorage.getItem(Auth.STORAGE_KEYS.salt),
      magic: localStorage.getItem(Auth.STORAGE_KEYS.magic),
      pinChangedAt: localStorage.getItem(Auth.STORAGE_KEYS.pinChangedAt),
    };
    for (const name of this.STORES) {
      payload[name] = localStorage.getItem(this.storageKey(name));
    }
    return payload;
  },

  importEncryptedBackup(payload) {
    if (payload.salt) localStorage.setItem(Auth.STORAGE_KEYS.salt, payload.salt);
    if (payload.magic) localStorage.setItem(Auth.STORAGE_KEYS.magic, payload.magic);
    if (payload.pinChangedAt) localStorage.setItem(Auth.STORAGE_KEYS.pinChangedAt, payload.pinChangedAt);
    for (const name of this.STORES) {
      if (payload[name]) localStorage.setItem(this.storageKey(name), payload[name]);
    }
  },

  clearAll() {
    for (const name of this.STORES) localStorage.removeItem(this.storageKey(name));
    Object.values(Auth.STORAGE_KEYS).forEach(k => localStorage.removeItem(k));
    this.CACHE = {};
  },
};

/* ===== App State ===== */
const App = {
  currentView: 'dashboard',
  searchTerm: '',
  filters: { status: 'all', kst: 'all' },
  idleTimer: null,
  locked: true,
};

/* ===== Utilities ===== */
const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => Array.from(r.querySelectorAll(s));

function el(tag, attrs = {}, ...children) {
  const e = document.createElement(tag);
  Object.entries(attrs).forEach(([k, v]) => {
    if (v === null || v === undefined) return;
    if (k === 'className') e.className = v;
    else if (k === 'html') e.innerHTML = v;
    else if (k.startsWith('on') && typeof v === 'function') e.addEventListener(k.slice(2).toLowerCase(), v);
    else if (k === 'dataset') Object.entries(v).forEach(([dk, dv]) => e.dataset[dk] = dv);
    else if (typeof v === 'boolean') { if (v) e.setAttribute(k, ''); }
    else e.setAttribute(k, v);
  });
  for (const c of children.flat()) {
    if (c === null || c === undefined || c === false) continue;
    e.appendChild(c.nodeType ? c : document.createTextNode(String(c)));
  }
  return e;
}

function chf(v, opts = {}) {
  if (v === null || v === undefined || isNaN(v)) return '–';
  const { sign = false, decimals = 2 } = opts;
  const n = Number(v);
  const s = new Intl.NumberFormat('de-CH', { minimumFractionDigits: decimals, maximumFractionDigits: decimals }).format(Math.abs(n));
  const pre = n < 0 ? '−' : (sign && n > 0 ? '+' : '');
  return `${pre}CHF ${s}`;
}
function num(v, decimals = 0) {
  if (v === null || v === undefined || isNaN(v)) return '–';
  return new Intl.NumberFormat('de-CH', { minimumFractionDigits: decimals, maximumFractionDigits: decimals }).format(Number(v));
}
function fmtDate(s) {
  if (!s) return '–';
  const d = new Date(s);
  if (isNaN(d.getTime())) return '–';
  return d.toLocaleDateString('de-CH');
}
function daysUntil(s) {
  if (!s) return null;
  const d = new Date(s);
  if (isNaN(d.getTime())) return null;
  return Math.ceil((d - Date.now()) / 86400000);
}
function todayISO() { return new Date().toISOString().slice(0, 10); }
function uid() { return crypto.randomUUID(); }
function kstLabel(id) { return (KST_OPTIONS.find(k => k.id === Number(id)) || {}).label || '–'; }
function statusLabel(id) { return (STATUS_OPTIONS.find(s => s.id === id) || {}).label || id; }

function showToast(msg, kind = 'ok') {
  const t = $('#toast');
  t.textContent = msg;
  t.className = 'toast show ' + kind;
  setTimeout(() => t.classList.remove('show'), 2400);
}

function openModal(content) {
  const m = $('#modal');
  $('#modalContent').innerHTML = '';
  if (typeof content === 'string') $('#modalContent').innerHTML = content;
  else $('#modalContent').appendChild(content);
  m.showModal();
}
function closeModal() { $('#modal').close(); }

/* ===== Bootstrap ===== */
function ensureBootstrapped() {
  if (Auth.isSetup()) return true;
  const b = window.__PIN_BOOTSTRAP__;
  if (!b || !b.salt || !b.magic) return false;
  localStorage.setItem(Auth.STORAGE_KEYS.salt, JSON.stringify(b.salt));
  localStorage.setItem(Auth.STORAGE_KEYS.magic, b.magic);
  return true;
}

/* ===== Login Flow ===== */
function showLogin() {
  $('#appShell').classList.add('hidden');
  $('#loginScreen').classList.remove('hidden');
  const sub = $('#loginSub');
  const detonated = (() => { try { return sessionStorage.getItem('kr_detonated') === '1'; } catch (_) { return false; } })();
  if (detonated) {
    sub.textContent = 'Datenbank wurde nach zu vielen Fehlversuchen gelöscht.';
    try { sessionStorage.removeItem('kr_detonated'); } catch (_) {}
  } else if (!Auth.isSetup()) {
    sub.textContent = 'Nicht initialisiert — bootstrap-pin.js im Terminal ausführen.';
    $('#loginSubmit').disabled = true;
    return;
  } else {
    sub.textContent = `Bitte ${PIN_LENGTH}-stelligen PIN eingeben`;
  }
  $('#loginSubmit').disabled = false;
  clearPinInputs();
  setTimeout(() => $('.pin-row input[data-i="0"]')?.focus(), 50);
}

function clearPinInputs() {
  $$('.pin-row input').forEach(i => i.value = '');
  $('#loginMsg').textContent = '';
  $('#loginMsg').className = 'login-msg';
}

function readPinInputs() {
  return $$('.pin-row input').map(i => i.value).join('');
}

function keypadInsertDigit(d) {
  const inputs = $$('.pin-row input');
  for (let i = 0; i < inputs.length; i++) {
    if (!inputs[i].value) {
      inputs[i].value = d;
      const next = inputs[i + 1];
      if (next) next.focus(); else inputs[i].blur();
      if (i === inputs.length - 1) $('#pinForm').requestSubmit();
      return;
    }
  }
}
function keypadBackspace() {
  const inputs = $$('.pin-row input');
  for (let i = inputs.length - 1; i >= 0; i--) {
    if (inputs[i].value) {
      inputs[i].value = '';
      inputs[i].focus();
      return;
    }
  }
}
function setupKeypadHandlers() {
  const pad = $('#pinKeypad');
  if (!pad) return;
  pad.addEventListener('click', e => {
    const btn = e.target.closest('button.key');
    if (!btn) return;
    if (btn.dataset.digit) keypadInsertDigit(btn.dataset.digit);
    else if (btn.dataset.action === 'backspace') keypadBackspace();
    else if (btn.dataset.action === 'submit') $('#pinForm').requestSubmit();
  });
}

function setupPinHandlers() {
  setupKeypadHandlers();
  const inputs = $$('.pin-row input');
  inputs.forEach((inp, idx) => {
    inp.addEventListener('input', () => {
      inp.value = inp.value.replace(/\D/g, '').slice(0, 1);
      if (inp.value && idx < inputs.length - 1) inputs[idx + 1].focus();
      if (idx === inputs.length - 1 && readPinInputs().length === PIN_LENGTH) {
        $('#pinForm').requestSubmit();
      }
    });
    inp.addEventListener('keydown', e => {
      if (e.key === 'Backspace' && !inp.value && idx > 0) inputs[idx - 1].focus();
      if (e.key === 'ArrowLeft' && idx > 0) inputs[idx - 1].focus();
      if (e.key === 'ArrowRight' && idx < inputs.length - 1) inputs[idx + 1].focus();
    });
    inp.addEventListener('paste', e => {
      e.preventDefault();
      const txt = (e.clipboardData.getData('text') || '').replace(/\D/g, '').slice(0, PIN_LENGTH);
      [...txt].forEach((c, i) => { if (inputs[i]) inputs[i].value = c; });
      const last = Math.min(txt.length, inputs.length) - 1;
      if (last >= 0) inputs[Math.min(last + 1, inputs.length - 1)].focus();
      if (txt.length === PIN_LENGTH) $('#pinForm').requestSubmit();
    });
  });

  $('#pinForm').addEventListener('submit', async e => {
    e.preventDefault();
    const pin = readPinInputs();
    if (pin.length !== PIN_LENGTH) {
      $('#loginMsg').textContent = `Bitte ${PIN_LENGTH} Ziffern eingeben.`;
      return;
    }
    if (!Auth.isSetup()) { $('#loginMsg').textContent = 'Nicht initialisiert.'; return; }
    const ok = await Auth.verifyPin(pin);
    if (ok) {
      await unlockAndShow();
    } else {
      const tries = Auth.MAX_ATTEMPTS - Auth.attempts();
      if (tries <= 0) return;
      $('#loginMsg').textContent = `Falscher Code – noch ${tries} Versuch${tries === 1 ? '' : 'e'}. Bei 0 wird die Datenbank gelöscht.`;
      $('#pinRow').classList.add('shake');
      setTimeout(() => $('#pinRow').classList.remove('shake'), 500);
      clearPinInputs();
      $('.pin-row input[data-i="0"]').focus();
    }
  });

  $('#forgotBtn').addEventListener('click', () => {
    const wizard = el('div', {},
      el('h3', {}, 'PIN vergessen – Backup wiederherstellen'),
      el('p', { className: 'small' }, 'Wenn Sie eine Backup-Datei heruntergeladen haben, können Sie diese mit der damals verwendeten PIN hochladen. Ohne Backup sind die Daten unwiderruflich verloren.'),
      el('input', { type: 'file', accept: '.json', id: 'restoreFile', className: 'mt-2' }),
      el('div', { className: 'form-actions' },
        el('button', { className: 'btn', onClick: closeModal }, 'Abbrechen'),
        el('button', { className: 'btn primary', onClick: async () => {
          const f = $('#restoreFile').files[0];
          if (!f) { showToast('Keine Datei gewählt', 'err'); return; }
          try {
            const txt = await f.text();
            const data = JSON.parse(txt);
            if (data.version !== 1 || !data.salt) { showToast('Backup-Format ungültig', 'err'); return; }
            Store.importEncryptedBackup(data);
            closeModal();
            showLogin();
            showToast('Backup geladen – jetzt mit ursprünglicher PIN anmelden');
          } catch (err) {
            showToast('Fehler beim Laden: ' + err.message, 'err');
          }
        }}, 'Hochladen')
      ),
      el('hr', { className: 'mt-2' }),
      el('p', { className: 'small mt-2' }, 'Vollständig zurücksetzen (alle Daten löschen):'),
      el('button', { className: 'btn danger', onClick: () => {
        if (confirm('Wirklich ALLE Daten und PIN löschen?')) {
          Store.clearAll();
          closeModal();
          showLogin();
          showToast('Alles gelöscht – Bootstrap erneut ausführen');
        }
      }}, 'Komplett zurücksetzen')
    );
    openModal(wizard);
  });
}

/* ===== Idle ===== */
function resetIdleTimer() {
  if (App.idleTimer) clearTimeout(App.idleTimer);
  const mins = Store.get('settings')?.autoLock ?? 15;
  if (mins <= 0) return;
  App.idleTimer = setTimeout(() => { Auth.lock(); showToast('Automatisch gesperrt'); }, mins * 60000);
}
function installIdleHandlers() {
  ['mousemove', 'keydown', 'click', 'touchstart'].forEach(ev =>
    document.addEventListener(ev, resetIdleTimer, { passive: true })
  );
}

/* ===== Unlock & Boot ===== */
async function unlockAndShow() {
  await Store.loadAll();
  App.locked = false;
  $('#loginScreen').classList.add('hidden');
  $('#appShell').classList.remove('hidden');
  resetIdleTimer();
  render();
}

/* ===== Render ===== */
function render() {
  $$('#mainNav .nav-btn').forEach(b => b.classList.toggle('active', b.dataset.view === App.currentView));
  const main = $('#app');
  main.innerHTML = '';
  switch (App.currentView) {
    case 'dashboard':  renderDashboard(main); break;
    case 'kreditoren': renderKreditoren(main); break;
    case 'plan':       renderPlan(main); break;
    case 'daten':      renderDaten(main); break;
  }
}

/* ===== Helpers für Datenzugriff ===== */
function allKreditoren() { return Store.get('kreditoren') || []; }
function filteredKreditoren() {
  const q = (App.searchTerm || '').trim().toLowerCase();
  return allKreditoren().filter(k => {
    if (App.filters.status !== 'all' && k.status !== App.filters.status) return false;
    if (App.filters.kst !== 'all' && Number(k.kst) !== Number(App.filters.kst)) return false;
    if (!q) return true;
    return (k.lieferant || '').toLowerCase().includes(q)
        || (k.rgNr || '').toLowerCase().includes(q)
        || (k.bemerkung || '').toLowerCase().includes(q);
  });
}

/* ===== View: Dashboard ===== */
function renderDashboard(root) {
  const list = allKreditoren();
  const offen    = list.filter(k => k.status === 'offen');
  const geplant  = list.filter(k => k.status === 'geplant');
  const bezahlt  = list.filter(k => k.status === 'bezahlt');
  const sum = arr => arr.reduce((a, k) => a + Number(k.betrag || 0), 0);
  const ueberfaellig = list.filter(k => k.status !== 'bezahlt' && daysUntil(k.faellig) !== null && daysUntil(k.faellig) < 0);
  const dieseWoche   = list.filter(k => k.status !== 'bezahlt' && (daysUntil(k.faellig) ?? 999) >= 0 && (daysUntil(k.faellig) ?? 999) <= 7);

  const kpis = el('div', { className: 'kpi-grid' },
    kpi('Offen', chf(sum(offen)), `${offen.length} Positionen`, 'negative'),
    kpi('Geplant', chf(sum(geplant)), `${geplant.length} Positionen`, 'warn'),
    kpi('Bezahlt', chf(sum(bezahlt)), `${bezahlt.length} Positionen`, 'positive'),
    kpi('Überfällig', chf(sum(ueberfaellig)), `${ueberfaellig.length} Positionen`, ueberfaellig.length ? 'negative' : ''),
    kpi('Fällig ≤ 7 Tage', chf(sum(dieseWoche)), `${dieseWoche.length} Positionen`, dieseWoche.length ? 'warn' : ''),
  );

  // KST-Verteilung (nur offen + geplant)
  const offenGeplant = list.filter(k => k.status !== 'bezahlt');
  const byKst = KST_OPTIONS.map(k => ({
    label: k.label,
    sum:   sum(offenGeplant.filter(x => Number(x.kst) === k.id)),
    count: offenGeplant.filter(x => Number(x.kst) === k.id).length,
  }));
  const kstCard = el('div', { className: 'card' },
    el('h2', {}, 'Verteilung nach Kostenstelle (offen + geplant)'),
    el('table', { className: 'data-table' },
      el('thead', {}, el('tr', {},
        el('th', {}, 'Kostenstelle'), el('th', { className: 'right' }, 'Anzahl'), el('th', { className: 'right' }, 'Betrag')
      )),
      el('tbody', {}, ...byKst.map(r => el('tr', {},
        el('td', {}, r.label),
        el('td', { className: 'right' }, String(r.count)),
        el('td', { className: 'right mono' }, chf(r.sum)),
      )))
    )
  );

  // Nächste fällige Rechnungen
  const naechste = list
    .filter(k => k.status !== 'bezahlt' && k.faellig)
    .sort((a, b) => new Date(a.faellig) - new Date(b.faellig))
    .slice(0, 10);
  const naechsteCard = el('div', { className: 'card' },
    el('h2', {}, 'Nächste fällige Rechnungen'),
    naechste.length === 0
      ? el('p', { className: 'muted' }, 'Keine offenen Rechnungen.')
      : el('table', { className: 'data-table' },
          el('thead', {}, el('tr', {},
            el('th', {}, 'Fällig'),
            el('th', {}, 'Lieferant'),
            el('th', {}, 'RG-Nr'),
            el('th', {}, 'KST'),
            el('th', {}, 'Status'),
            el('th', { className: 'right' }, 'Betrag'),
          )),
          el('tbody', {}, ...naechste.map(k => {
            const due = daysUntil(k.faellig);
            const dueClass = due < 0 ? 'badge-danger' : (due <= 7 ? 'badge-warn' : '');
            return el('tr', {},
              el('td', {}, el('span', { className: 'badge ' + dueClass }, fmtDate(k.faellig))),
              el('td', {}, k.lieferant || '–'),
              el('td', {}, k.rgNr || '–'),
              el('td', {}, 'KST ' + (k.kst ?? '–')),
              el('td', {}, statusLabel(k.status)),
              el('td', { className: 'right mono' }, chf(k.betrag)),
            );
          }))
        )
  );

  root.appendChild(kpis);
  root.appendChild(el('div', { className: 'two-col' }, kstCard, naechsteCard));
}

function kpi(label, value, sub, kind = '') {
  return el('div', { className: 'kpi ' + kind },
    el('div', { className: 'kpi-label' }, label),
    el('div', { className: 'kpi-value' }, value),
    sub ? el('div', { className: 'kpi-sub' }, sub) : null,
  );
}

/* ===== View: Kreditoren ===== */
function renderKreditoren(root) {
  const toolbar = el('div', { className: 'toolbar' },
    el('button', { className: 'btn primary', onClick: () => editKreditor(null) }, '+ Neuer Kreditor'),
    el('select', { id: 'filterStatus', onChange: e => { App.filters.status = e.target.value; render(); } },
      el('option', { value: 'all' }, 'Alle Status'),
      ...STATUS_OPTIONS.map(s => el('option', { value: s.id, selected: App.filters.status === s.id }, s.label)),
    ),
    el('select', { id: 'filterKst', onChange: e => { App.filters.kst = e.target.value; render(); } },
      el('option', { value: 'all' }, 'Alle KST'),
      ...KST_OPTIONS.map(k => el('option', { value: String(k.id), selected: String(App.filters.kst) === String(k.id) }, k.label)),
    ),
    el('span', { className: 'muted small' }, `${filteredKreditoren().length} von ${allKreditoren().length}`),
  );

  const rows = filteredKreditoren()
    .sort((a, b) => new Date(a.faellig || '9999') - new Date(b.faellig || '9999'));

  const sumGefiltert = rows.reduce((a, k) => a + Number(k.betrag || 0), 0);

  const table = el('table', { className: 'data-table' },
    el('thead', {}, el('tr', {},
      el('th', {}, 'Fällig'),
      el('th', {}, 'Lieferant'),
      el('th', {}, 'RG-Nr'),
      el('th', {}, 'RG-Datum'),
      el('th', {}, 'KST'),
      el('th', {}, 'Status'),
      el('th', {}, 'Geplant'),
      el('th', { className: 'right' }, 'Betrag'),
      el('th', {}, ''),
    )),
    el('tbody', {}, ...rows.map(k => {
      const due = daysUntil(k.faellig);
      const dueClass = k.status === 'bezahlt' ? '' : (due < 0 ? 'badge-danger' : (due !== null && due <= 7 ? 'badge-warn' : ''));
      return el('tr', { dataset: { id: k.id } },
        el('td', {}, el('span', { className: 'badge ' + dueClass }, fmtDate(k.faellig))),
        el('td', {}, k.lieferant || '–'),
        el('td', {}, k.rgNr || '–'),
        el('td', {}, fmtDate(k.rgDatum)),
        el('td', {}, 'KST ' + (k.kst ?? '–')),
        el('td', {}, statusBadge(k.status)),
        el('td', {}, fmtDate(k.zahldatum)),
        el('td', { className: 'right mono' }, chf(k.betrag)),
        el('td', { className: 'row-actions' },
          el('button', { className: 'btn-icon', title: 'Bearbeiten', onClick: () => editKreditor(k.id) }, '✎'),
          el('button', { className: 'btn-icon', title: 'Löschen', onClick: () => deleteKreditor(k.id) }, '🗑'),
        ),
      );
    })),
    el('tfoot', {}, el('tr', {},
      el('td', { colspan: 7, className: 'right' }, 'Summe gefiltert:'),
      el('td', { className: 'right mono' }, chf(sumGefiltert)),
      el('td', {}, ''),
    ))
  );

  root.appendChild(toolbar);
  root.appendChild(el('div', { className: 'card' },
    rows.length === 0
      ? el('p', { className: 'muted' }, 'Keine Einträge — über "+ Neuer Kreditor" oder Datenimport hinzufügen.')
      : table
  ));
}

function statusBadge(status) {
  const cls = status === 'bezahlt' ? 'badge-success'
            : status === 'geplant' ? 'badge-info'
            : 'badge-warn';
  return el('span', { className: 'badge ' + cls }, statusLabel(status));
}

function editKreditor(id) {
  const list = allKreditoren();
  const k = id ? list.find(x => x.id === id) : null;
  const isNew = !k;
  const draft = k ? { ...k } : {
    id: Store.nextId('KR'),
    lieferant: '',
    rgNr: '',
    rgDatum: todayISO(),
    faellig: todayISO(),
    betrag: 0,
    kst: 1,
    iban: '',
    status: 'offen',
    zahldatum: '',
    bemerkung: '',
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
  };

  const form = el('div', {},
    el('h3', {}, isNew ? 'Neuer Kreditor' : `Bearbeiten: ${k.lieferant || k.id}`),
    el('div', { className: 'form-grid' },
      field('Lieferant',    'lieferant',  'text',   draft.lieferant),
      field('Rechnungs-Nr', 'rgNr',       'text',   draft.rgNr),
      field('Rechnungsdatum','rgDatum',   'date',   draft.rgDatum),
      field('Fälligkeit',   'faellig',    'date',   draft.faellig),
      field('Betrag CHF',   'betrag',     'number', draft.betrag, { step: '0.01' }),
      selectField('Kostenstelle', 'kst', KST_OPTIONS.map(k => ({ value: String(k.id), label: k.label })), String(draft.kst)),
      field('IBAN',         'iban',       'text',   draft.iban),
      selectField('Status', 'status', STATUS_OPTIONS.map(s => ({ value: s.id, label: s.label })), draft.status),
      field('Geplantes Zahldatum', 'zahldatum', 'date', draft.zahldatum),
    ),
    el('label', { className: 'form-row' },
      el('span', {}, 'Bemerkung'),
      el('textarea', { id: 'f_bemerkung', rows: 3 }, draft.bemerkung || '')
    ),
    el('div', { className: 'form-actions' },
      el('button', { className: 'btn', onClick: closeModal }, 'Abbrechen'),
      isNew ? null : el('button', { className: 'btn danger', onClick: () => { closeModal(); deleteKreditor(draft.id); }}, 'Löschen'),
      el('button', { className: 'btn primary', onClick: async () => {
        const upd = {
          ...draft,
          lieferant: $('#f_lieferant').value.trim(),
          rgNr:      $('#f_rgNr').value.trim(),
          rgDatum:   $('#f_rgDatum').value,
          faellig:   $('#f_faellig').value,
          betrag:    parseFloat($('#f_betrag').value) || 0,
          kst:       parseInt($('#f_kst').value, 10),
          iban:      $('#f_iban').value.trim(),
          status:    $('#f_status').value,
          zahldatum: $('#f_zahldatum').value || '',
          bemerkung: $('#f_bemerkung').value.trim(),
          updatedAt: new Date().toISOString(),
        };
        if (!upd.lieferant) { showToast('Lieferant ist Pflicht', 'err'); return; }
        const list = allKreditoren();
        const idx = list.findIndex(x => x.id === upd.id);
        if (idx >= 0) list[idx] = upd; else list.push(upd);
        await Store.save('kreditoren', list);
        closeModal();
        render();
        showToast(isNew ? 'Kreditor erstellt' : 'Gespeichert');
      }}, 'Speichern'),
    )
  );
  openModal(form);
}

function field(label, name, type, value, attrs = {}) {
  return el('label', { className: 'form-row' },
    el('span', {}, label),
    el('input', { id: 'f_' + name, type, value: value ?? '', ...attrs }),
  );
}
function selectField(label, name, options, selected) {
  return el('label', { className: 'form-row' },
    el('span', {}, label),
    el('select', { id: 'f_' + name },
      ...options.map(o => el('option', { value: o.value, selected: String(o.value) === String(selected) }, o.label))
    )
  );
}

async function deleteKreditor(id) {
  const list = allKreditoren();
  const k = list.find(x => x.id === id);
  if (!k) return;
  if (!confirm(`Kreditor "${k.lieferant || id}" wirklich löschen?`)) return;
  await Store.save('kreditoren', list.filter(x => x.id !== id));
  render();
  showToast('Gelöscht');
}

/* ===== View: Zahlungsplan ===== */
function renderPlan(root) {
  const offenGeplant = allKreditoren()
    .filter(k => k.status !== 'bezahlt')
    .sort((a, b) => {
      const da = a.zahldatum || a.faellig || '9999';
      const db = b.zahldatum || b.faellig || '9999';
      return new Date(da) - new Date(db);
    });

  // Gruppieren nach ISO-Woche (auf Basis Zahldatum geplant oder Fälligkeit)
  const buckets = new Map();
  for (const k of offenGeplant) {
    const ref = k.zahldatum || k.faellig;
    const key = ref ? weekLabel(ref) : 'Ohne Datum';
    if (!buckets.has(key)) buckets.set(key, []);
    buckets.get(key).push(k);
  }

  const totalOffen = offenGeplant
    .filter(k => k.status === 'offen')
    .reduce((a, k) => a + Number(k.betrag || 0), 0);
  const totalGeplant = offenGeplant
    .filter(k => k.status === 'geplant')
    .reduce((a, k) => a + Number(k.betrag || 0), 0);

  const headerCard = el('div', { className: 'card' },
    el('h2', {}, 'Zahlungsplan'),
    el('p', { className: 'muted small' }, 'Gruppiert nach KW basierend auf geplantem Zahldatum (sonst Fälligkeit). Status auf "geplant" oder "bezahlt" setzen über das Stift-Symbol.'),
    el('div', { className: 'flex-gap mt-1' },
      el('span', { className: 'pill pill-warn' }, 'Offen: ' + chf(totalOffen)),
      el('span', { className: 'pill pill-info' }, 'Geplant: ' + chf(totalGeplant)),
    )
  );
  root.appendChild(headerCard);

  if (buckets.size === 0) {
    root.appendChild(el('div', { className: 'card' }, el('p', { className: 'muted' }, 'Keine offenen oder geplanten Kreditoren.')));
    return;
  }

  for (const [label, items] of buckets.entries()) {
    const sum = items.reduce((a, k) => a + Number(k.betrag || 0), 0);
    const grp = el('div', { className: 'card' },
      el('div', { className: 'flex-between' },
        el('h2', {}, label),
        el('span', { className: 'mono', style: 'font-weight:600;' }, chf(sum) + ' · ' + items.length + ' Pos.'),
      ),
      el('table', { className: 'data-table' },
        el('thead', {}, el('tr', {},
          el('th', {}, 'Plan-Datum'),
          el('th', {}, 'Fällig'),
          el('th', {}, 'Lieferant'),
          el('th', {}, 'RG-Nr'),
          el('th', {}, 'KST'),
          el('th', {}, 'Status'),
          el('th', { className: 'right' }, 'Betrag'),
          el('th', {}, ''),
        )),
        el('tbody', {}, ...items.map(k => {
          const due = daysUntil(k.faellig);
          const dueClass = due < 0 ? 'badge-danger' : (due !== null && due <= 7 ? 'badge-warn' : '');
          return el('tr', {},
            el('td', {}, fmtDate(k.zahldatum)),
            el('td', {}, el('span', { className: 'badge ' + dueClass }, fmtDate(k.faellig))),
            el('td', {}, k.lieferant || '–'),
            el('td', {}, k.rgNr || '–'),
            el('td', {}, 'KST ' + (k.kst ?? '–')),
            el('td', {}, statusBadge(k.status)),
            el('td', { className: 'right mono' }, chf(k.betrag)),
            el('td', { className: 'row-actions' },
              k.status === 'offen' ? el('button', { className: 'btn-icon', title: 'Einplanen', onClick: () => quickPlan(k.id) }, '📅') : null,
              k.status !== 'bezahlt' ? el('button', { className: 'btn-icon', title: 'Als bezahlt markieren', onClick: () => markPaid(k.id) }, '✓') : null,
              el('button', { className: 'btn-icon', title: 'Bearbeiten', onClick: () => editKreditor(k.id) }, '✎'),
            ),
          );
        })),
      )
    );
    root.appendChild(grp);
  }
}

function weekLabel(isoDate) {
  const d = new Date(isoDate);
  if (isNaN(d.getTime())) return 'Ohne Datum';
  // ISO week number
  const target = new Date(d.valueOf());
  const dayNr = (d.getDay() + 6) % 7;
  target.setDate(target.getDate() - dayNr + 3);
  const firstThursday = target.valueOf();
  target.setMonth(0, 1);
  if (target.getDay() !== 4) target.setMonth(0, 1 + ((4 - target.getDay()) + 7) % 7);
  const week = 1 + Math.ceil((firstThursday - target) / 604800000);
  // Mo–So der Woche
  const monday = new Date(d);
  monday.setDate(d.getDate() - dayNr);
  const sunday = new Date(monday);
  sunday.setDate(monday.getDate() + 6);
  return `KW ${week} · ${monday.toLocaleDateString('de-CH')} – ${sunday.toLocaleDateString('de-CH')}`;
}

async function quickPlan(id) {
  const list = allKreditoren();
  const k = list.find(x => x.id === id);
  if (!k) return;
  const def = k.zahldatum || k.faellig || todayISO();
  const datum = prompt('Geplantes Zahldatum (YYYY-MM-DD):', def);
  if (!datum) return;
  k.status = 'geplant';
  k.zahldatum = datum;
  k.updatedAt = new Date().toISOString();
  await Store.save('kreditoren', list);
  render();
  showToast('Eingeplant auf ' + fmtDate(datum));
}

async function markPaid(id) {
  const list = allKreditoren();
  const k = list.find(x => x.id === id);
  if (!k) return;
  k.status = 'bezahlt';
  k.zahldatum = k.zahldatum || todayISO();
  k.updatedAt = new Date().toISOString();
  await Store.save('kreditoren', list);
  render();
  showToast('Als bezahlt markiert');
}

/* ===== View: Daten ===== */
function renderDaten(root) {
  const importCard = el('div', { className: 'card' },
    el('h2', {}, 'CSV-Import'),
    el('p', { className: 'small muted' },
      'CSV mit Semikolon ; oder Komma , als Trennzeichen. Erste Zeile muss Header enthalten. Erkannte Spalten (deutsch oder englisch, Gross-/Kleinschreibung egal): ',
      el('code', {}, 'lieferant'), ', ',
      el('code', {}, 'rgnr / rechnungsnummer'), ', ',
      el('code', {}, 'rgdatum / rechnungsdatum'), ', ',
      el('code', {}, 'faellig / faelligkeit'), ', ',
      el('code', {}, 'betrag'), ', ',
      el('code', {}, 'kst / kostenstelle'), ', ',
      el('code', {}, 'iban'), ', ',
      el('code', {}, 'status'), ', ',
      el('code', {}, 'zahldatum'), ', ',
      el('code', {}, 'bemerkung'), '.'
    ),
    el('input', { type: 'file', id: 'csvFile', accept: '.csv,text/csv' }),
    el('div', { className: 'form-actions' },
      el('button', { className: 'btn primary', onClick: handleCsvImport }, 'Importieren'),
      el('button', { className: 'btn', onClick: downloadCsvTemplate }, 'CSV-Vorlage herunterladen'),
    ),
  );

  const exportCard = el('div', { className: 'card' },
    el('h2', {}, 'Export'),
    el('div', { className: 'form-actions' },
      el('button', { className: 'btn', onClick: exportCsv }, 'Alle als CSV'),
      el('button', { className: 'btn', onClick: exportBackup }, 'Verschlüsseltes Backup (JSON)'),
    ),
    el('p', { className: 'small muted' }, 'Das verschlüsselte Backup kann beim "PIN vergessen"-Wizard mit ursprünglicher PIN wieder eingelesen werden.'),
  );

  const dangerCard = el('div', { className: 'card' },
    el('h2', {}, 'Gefahrenzone'),
    el('div', { className: 'form-actions' },
      el('button', { className: 'btn danger', onClick: async () => {
        if (!confirm('Wirklich ALLE Kreditoren löschen? PIN bleibt erhalten.')) return;
        await Store.save('kreditoren', []);
        render();
        showToast('Alle Kreditoren entfernt');
      }}, 'Alle Kreditoren löschen'),
      el('button', { className: 'btn danger', onClick: () => {
        if (!confirm('ALLES (Daten + PIN) zurücksetzen?')) return;
        Store.clearAll();
        location.reload();
      }}, 'Komplett zurücksetzen'),
    ),
  );

  root.appendChild(importCard);
  root.appendChild(exportCard);
  root.appendChild(dangerCard);
}

/* ===== CSV ===== */
function parseCSV(text) {
  // Try ; first, fallback to , based on header line
  const firstLine = text.split(/\r?\n/, 1)[0] || '';
  const delim = firstLine.includes(';') ? ';' : ',';
  const rows = [];
  let i = 0, field = '', row = [], inQuotes = false;
  while (i < text.length) {
    const c = text[i];
    if (inQuotes) {
      if (c === '"' && text[i + 1] === '"') { field += '"'; i += 2; continue; }
      if (c === '"') { inQuotes = false; i++; continue; }
      field += c; i++; continue;
    }
    if (c === '"') { inQuotes = true; i++; continue; }
    if (c === delim) { row.push(field); field = ''; i++; continue; }
    if (c === '\n' || c === '\r') {
      if (c === '\r' && text[i + 1] === '\n') i++;
      row.push(field); rows.push(row);
      field = ''; row = []; i++; continue;
    }
    field += c; i++;
  }
  if (field.length || row.length) { row.push(field); rows.push(row); }
  return rows.filter(r => r.length && !(r.length === 1 && r[0] === ''));
}

function normHeader(h) {
  return (h || '').toLowerCase().trim().replace(/[^a-z0-9]/g, '');
}

function mapHeader(h) {
  const n = normHeader(h);
  if (['lieferant', 'kreditor', 'name', 'supplier'].includes(n)) return 'lieferant';
  if (['rgnr', 'rechnungsnummer', 'rechnungsnr', 'belegnr', 'belegnummer', 'invoiceno'].includes(n)) return 'rgNr';
  if (['rgdatum', 'rechnungsdatum', 'belegdatum', 'invoicedate'].includes(n)) return 'rgDatum';
  if (['faellig', 'faelligkeit', 'fälligkeit', 'duedate', 'due'].includes(n)) return 'faellig';
  if (['betrag', 'amount', 'chf', 'total'].includes(n)) return 'betrag';
  if (['kst', 'kostenstelle', 'costcenter'].includes(n)) return 'kst';
  if (['iban'].includes(n)) return 'iban';
  if (['status'].includes(n)) return 'status';
  if (['zahldatum', 'zahlungsdatum', 'paymentdate', 'planned'].includes(n)) return 'zahldatum';
  if (['bemerkung', 'notiz', 'note', 'comment', 'remarks'].includes(n)) return 'bemerkung';
  return null;
}

function parseBetragCH(s) {
  if (s === null || s === undefined) return 0;
  let str = String(s).trim().replace(/'/g, '').replace(/CHF\s*/i, '').replace(/\s/g, '');
  // de-CH: 1'234.56 (apostroph als tausender). Bereits entfernt. Komma als dezimal nur wenn kein Punkt.
  if (str.includes(',') && !str.includes('.')) str = str.replace(',', '.');
  // wenn beides drin: Komma als Tausender entfernen
  else if (str.includes(',') && str.includes('.')) str = str.replace(/,/g, '');
  const n = parseFloat(str);
  return isNaN(n) ? 0 : n;
}

function parseDate(s) {
  if (!s) return '';
  const str = String(s).trim();
  // YYYY-MM-DD
  if (/^\d{4}-\d{2}-\d{2}$/.test(str)) return str;
  // DD.MM.YYYY
  let m = str.match(/^(\d{1,2})\.(\d{1,2})\.(\d{4})$/);
  if (m) return `${m[3]}-${m[2].padStart(2, '0')}-${m[1].padStart(2, '0')}`;
  // DD/MM/YYYY
  m = str.match(/^(\d{1,2})\/(\d{1,2})\/(\d{4})$/);
  if (m) return `${m[3]}-${m[2].padStart(2, '0')}-${m[1].padStart(2, '0')}`;
  const d = new Date(str);
  if (!isNaN(d.getTime())) return d.toISOString().slice(0, 10);
  return '';
}

function parseStatus(s) {
  const n = (s || '').toString().toLowerCase().trim();
  if (['bezahlt', 'paid', 'erledigt', 'beglichen'].includes(n)) return 'bezahlt';
  if (['geplant', 'planned', 'avis', 'vorgemerkt'].includes(n)) return 'geplant';
  return 'offen';
}

async function handleCsvImport() {
  const f = $('#csvFile').files[0];
  if (!f) { showToast('Keine Datei gewählt', 'err'); return; }
  try {
    const text = await f.text();
    const rows = parseCSV(text);
    if (rows.length < 2) { showToast('CSV enthält keine Daten', 'err'); return; }
    const header = rows[0].map(mapHeader);
    if (!header.includes('lieferant') || !header.includes('betrag')) {
      showToast('Header braucht mindestens "lieferant" und "betrag"', 'err'); return;
    }
    const existing = allKreditoren();
    const seen = new Set(existing.map(k => (k.lieferant || '') + '|' + (k.rgNr || '')));
    const list = [...existing];
    let added = 0, skipped = 0;
    for (let r = 1; r < rows.length; r++) {
      const row = rows[r];
      const obj = {};
      header.forEach((h, i) => { if (h) obj[h] = (row[i] || '').trim(); });
      if (!obj.lieferant) { skipped++; continue; }
      const key = (obj.lieferant || '') + '|' + (obj.rgNr || '');
      if (seen.has(key)) { skipped++; continue; }
      seen.add(key);
      const k = {
        id: Store.nextId('KR'),
        lieferant: obj.lieferant,
        rgNr:      obj.rgNr || '',
        rgDatum:   parseDate(obj.rgDatum),
        faellig:   parseDate(obj.faellig),
        betrag:    parseBetragCH(obj.betrag),
        kst:       parseInt(obj.kst, 10) || 9,
        iban:      (obj.iban || '').replace(/\s/g, ''),
        status:    parseStatus(obj.status),
        zahldatum: parseDate(obj.zahldatum),
        bemerkung: obj.bemerkung || '',
        createdAt: new Date().toISOString(),
        updatedAt: new Date().toISOString(),
      };
      list.push(k);
      added++;
    }
    await Store.save('kreditoren', list);
    render();
    showToast(`Import OK: ${added} neu, ${skipped} übersprungen`);
  } catch (e) {
    showToast('Import-Fehler: ' + e.message, 'err');
  }
}

function downloadCsvTemplate() {
  const csv = [
    'Lieferant;RG-Nr;RG-Datum;Faellig;Betrag;KST;IBAN;Status;Zahldatum;Bemerkung',
    'Beispiel AG;R-2025-001;15.04.2026;15.05.2026;1234.50;1;CH00 0000 0000 0000 0000 0;offen;;Beispieleintrag',
  ].join('\n');
  downloadBlob('kreditoren-vorlage.csv', csv, 'text/csv;charset=utf-8');
}

function exportCsv() {
  const list = allKreditoren();
  const head = 'Lieferant;RG-Nr;RG-Datum;Faellig;Betrag;KST;IBAN;Status;Zahldatum;Bemerkung';
  const esc = s => {
    const v = (s ?? '').toString();
    return /[;"\n\r]/.test(v) ? '"' + v.replace(/"/g, '""') + '"' : v;
  };
  const lines = list.map(k => [
    esc(k.lieferant), esc(k.rgNr), esc(k.rgDatum), esc(k.faellig),
    (Number(k.betrag) || 0).toFixed(2), esc(k.kst), esc(k.iban),
    esc(k.status), esc(k.zahldatum), esc(k.bemerkung)
  ].join(';'));
  const csv = [head, ...lines].join('\n');
  downloadBlob(`kreditoren-export-${todayISO()}.csv`, csv, 'text/csv;charset=utf-8');
}

function exportBackup() {
  const payload = Store.exportEncryptedBackup();
  downloadBlob(`kreditoren-backup-${todayISO()}.json`, JSON.stringify(payload, null, 2), 'application/json');
  showToast('Backup heruntergeladen');
}

function downloadBlob(filename, content, mime) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url; a.download = filename;
  document.body.appendChild(a); a.click();
  setTimeout(() => { URL.revokeObjectURL(url); a.remove(); }, 100);
}

/* ===== Daten-Menü (… Button im Header) ===== */
function openDataMenu() {
  const menu = el('div', {},
    el('h3', {}, 'Daten & Einstellungen'),
    el('div', { className: 'form-row' },
      el('span', {}, 'Auto-Lock (Minuten)'),
      el('input', { id: 'f_autoLock', type: 'number', min: '0', max: '180',
        value: String(Store.get('settings')?.autoLock ?? 15) }),
    ),
    el('div', { className: 'form-actions' },
      el('button', { className: 'btn', onClick: closeModal }, 'Schliessen'),
      el('button', { className: 'btn', onClick: () => { closeModal(); openChangePin(); }}, 'PIN ändern'),
      el('button', { className: 'btn primary', onClick: async () => {
        const s = Store.get('settings') || {};
        s.autoLock = parseInt($('#f_autoLock').value, 10) || 0;
        await Store.save('settings', s);
        closeModal();
        resetIdleTimer();
        showToast('Einstellungen gespeichert');
      }}, 'Speichern'),
    )
  );
  openModal(menu);
}

function openChangePin() {
  const card = el('div', {},
    el('h3', {}, 'PIN ändern'),
    el('p', { className: 'small muted' }, `Neuer PIN muss genau ${PIN_LENGTH} Ziffern haben.`),
    el('div', { className: 'form-row' },
      el('span', {}, 'Aktuelle PIN'),
      el('input', { id: 'f_oldPin', type: 'password', inputmode: 'numeric', maxlength: String(PIN_LENGTH) }),
    ),
    el('div', { className: 'form-row' },
      el('span', {}, 'Neue PIN'),
      el('input', { id: 'f_newPin', type: 'password', inputmode: 'numeric', maxlength: String(PIN_LENGTH) }),
    ),
    el('div', { className: 'form-row' },
      el('span', {}, 'Neue PIN wiederholen'),
      el('input', { id: 'f_newPin2', type: 'password', inputmode: 'numeric', maxlength: String(PIN_LENGTH) }),
    ),
    el('div', { className: 'form-actions' },
      el('button', { className: 'btn', onClick: closeModal }, 'Abbrechen'),
      el('button', { className: 'btn primary', onClick: async () => {
        const o = $('#f_oldPin').value, n1 = $('#f_newPin').value, n2 = $('#f_newPin2').value;
        if (!/^\d+$/.test(n1) || n1.length !== PIN_LENGTH) { showToast(`Neuer PIN muss ${PIN_LENGTH} Ziffern haben`, 'err'); return; }
        if (n1 !== n2) { showToast('Neue PIN stimmt nicht überein', 'err'); return; }
        try {
          await Auth.changePin(o, n1);
          closeModal();
          showToast('PIN geändert');
        } catch (e) { showToast(e.message, 'err'); }
      }}, 'Ändern'),
    )
  );
  openModal(card);
}

/* ===== Boot ===== */
window.addEventListener('DOMContentLoaded', () => {
  // Nav
  $$('#mainNav .nav-btn').forEach(b => b.addEventListener('click', () => {
    App.currentView = b.dataset.view;
    render();
  }));
  $('#globalSearch').addEventListener('input', e => {
    App.searchTerm = e.target.value;
    if (App.currentView === 'kreditoren') render();
  });
  $('#lockBtn').addEventListener('click', () => Auth.lock());
  $('#dataMenuBtn').addEventListener('click', openDataMenu);

  setupPinHandlers();
  installIdleHandlers();
  ensureBootstrapped();
  showLogin();
});
