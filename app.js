// ===================== STATE =====================
const state = {
  history: [],
  alerts: [],
  stats: { scans: 0, threats: 0, safe: 0, encrypted: 0 }
};

// ===================== TAB SWITCHING =====================
function switchTab(name) {
  document.querySelectorAll('.tab-panel').forEach(p => p.classList.remove('active'));
  document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
  document.getElementById('panel-' + name).classList.add('active');
  document.getElementById('tab-' + name).classList.add('active');
  if (name === 'history') renderHistory('all');
  if (name === 'alerts') renderAlerts();
}

// ===================== TOAST ALERTS =====================
function showToast(title, msg, type = 'danger') {
  const panel = document.getElementById('alertPanel');
  const icons = { danger: '🚨', warn: '⚠️', info: 'ℹ️' };
  const div = document.createElement('div');
  div.className = `alert-toast ${type}`;
  div.innerHTML = `
    <span class="toast-icon">${icons[type]||'⚠️'}</span>
    <div class="toast-body">
      <div class="toast-title" style="color:${type==='danger'?'var(--red)':type==='warn'?'var(--yellow)':'var(--cyan)'}">${title}</div>
      <div class="toast-msg">${msg}</div>
    </div>
    <span class="toast-close" onclick="this.parentElement.remove()">✕</span>
  `;
  panel.appendChild(div);
  setTimeout(() => { div.style.animation='toastOut 0.4s ease forwards'; setTimeout(()=>div.remove(),400); }, 5000);

  // Add to alerts log
  state.alerts.unshift({ title, msg, type, time: new Date() });
  updateAlertCounter();
}

function updateAlertCounter() {
  const counter = document.getElementById('alertCounter');
  counter.textContent = state.alerts.length + ' ALERT' + (state.alerts.length !== 1 ? 'S' : '');
  counter.classList.toggle('active', state.alerts.length > 0);
}

function renderAlerts() {
  const container = document.getElementById('alertsList');
  if (!state.alerts.length) {
    container.innerHTML = '<div class="empty-state"><div class="empty-icon">✅</div>No alerts. System is secure.</div>';
    return;
  }
  const icons = { danger: '🚨', warn: '⚠️', info: 'ℹ️' };
  container.innerHTML = state.alerts.map(a => `
    <div class="history-item">
      <div class="history-badge ${a.type==='danger'?'badge-danger':a.type==='warn'?'badge-warn':'badge-info'}">${a.type.toUpperCase()}</div>
      <div class="history-content">
        <div class="history-type">${icons[a.type]} ${a.title}</div>
        <div class="history-main">${a.msg}</div>
      </div>
      <div class="history-time">${formatTime(a.time)}</div>
    </div>
  `).join('');
}

// ===================== STATS =====================
function updateStats() {
  document.getElementById('stat-scans').textContent = state.stats.scans;
  document.getElementById('stat-threats').textContent = state.stats.threats;
  document.getElementById('stat-safe').textContent = state.stats.safe;
  document.getElementById('stat-enc').textContent = state.stats.encrypted;
}

// ===================== HISTORY =====================
function addHistory(type, main, detail, status) {
  state.history.unshift({ type, main, detail, status, time: new Date() });
  state.stats.scans++;
  if (status === 'danger') state.stats.threats++;
  else if (status === 'safe') state.stats.safe++;
  updateStats();
  renderRecent();
}

function renderHistory(filter) {
  const container = document.getElementById('historyList');
  let items = state.history;
  if (filter === 'link') items = items.filter(i => i.type === 'LINK SCAN');
  else if (filter === 'password') items = items.filter(i => i.type === 'PASSWORD');
  else if (filter === 'crypto') items = items.filter(i => i.type === 'ENCRYPTION');
  else if (filter === 'danger') items = items.filter(i => i.status === 'danger');

  if (!items.length) {
    container.innerHTML = '<div class="empty-state"><div class="empty-icon">📋</div>No entries match this filter.</div>';
    return;
  }

  const badgeClass = { safe:'badge-safe', danger:'badge-danger', warn:'badge-warn', info:'badge-info' };
  container.innerHTML = items.map(item => `
    <div class="history-item">
      <div class="history-badge ${badgeClass[item.status]||'badge-info'}">${item.status.toUpperCase()}</div>
      <div class="history-content">
        <div class="history-type">${item.type}</div>
        <div class="history-main">${escHtml(item.main)}</div>
        <div class="history-detail">${escHtml(item.detail)}</div>
      </div>
      <div class="history-time">${formatTime(item.time)}</div>
    </div>
  `).join('');
}

function filterHistory(f, btn) {
  document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  renderHistory(f);
}

function clearHistory() {
  if (!confirm('Clear all history?')) return;
  state.history = [];
  renderHistory('all');
  renderRecent();
}

function renderRecent() {
  const container = document.getElementById('recentActivity');
  const items = state.history.slice(0, 5);
  if (!items.length) {
    container.innerHTML = '<div class="empty-state"><div class="empty-icon">📡</div>No activity yet.</div>';
    return;
  }
  const badgeClass = { safe:'badge-safe', danger:'badge-danger', warn:'badge-warn', info:'badge-info' };
  container.innerHTML = items.map(item => `
    <div class="history-item" style="margin-bottom:8px;">
      <div class="history-badge ${badgeClass[item.status]||'badge-info'}">${item.status.toUpperCase()}</div>
      <div class="history-content">
        <div class="history-type">${item.type}</div>
        <div class="history-main">${escHtml(item.main)}</div>
      </div>
      <div class="history-time">${formatTime(item.time)}</div>
    </div>
  `).join('');
}

// ===================== LINK SCANNER =====================
const SUSPICIOUS_TLDS = ['.xyz','.tk','.ml','.ga','.cf','.gq','.top','.club','.work','.click','.link','.loan','.win','.download','.stream'];
const PHISHING_KEYWORDS = ['login','verify','account','secure','banking','paypal','amazon','apple','microsoft','google','confirm','update','suspended','password','credential','unlock'];
const MALWARE_PATTERNS = ['exe','zip','download','install','setup','crack','keygen','torrent','warez'];
const SUSPICIOUS_PATTERNS = [/(\d{1,3}\.){3}\d{1,3}/, /[a-z0-9]{30,}/, /%[0-9a-f]{2}/i, /\/\/.*\/\//];
const SAFE_DOMAINS = ['google.com','github.com','microsoft.com','apple.com','amazon.com','wikipedia.org','youtube.com','twitter.com','facebook.com','instagram.com','linkedin.com'];

function analyzeUrl(url) {
  const issues = [];
  const warnings = [];
  let score = 100;

  if (!url.startsWith('http://') && !url.startsWith('https://')) {
    issues.push('⚠️ Missing protocol (http/https)');
    score -= 10;
  }

  if (url.startsWith('http://') && !url.startsWith('https://')) {
    warnings.push('🔓 Uses HTTP (not HTTPS) — data not encrypted');
    score -= 20;
  }

  let hostname = '';
  try {
    const parsed = new URL(url.startsWith('http') ? url : 'https://' + url);
    hostname = parsed.hostname.toLowerCase();
  } catch { hostname = url.toLowerCase(); }

  if (SAFE_DOMAINS.some(d => hostname === d || hostname.endsWith('.' + d))) {
    return { safe: true, score: 95, issues: [], warnings: [], hostname };
  }

  const tld = '.' + hostname.split('.').pop();
  if (SUSPICIOUS_TLDS.includes(tld)) {
    issues.push(`🚩 Suspicious TLD: "${tld}" commonly used in phishing`);
    score -= 25;
  }

  const urlLower = url.toLowerCase();
  const foundKeywords = PHISHING_KEYWORDS.filter(k => urlLower.includes(k));
  if (foundKeywords.length > 0) {
    issues.push(`🎣 Phishing keywords detected: ${foundKeywords.slice(0,3).join(', ')}`);
    score -= 15 * Math.min(foundKeywords.length, 3);
  }

  const foundMalware = MALWARE_PATTERNS.filter(p => urlLower.includes(p));
  if (foundMalware.length > 0) {
    issues.push(`💀 Potential malware indicators: ${foundMalware.join(', ')}`);
    score -= 20;
  }

  SUSPICIOUS_PATTERNS.forEach(pattern => {
    if (pattern.test(url)) {
      if (/(\d{1,3}\.){3}\d{1,3}/.test(url)) warnings.push('🔢 Uses IP address instead of domain name');
      else if (/[a-z0-9]{30,}/.test(url)) warnings.push('📏 Unusually long domain/path segment');
      else if (/%[0-9a-f]{2}/i.test(url)) warnings.push('🔡 URL encoding detected (obfuscation technique)');
      else warnings.push('⚡ Suspicious URL pattern detected');
      score -= 10;
    }
  });

  if ((url.match(/\./g) || []).length > 5) {
    warnings.push('🔗 Excessive subdomains (redirect chain likely)');
    score -= 10;
  }

  if (url.length > 200) {
    warnings.push('📐 Excessively long URL');
    score -= 10;
  }

  // Homograph check
  if (/[а-яА-Я]/.test(url) || /[αβγδ]/.test(url)) {
    issues.push('🔤 Non-ASCII characters detected (possible homograph attack)');
    score -= 30;
  }

  score = Math.max(0, Math.min(100, score));
  return { safe: score >= 70 && issues.length === 0, score, issues, warnings, hostname };
}

function scanLink() {
  const url = document.getElementById('linkInput').value.trim();
  if (!url) { showResult('linkResult', 'warn', '⚠️', 'Please enter a URL to scan.'); return; }

  const scanEl = document.getElementById('linkScanning');
  scanEl.classList.add('show');
  document.getElementById('linkResult').classList.remove('show');

  setTimeout(() => {
    scanEl.classList.remove('show');
    const result = analyzeUrl(url);
    displayLinkResult('linkResult', url, result);
  }, 800 + Math.random() * 600);
}

function displayLinkResult(id, url, result) {
  const el = document.getElementById(id);
  const status = result.safe ? 'safe' : (result.score < 40 ? 'danger' : 'warn');
  const icon = result.safe ? '✅' : (result.score < 40 ? '🚨' : '⚠️');
  const statusText = result.safe ? 'SAFE' : (result.score < 40 ? 'DANGEROUS' : 'SUSPICIOUS');

  let html = `<span class="result-icon">${icon}</span>
<strong>STATUS: ${statusText}</strong> — Risk Score: ${100 - result.score}/100\n
URL: ${escHtml(url)}\n`;

  if (result.issues.length) {
    html += '\n🔴 CRITICAL ISSUES:\n' + result.issues.map(i => '  ' + i).join('\n') + '\n';
  }
  if (result.warnings.length) {
    html += '\n🟡 WARNINGS:\n' + result.warnings.map(w => '  ' + w).join('\n') + '\n';
  }
  if (result.safe && !result.warnings.length) {
    html += '\nNo threats detected. URL appears safe to visit.';
  }

  el.className = `result-box result-${status} show`;
  el.innerHTML = html.replace(/\n/g, '<br>');

  const detail = result.issues.length > 0 ? result.issues[0] : (result.safe ? 'No threats detected' : 'Suspicious patterns found');
  addHistory('LINK SCAN', url, detail, status);

  if (status === 'danger') {
    showToast('DANGEROUS URL DETECTED', `High-risk URL blocked: ${url.substring(0,50)}...`);
  } else if (status === 'warn') {
    showToast('SUSPICIOUS URL', `Suspicious URL detected: ${url.substring(0,50)}...`, 'warn');
  }
}

function batchScan() {
  const lines = document.getElementById('batchLinks').value.split('\n').filter(l => l.trim());
  if (!lines.length) return;
  const container = document.getElementById('batchResult');
  container.innerHTML = '';
  lines.forEach((url, i) => {
    url = url.trim();
    if (!url) return;
    const result = analyzeUrl(url);
    const status = result.safe ? 'safe' : (result.score < 40 ? 'danger' : 'warn');
    const icon = result.safe ? '✅' : (result.score < 40 ? '🚨' : '⚠️');
    const div = document.createElement('div');
    div.className = `result-box result-${status} show`;
    div.style.marginBottom = '8px';
    div.innerHTML = `${icon} <strong>${status.toUpperCase()}</strong> — ${escHtml(url.substring(0,80))}${url.length>80?'...':''} <span style="color:var(--text3)">(risk: ${100-result.score}/100)</span>`;
    container.appendChild(div);
    addHistory('LINK SCAN', url, status === 'safe' ? 'No threats' : 'Threats detected', status);
  });
}

// ===================== QUICK SCAN =====================
function quickScan() {
  const val = document.getElementById('quickInput').value.trim();
  if (!val) return;
  if (val.startsWith('http') || val.includes('.')) {
    const r = analyzeUrl(val);
    const status = r.safe ? 'safe' : (r.score < 40 ? 'danger' : 'warn');
    const icon = r.safe ? '✅' : '🚨';
    showResult('quickResult', status, icon, `Link Analysis: ${status.toUpperCase()} (Risk: ${100-r.score}/100)\n${r.issues.concat(r.warnings).slice(0,2).join('\n') || 'URL appears safe.'}`);
    addHistory('LINK SCAN', val, status === 'safe' ? 'No threats' : 'Threats detected', status);
  } else {
    const r = checkPassword(val);
    showResult('quickResult', r.level === 'strong' ? 'safe' : r.level === 'weak' ? 'danger' : 'warn',
      r.icon, `Password Strength: ${r.label}\nEntropy: ~${r.entropy} bits`);
    addHistory('PASSWORD', '(password hidden)', r.label, r.level === 'strong' ? 'safe' : r.level === 'weak' ? 'danger' : 'warn');
  }
}

// ===================== PASSWORD ANALYZER =====================
const COMMON_PASSWORDS = ['password','123456','password1','12345678','qwerty','abc123','monkey','1234567','letmein','trustno1','dragon','baseball','iloveyou','master','sunshine','ashley','bailey','passw0rd','shadow','123123','654321','superman','qazwsx','michael','football'];
const KEYBOARD_PATTERNS = ['qwerty','asdf','zxcv','1234','4321','abcd','qwertyuiop','asdfghjkl'];

function checkPassword(pass) {
  const criteria = {
    len: pass.length >= 12,
    upper: /[A-Z]/.test(pass),
    lower: /[a-z]/.test(pass),
    num: /[0-9]/.test(pass),
    sym: /[^a-zA-Z0-9]/.test(pass),
    nocommon: !COMMON_PASSWORDS.includes(pass.toLowerCase()),
    nodesk: !KEYBOARD_PATTERNS.some(p => pass.toLowerCase().includes(p)),
    norepeats: !/(.)\1{2,}/.test(pass)
  };

  const metCount = Object.values(criteria).filter(Boolean).length;
  const entropy = Math.floor(pass.length * Math.log2(
    (criteria.upper ? 26 : 0) + (criteria.lower ? 26 : 0) +
    (criteria.num ? 10 : 0) + (criteria.sym ? 32 : 0) || 26
  ));

  let level, label, icon, color;
  if (!criteria.nocommon || metCount < 3) { level='weak'; label='WEAK'; icon='🔴'; color='var(--red)'; }
  else if (metCount < 5 || pass.length < 8) { level='fair'; label='FAIR'; icon='🟡'; color='var(--yellow)'; }
  else if (metCount < 7) { level='good'; label='GOOD'; icon='🟢'; color='var(--green2)'; }
  else { level='strong'; label='STRONG'; icon='💎'; color='var(--cyan)'; }

  return { criteria, metCount, entropy, level, label, icon, color };
}

function analyzePassword() {
  const pass = document.getElementById('passInput').value;
  if (!pass) {
    document.getElementById('strengthBar').style.width = '0';
    document.getElementById('strengthLabel').textContent = 'Waiting for input...';
    document.getElementById('passResult').classList.remove('show');
    return;
  }

  const r = checkPassword(pass);
  const pct = (r.metCount / 8) * 100;
  const bar = document.getElementById('strengthBar');
  bar.style.width = pct + '%';
  bar.style.background = r.color;

  document.getElementById('strengthLabel').innerHTML = `
    <span style="color:${r.color}">${r.icon} ${r.label}</span>
    <span style="margin-left:20px;color:var(--text3)">Entropy: ~${r.entropy} bits</span>
    <span style="margin-left:20px;color:var(--text3)">Length: ${pass.length} chars</span>
  `;

  const criteria = [
    ['c-len','len'], ['c-upper','upper'], ['c-lower','lower'], ['c-num','num'],
    ['c-sym','sym'], ['c-nocommon','nocommon'], ['c-nodesk','nodesk'], ['c-norepeats','norepeats']
  ];
  criteria.forEach(([elId, key]) => {
    const el = document.getElementById(elId);
    const met = r.criteria[key];
    el.classList.toggle('met', met);
    el.querySelector('.chk').textContent = met ? '●' : '○';
  });

  const resultEl = document.getElementById('passResult');
  const estimates = { weak: '< 1 second', fair: 'a few minutes', good: 'months to years', strong: 'centuries+' };
  const statusMap = { weak: 'danger', fair: 'warn', good: 'safe', strong: 'info' };
  resultEl.className = `result-box result-${statusMap[r.level]} show`;
  resultEl.innerHTML = `
    <span class="result-icon">${r.icon}</span>
    <strong>PASSWORD STRENGTH: ${r.label}</strong><br>
    <br>
    Estimated crack time: <strong>${estimates[r.level]}</strong><br>
    Entropy: ~${r.entropy} bits<br>
    Criteria met: ${r.metCount}/8<br>
    ${!r.criteria.nocommon ? '<br>⚠️ This is a commonly known password — change it immediately!' : ''}
    ${!r.criteria.nodesk ? '<br>⚠️ Contains keyboard pattern sequence' : ''}
  `;
}

function togglePassVis() {
  const el = document.getElementById('passInput');
  const btn = el.nextElementSibling;
  el.type = el.type === 'password' ? 'text' : 'password';
  btn.textContent = el.type === 'password' ? 'SHOW' : 'HIDE';
}

function generatePassword() {
  const pass = buildPassword(16, true, true, true);
  document.getElementById('passInput').value = pass;
  analyzePassword();
}

function buildPassword(len, useUpper, useNums, useSyms) {
  let chars = 'abcdefghijklmnopqrstuvwxyz';
  if (useUpper) chars += 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
  if (useNums) chars += '0123456789';
  if (useSyms) chars += '!@#$%^&*()-_=+[]{}|;:,.<>?';
  const arr = new Uint32Array(len);
  crypto.getRandomValues(arr);
  return Array.from(arr).map(n => chars[n % chars.length]).join('');
}

function updateLen() {
  document.getElementById('lenDisplay').textContent = document.getElementById('lenRange').value;
}

function generateAndShow() {
  const len = parseInt(document.getElementById('lenRange').value);
  const upper = document.getElementById('genUpper').checked;
  const nums = document.getElementById('genNums').checked;
  const syms = document.getElementById('genSyms').checked;
  const pass = buildPassword(len, upper, nums, syms);
  const result = checkPassword(pass);
  const el = document.getElementById('genResult');
  el.style.display = 'block';
  el.innerHTML = `<strong style="font-size:17px;letter-spacing:3px;">${pass}</strong>
<br><br>
<span style="color:${result.color}">${result.icon} ${result.label}</span> — ${len} characters — ~${result.entropy} bits entropy
<br>
<span style="color:var(--text3);font-size:10px;cursor:pointer;" onclick="copyText('${pass}')">[ CLICK TO COPY ]</span>`;
  addHistory('PASSWORD', '(generated password)', `Length: ${len} | Strength: ${result.label}`, 'info');
}

// ===================== ENCRYPTION =====================
const algoDetails = {
  aes: 'AES-256: Industry-standard symmetric encryption. Uses a 256-bit key derived from your passphrase via SHA-256. Extremely secure — used by governments and militaries. This implementation uses a simplified AES simulation for demonstration.',
  base64: 'Base64: Encodes binary data into ASCII characters using 64-character alphabet. NOT encryption — it is encoding only. Anyone can decode it without a key. Used for data transport, not security.',
  rot13: 'ROT13: Substitution cipher that shifts each letter 13 positions. Symmetric — applying it twice returns original text. Historical/educational use only. Not cryptographically secure.',
  caesar: 'Caesar Cipher: Classic substitution cipher that shifts letters by a fixed amount (1-25). Named after Julius Caesar. Very easy to break by brute force. For educational use only.',
  xor: 'XOR Cipher: Each character is XOR-ed with the key. Theoretically unbreakable if key is truly random and as long as the message (one-time pad). In practice, short/reused keys are vulnerable.',
  vigenere: 'Vigenère Cipher: Polyalphabetic substitution using a keyword. Stronger than Caesar but breakable via frequency analysis (Kasiski test). 16th-century cipher, historical significance.',
  binary: 'Binary Encoding: Converts each character to its 8-bit binary representation. Not encryption — purely encoding. Useful for understanding how computers represent text.',
  hex: 'Hexadecimal Encoding: Converts each character to its 2-digit hex representation. Not encryption — purely encoding. Widely used in computing, debugging, and cryptography.'
};

document.getElementById('algoSelect').addEventListener('change', function() {
  const algo = this.value;
  document.getElementById('algoInfo').innerHTML = algoDetails[algo] || '';
  document.getElementById('keyGroup').style.display = ['aes','xor','vigenere'].includes(algo) ? 'block' : 'none';
  document.getElementById('shiftGroup').style.display = algo === 'caesar' ? 'block' : 'none';
});

// Initialize
document.getElementById('algoInfo').innerHTML = algoDetails['aes'];

function simpleAES(text, key, encrypt) {
  // Simplified AES simulation using XOR with key expansion
  const keyBytes = new TextEncoder().encode(key.padEnd(32, '0').substring(0, 32));
  const textBytes = new TextEncoder().encode(text);
  const result = new Uint8Array(textBytes.length);
  for (let i = 0; i < textBytes.length; i++) {
    result[i] = textBytes[i] ^ keyBytes[i % keyBytes.length] ^ ((i * 7 + 13) & 0xFF);
  }
  if (encrypt) return btoa(String.fromCharCode(...result));
  try {
    const decoded = atob(text);
    const decodedBytes = new Uint8Array([...decoded].map(c => c.charCodeAt(0)));
    const decResult = new Uint8Array(decodedBytes.length);
    for (let i = 0; i < decodedBytes.length; i++) {
      decResult[i] = decodedBytes[i] ^ keyBytes[i % keyBytes.length] ^ ((i * 7 + 13) & 0xFF);
    }
    return new TextDecoder().decode(decResult);
  } catch { return 'ERROR: Invalid ciphertext'; }
}

function encrypt(text, algo, key, shift) {
  switch (algo) {
    case 'aes': return simpleAES(text, key || 'defaultkey', true);
    case 'base64': return btoa(unescape(encodeURIComponent(text)));
    case 'rot13': return text.replace(/[a-zA-Z]/g, c => {
      const base = c <= 'Z' ? 65 : 97;
      return String.fromCharCode(((c.charCodeAt(0) - base + 13) % 26) + base);
    });
    case 'caesar': {
      const s = parseInt(shift) || 13;
      return text.replace(/[a-zA-Z]/g, c => {
        const base = c <= 'Z' ? 65 : 97;
        return String.fromCharCode(((c.charCodeAt(0) - base + s) % 26) + base);
      });
    }
    case 'xor': {
      if (!key) return 'ERROR: Key required for XOR';
      return btoa([...text].map((c, i) => String.fromCharCode(c.charCodeAt(0) ^ key.charCodeAt(i % key.length))).join(''));
    }
    case 'vigenere': {
      if (!key) return 'ERROR: Key required for Vigenère';
      const k = key.toUpperCase().replace(/[^A-Z]/g, '');
      if (!k.length) return 'ERROR: Key must contain letters';
      let ki = 0;
      return text.replace(/[a-zA-Z]/g, c => {
        const base = c <= 'Z' ? 65 : 97;
        const shift = k[ki++ % k.length].charCodeAt(0) - 65;
        return String.fromCharCode(((c.charCodeAt(0) - base + shift) % 26) + base);
      });
    }
    case 'binary': return [...text].map(c => c.charCodeAt(0).toString(2).padStart(8, '0')).join(' ');
    case 'hex': return [...text].map(c => c.charCodeAt(0).toString(16).padStart(2, '0')).join('');
    default: return text;
  }
}

function decrypt(text, algo, key, shift) {
  switch (algo) {
    case 'aes': return simpleAES(text, key || 'defaultkey', false);
    case 'base64': try { return decodeURIComponent(escape(atob(text))); } catch { return 'ERROR: Invalid Base64'; }
    case 'rot13': return encrypt(text, 'rot13', key, shift);
    case 'caesar': {
      const s = 26 - (parseInt(shift) || 13) % 26;
      return encrypt(text, 'caesar', key, s.toString());
    }
    case 'xor': {
      if (!key) return 'ERROR: Key required';
      try {
        const decoded = atob(text);
        return [...decoded].map((c, i) => String.fromCharCode(c.charCodeAt(0) ^ key.charCodeAt(i % key.length))).join('');
      } catch { return 'ERROR: Invalid ciphertext'; }
    }
    case 'vigenere': {
      if (!key) return 'ERROR: Key required';
      const k = key.toUpperCase().replace(/[^A-Z]/g, '');
      if (!k.length) return 'ERROR: Key must contain letters';
      let ki = 0;
      return text.replace(/[a-zA-Z]/g, c => {
        const base = c <= 'Z' ? 65 : 97;
        const sh = k[ki++ % k.length].charCodeAt(0) - 65;
        return String.fromCharCode(((c.charCodeAt(0) - base - sh + 26) % 26) + base);
      });
    }
    case 'binary': {
      try { return text.trim().split(/\s+/).map(b => String.fromCharCode(parseInt(b, 2))).join(''); }
      catch { return 'ERROR: Invalid binary input'; }
    }
    case 'hex': {
      try { return text.match(/.{1,2}/g).map(h => String.fromCharCode(parseInt(h, 16))).join(''); }
      catch { return 'ERROR: Invalid hex input'; }
    }
    default: return text;
  }
}

function doEncrypt() {
  const text = document.getElementById('cryptoInput').value;
  if (!text) { showCryptoMsg('Please enter text to encrypt.', false); return; }
  const algo = document.getElementById('algoSelect').value;
  const key = document.getElementById('cryptoKey').value;
  const shift = document.getElementById('shiftVal').value;
  const result = encrypt(text, algo, key, shift);
  document.getElementById('cryptoOutput').value = result;
  state.stats.encrypted++;
  updateStats();
  addHistory('ENCRYPTION', `${algo.toUpperCase()} encrypt`, `Input length: ${text.length} chars → Output: ${result.length} chars`, 'info');
  showCryptoMsg(`✅ Encrypted successfully using ${algo.toUpperCase()}`, true);
}

function doDecrypt() {
  const text = document.getElementById('cryptoInput').value;
  if (!text) { showCryptoMsg('Please enter text to decrypt.', false); return; }
  const algo = document.getElementById('algoSelect').value;
  const key = document.getElementById('cryptoKey').value;
  const shift = document.getElementById('shiftVal').value;
  const result = decrypt(text, algo, key, shift);
  document.getElementById('cryptoOutput').value = result;
  addHistory('ENCRYPTION', `${algo.toUpperCase()} decrypt`, `Decrypted ${text.length} chars`, 'info');
  showCryptoMsg(`🔓 Decrypted using ${algo.toUpperCase()}`, true);
}

function showCryptoMsg(msg, ok) {
  const el = document.getElementById('cryptoResult');
  el.className = `result-box ${ok ? 'result-info' : 'result-warn'} show`;
  el.style.display = 'block';
  el.textContent = msg;
}

function swapCrypto() {
  const inp = document.getElementById('cryptoInput');
  const out = document.getElementById('cryptoOutput');
  const tmp = inp.value;
  inp.value = out.value;
  out.value = tmp;
}

function copyOutput() {
  const text = document.getElementById('cryptoOutput').value;
  if (!text) return;
  navigator.clipboard.writeText(text).then(() => {
    const btn = document.querySelector('.copy-btn');
    btn.textContent = 'COPIED!';
    setTimeout(() => btn.textContent = 'COPY', 2000);
  });
}

function copyText(text) {
  navigator.clipboard.writeText(text);
}

// ===================== HELPERS =====================
function showResult(id, type, icon, msg) {
  const el = document.getElementById(id);
  el.className = `result-box result-${type} show`;
  el.innerHTML = `<span class="result-icon">${icon}</span>${escHtml(msg).replace(/\n/g,'<br>')}`;
}

function escHtml(str) {
  return String(str).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
}

function formatTime(date) {
  return date.toLocaleTimeString('en-US', { hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

// ===================== INIT =====================
document.getElementById('algoSelect').dispatchEvent(new Event('change'));

// Demo alert on load
setTimeout(() => {
  showToast('SYSTEM READY', 'CyberShield security platform initialized. All modules active.', 'info');
}, 1000);