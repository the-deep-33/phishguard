// PhishGuard Gmail Content Script
// Scrapes email data from Gmail DOM and shows warning banner

const BACKEND_URL = 'http://localhost:8005/api/v1/analyze';
const CHECK_INTERVAL = 2000;

console.log('🛡️ PhishGuard loaded');

let analyzedEmails = new Set();
let lastEmailId = null;

const SELECTORS = {
  emailView: ['.nH.aHU', '.nH', '[role="main"]', '.AO'],
  subject: ['h2.hP', '.hP', '[data-subject]', '.ha h2'],
  sender: ['.gD', '.go', '[email]'],
  senderName: ['.go', '.gD'],
  body: ['.a3s.aiL', '.a3s', '.gs', '[data-message-id] div[dir="ltr"]'],
};

function startMonitoring() {
  const existingBanner = document.querySelector('.phishguard-banner');
  if (existingBanner) existingBanner.remove();
  console.log('🔍 PhishGuard monitoring started');

  checkCurrentEmail();
  setInterval(checkCurrentEmail, CHECK_INTERVAL);

  let lastUrl = location.href;
  setInterval(() => {
    if (location.href !== lastUrl) {
      lastUrl = location.href;
      virusWarningShownForEmail = null;
      document.querySelectorAll('.phishguard-banner, #phishguard-banner').forEach(el => el.remove());
      setTimeout(checkCurrentEmail, 500);
    }
  }, 500);

  setInterval(() => {
    const hasOpenEmail = location.href.match(/[/#][a-zA-Z0-9]{16,}/);
    if (!hasOpenEmail) {
      document.querySelectorAll('.phishguard-banner, #phishguard-banner').forEach(el => el.remove());
    }
  }, 1000);
}

let virusWarningShownForEmail = null;

function checkCurrentEmail() {
  const urlMatch = location.href.match(/[/#]([a-zA-Z0-9]{16,})/);
  const currentEmailId = urlMatch ? urlMatch[1] : null;

  if (checkForGmailVirusWarning()) {
    if (virusWarningShownForEmail !== currentEmailId) {
      virusWarningShownForEmail = currentEmailId;
      showSysadminWarning();
    }
    return;
  }

  console.log('🔎 Checking for email... URL:', location.href);

  let emailContainer = null;
  for (const sel of SELECTORS.emailView) {
    emailContainer = document.querySelector(sel);
    if (emailContainer) {
      console.log('📦 Email container FOUND with selector:', sel);
      break;
    }
  }

  if (!emailContainer) {
    console.log('📦 Email container: NOT FOUND');
    return;
  }

  if (!urlMatch) return;

  const emailId = urlMatch[1];

  if (emailId !== lastEmailId) {
    analyzedEmails.clear();
    lastEmailId = emailId;
  }

  if (analyzedEmails.has(emailId)) return;

  const emailData = extractEmailData();
  if (!emailData) return;

  analyzedEmails.add(emailId);
  analyzeEmail(emailData, emailId);
}

function checkForGmailVirusWarning() {
  const bodyText = document.body.innerText;
  return (
    bodyText.includes('contains a virus') ||
    bodyText.includes('заштите од вируса') ||
    bodyText.includes('blocked file') ||
    bodyText.includes('Anti-virus warning') ||
    bodyText.includes('Downloading this attachment is disabled')
  );
}

function extractEmailData() {
  try {
    const subject = SELECTORS.subject.map(s => document.querySelector(s)?.innerText).find(Boolean) || '';
    const senderEmail = SELECTORS.sender.map(s => document.querySelector(s)?.getAttribute('email')).find(Boolean) || '';
    const senderName = SELECTORS.senderName.map(s => document.querySelector(s)?.innerText).find(Boolean) || '';
    const body = SELECTORS.body.map(s => document.querySelector(s)?.innerText).find(Boolean) || '';
    const attachments = extractAttachments();
    const sender = senderName ? `${senderName} <${senderEmail}>` : senderEmail;

    console.log('🔍 Extracted:', { subject, sender, bodyLength: body.length });

    if (!subject && !sender && !body) return null;

    return { subject, sender, body_plain: body, attachments };
  } catch (error) {
    console.error('❌ Error extracting email data:', error);
    return null;
  }
}

function extractAttachments() {
  const attachments = [];
  const attachmentElements = document.querySelectorAll('[data-tooltip*="Download"], .aZo, [role="listitem"] .aQy');
  attachmentElements.forEach((el, index) => {
    const filename = el.querySelector('.aV3')?.innerText ||
                     el.querySelector('.aQA')?.innerText ||
                     el.getAttribute('aria-label') ||
                     `attachment_${index + 1}`;
    const size = el.querySelector('.SaH2Ve')?.innerText || '0 KB';
    attachments.push({ filename: filename.trim(), size_display: size });
  });
  return attachments;
}

async function analyzeEmail(emailData, emailId) {
  console.log('🔬 Analyzing email...');
  try {
    const response = await fetch(BACKEND_URL, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(emailData),
    });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const result = await response.json();
    console.log('✅ Analysis result:', result);
    showWarningBanner(result, emailId);
  } catch (error) {
    console.error('❌ Analysis failed:', error);
    showErrorBanner(emailId);
  }
}

// ─── BANNER ────────────────────────────────────────────────────────────────

function showWarningBanner(result, emailId) {
  const existing = document.querySelector('.phishguard-banner');
  if (existing) existing.remove();

  const score = result.risk_score;
  const accentColor = score >= 70 ? '#ff4757' : score >= 35 ? '#ffc107' : '#00ff88';
  const icon = score >= 70 ? '🚨' : score >= 35 ? '⚠️' : '✅';
  const message = score >= 70 ? 'PHISHING DETEKTOVAN' : score >= 35 ? 'SUMNJIVA PORUKA' : 'PORUKA IZGLEDA BEZBEDNO';

  const banner = document.createElement('div');
  banner.className = 'phishguard-banner';
  banner.style.cssText = `
    position: fixed; top: 0; left: 0; right: 0; z-index: 999999;
    background: #0d1117;
    border-bottom: 2px solid ${accentColor};
    box-shadow: 0 4px 24px ${accentColor}22;
    font-family: 'IBM Plex Mono', monospace;
    clip-path: inset(0 100% 0 0);
    transition: clip-path 0.5s cubic-bezier(0.4, 0, 0.2, 1);
  `;

  banner.innerHTML = `
    <div style="display:flex;align-items:center;gap:14px;padding:11px 20px;">
      <div style="
        width:30px;height:30px;border:1px solid ${accentColor};
        display:flex;align-items:center;justify-content:center;font-size:13px;flex-shrink:0;
        box-shadow:0 0 10px ${accentColor}44;
      ">${icon}</div>
      <div style="flex:1;">
        <div style="color:${accentColor};font-weight:600;letter-spacing:2px;font-size:11px;text-transform:uppercase;">${message}</div>
        ${result.explanation_sr ? `<div style="color:#7d8590;font-size:11px;margin-top:1px;letter-spacing:0.2px;">${result.explanation_sr}</div>` : ''}
      </div>
      <button class="pg-details" style="
        background:transparent;border:1px solid ${accentColor};color:${accentColor};
        padding:5px 14px;font-family:'IBM Plex Mono',monospace;font-size:11px;
        letter-spacing:1px;cursor:pointer;text-transform:uppercase;flex-shrink:0;
      ">DETALJI ⟶</button>
    </div>
    <div style="height:1px;background:${accentColor};opacity:0.12;"></div>
  `;

  document.body.appendChild(banner);

  requestAnimationFrame(() => requestAnimationFrame(() => {
    banner.style.clipPath = 'inset(0 0% 0 0)';
  }));

  banner.querySelector('.pg-details').addEventListener('click', (e) => {
    e.stopPropagation();
    showDetailsModal(result);
  });
  // Blokiranje malicioznih linkova u email body-ju
  blockMaliciousLinks(result);
}

function showErrorBanner(emailId) {
  const existing = document.querySelector('.phishguard-banner');
  if (existing) existing.remove();

  const banner = document.createElement('div');
  banner.className = 'phishguard-banner';
  banner.style.cssText = `
    position: fixed; top: 0; left: 0; right: 0; z-index: 999999;
    background: #0d1117; border-bottom: 1px solid #21262d;
    font-family: 'IBM Plex Mono', monospace; font-size: 11px;
    opacity: 0; transition: opacity 0.3s ease;
  `;
  banner.innerHTML = `
    <div style="display:flex;align-items:center;gap:10px;padding:10px 20px;color:#7d8590;letter-spacing:0.5px;">
      <span style="color:#ff4757">⚠</span>
      PhishGuard: Ne mogu da se povežem sa backend-om
    </div>
  `;
  document.body.appendChild(banner);
  setTimeout(() => { banner.style.opacity = '1'; }, 10);
}

// ─── LINK BLOCKING ─────────────────────────────────────────────────────────

let maliciousUrlsCache = [];
let linkBlockerObserver = null;

function blockMaliciousLinks(result) {
  const malicious = result.url_analysis?.malicious_urls || [];
  const suspicious = result.url_analysis?.suspicious_urls || [];
  
  maliciousUrlsCache = malicious;

  applyLinkBlocking(malicious, suspicious);

  // Ako observer već postoji, zaustavi ga
  if (linkBlockerObserver) linkBlockerObserver.disconnect();

  // Prati DOM promene i ponovo blokiraj
  linkBlockerObserver = new MutationObserver(() => {
    applyLinkBlocking(malicious, suspicious);
  });

  const emailBody = SELECTORS.body.map(s => document.querySelector(s)).find(Boolean);
  if (emailBody) {
    linkBlockerObserver.observe(emailBody, { childList: true, subtree: true, attributes: true });
  }
}

function applyLinkBlocking(malicious, suspicious) {
  const emailBody = SELECTORS.body.map(s => document.querySelector(s)).find(Boolean);
  if (!emailBody) return;

  emailBody.querySelectorAll('a[href]').forEach(link => {
    const href = link.href;

    if (malicious.some(url => href.includes(url) || url.includes(href.split('?')[0]))) {
      if (link.dataset.pgBlocked) return; // već blokirano
      link.dataset.pgBlocked = 'true';
      link.dataset.originalHref = link.href;
      link.removeAttribute('href');
      link.style.cursor = 'not-allowed';
      link.style.textDecoration = 'line-through';
      link.style.color = '#ff4757';
      link.style.opacity = '0.7';

      ['click', 'mousedown', 'mouseup', 'contextmenu', 'touchstart'].forEach(evt => {
        link.addEventListener(evt, e => {
          e.preventDefault();
          e.stopPropagation();
          e.stopImmediatePropagation();
          return false;
        }, true);
      });

      const badge = document.createElement('span');
      badge.textContent = ' 🚨';
      badge.dataset.pgBadge = 'true';
      badge.title = `PhishGuard: Blokiran — ${link.dataset.originalHref}`;
      link.after(badge);
    }

    else if (suspicious.some(url => href.includes(url) || url.includes(href.split('?')[0]))) {
      if (link.dataset.pgWarned) return;
      link.dataset.pgWarned = 'true';
      link.style.outline = '1px solid #ffc107';
      link.style.color = '#ffc107';
      link.title = '⚠️ PhishGuard: Sumnjiv link';
    }
  });
}

function showSysadminWarning() {
  const existing = document.getElementById('phishguard-sysadmin');
  if (existing) existing.remove();

  const banner = document.createElement('div');
  banner.id = 'phishguard-sysadmin';
  banner.style.cssText = `
    position: fixed; top: 60px; right: 20px; z-index: 999999;
    background: #0d1117; border: 1px solid #ff4757;
    box-shadow: 0 0 30px rgba(255,71,87,0.3), 0 8px 32px rgba(0,0,0,0.5);
    max-width: 360px; font-family: 'IBM Plex Mono', monospace;
    opacity: 0; transform: translateX(20px);
    transition: opacity 0.3s ease, transform 0.3s ease;
  `;
  banner.innerHTML = `
    <div style="height:2px;background:#ff4757;box-shadow:0 0 12px #ff4757;"></div>
    <div style="padding:16px 18px;">
      <div style="color:#ff4757;font-weight:600;font-size:12px;letter-spacing:1.5px;text-transform:uppercase;margin-bottom:10px;">
        🚨 Maliciozni attachment
      </div>
      <div style="color:#c9d1d9;font-size:11px;line-height:1.7;margin-bottom:12px;">
        Gmail je blokirao attachment zbog sumnje na virus.<br><br>
        <span style="color:#ffc107">Šta uraditi:</span><br>
        1. Ne preuzimajte attachment<br>
        2. Kontaktirajte <span style="color:#00ff88">IT/sysadmin tim</span><br>
        3. Tražite .eml analizu u PhishGuard Web App
      </div>
      <div style="color:#7d8590;font-size:10px;border-top:1px solid #1c2333;padding-top:8px;letter-spacing:0.5px;">
        PhishGuard // Sysadmin edition
      </div>
    </div>
    <button class="pg-close-sys" style="
      position:absolute;top:10px;right:12px;background:none;border:none;
      color:#7d8590;cursor:pointer;font-size:14px;line-height:1;
    ">✕</button>
  `;

  document.body.appendChild(banner);
  setTimeout(() => {
    banner.style.opacity = '1';
    banner.style.transform = 'translateX(0)';
  }, 10);
  banner.querySelector('.pg-close-sys').addEventListener('click', () => banner.remove());
}

// ─── MODAL ─────────────────────────────────────────────────────────────────

function showDetailsModal(result) {
  const existing = document.getElementById('phishguard-modal');
  if (existing) existing.remove();

  // Inject font if not already present
  if (!document.getElementById('pg-font')) {
    const link = document.createElement('link');
    link.id = 'pg-font';
    link.rel = 'stylesheet';
    link.href = 'https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@300;400;500;600&display=swap';
    document.head.appendChild(link);
  }

  const score = result.risk_score;
  const accentColor = score >= 70 ? '#ff4757' : score >= 35 ? '#ffc107' : '#00ff88';
  const levelText = score >= 70 ? 'OPASAN' : score >= 35 ? 'SUMNJIV' : 'BEZBEDAN';
  const levelIcon = score >= 70 ? '🚨' : score >= 35 ? '⚠️' : '✅';

  // Skupi signale — bez header SPF/DKIM
  const signals = [];
  const text = result.text_analysis;
  const url = result.url_analysis;
  const header = result.header_analysis;

  if (header?.display_name_spoofing)
    signals.push({ type: 'err', text: 'Display name spoofing — ime pošiljaoca ne odgovara email adresi' });
  if (header?.reply_to_mismatch)
    signals.push({ type: 'warn', text: `Reply-To se razlikuje od pošiljaoca` });
  if (header?.typosquatting_target)
    signals.push({ type: 'err', text: `Domen imitira poznati brend: ${header.typosquatting_target}` });
  if (text?.matched_keywords?.length > 0)
    signals.push({ type: 'warn', text: `Phishing fraze: ${text.matched_keywords.slice(0, 4).join(', ')}` });
  if (text?.similarity_score > 0.3)
    signals.push({ type: 'warn', text: `Sličnost sa phishing šablonima: ${Math.round(text.similarity_score * 100)}%` });
  if (url?.malicious_urls?.length > 0)
    signals.push({ type: 'err', text: `Maliciozni URL: ${url.malicious_urls[0].substring(0, 55)}` });
  if (url?.suspicious_urls?.length > 0)
    signals.push({ type: 'warn', text: `${url.suspicious_urls.length} sumnjiv${url.suspicious_urls.length > 1 ? 'a' : 'i'} URL detektovan` });

  if (signals.length === 0)
    signals.push({ type: 'ok', text: 'Nisu detektovani sumnjivi signali' });

  const dot = (type) =>
    type === 'err' ? `<span style="color:#ff4757;font-size:13px;">✕</span>` :
    type === 'warn' ? `<span style="color:#ffc107;font-size:13px;">!</span>` :
    `<span style="color:#00ff88;font-size:13px;">✓</span>`;

  const signalsHtml = signals.map(s => `
    <div style="display:flex;gap:10px;align-items:flex-start;padding:9px 0;border-bottom:1px solid #1c2333;">
      <span style="flex-shrink:0;margin-top:1px;">${dot(s.type)}</span>
      <span style="color:#7d8590;font-size:11px;line-height:1.7;">${s.text}</span>
    </div>
  `).join('');

  const overlay = document.createElement('div');
  overlay.id = 'phishguard-modal';
  overlay.style.cssText = `
    position:fixed;top:0;left:0;right:0;bottom:0;
    background:rgba(8,11,15,0.88);z-index:1000000;
    display:flex;align-items:center;justify-content:center;
    font-family:'IBM Plex Mono',monospace;
    opacity:0;transition:opacity 0.2s ease;
  `;

  overlay.innerHTML = `
    <div id="pg-modal-box" style="
      background:#0d1117;
      border:1px solid ${accentColor}55;
      box-shadow:0 0 60px ${accentColor}18,0 24px 64px rgba(0,0,0,0.7);
      width:500px;max-height:82vh;overflow-y:auto;
      transform:translateY(14px);transition:transform 0.3s ease;
    ">
      <!-- glow top bar -->
      <div style="height:2px;background:${accentColor};box-shadow:0 0 16px ${accentColor};"></div>

      <!-- header -->
      <div style="padding:18px 22px;border-bottom:1px solid #1c2333;display:flex;align-items:center;justify-content:space-between;">
        <div style="display:flex;align-items:center;gap:12px;">
          <div style="
            width:34px;height:34px;border:1px solid ${accentColor};
            display:flex;align-items:center;justify-content:center;
            color:${accentColor};font-weight:600;font-size:13px;
            box-shadow:0 0 12px ${accentColor}33;flex-shrink:0;
          ">PG</div>
          <div>
            <div style="color:#e6edf3;font-size:13px;font-weight:600;letter-spacing:0.3px;">PhishGuard</div>
            <div style="color:#7d8590;font-size:10px;letter-spacing:1px;margin-top:2px;">DETALJNA ANALIZA // GMAIL EXTENSION</div>
          </div>
        </div>
        <button class="pg-close-modal" style="
          background:none;border:1px solid #21262d;color:#7d8590;
          width:26px;height:26px;cursor:pointer;font-size:14px;
          display:flex;align-items:center;justify-content:center;
        ">✕</button>
      </div>

      <!-- score -->
      <div style="padding:20px 22px;border-bottom:1px solid #1c2333;display:flex;align-items:center;gap:20px;">
        <div style="
          width:76px;height:76px;border-radius:50%;
          border:2px solid ${accentColor};
          display:flex;flex-direction:column;align-items:center;justify-content:center;
          flex-shrink:0;box-shadow:0 0 20px ${accentColor}2a;
        ">
          <div style="color:${accentColor};font-size:24px;font-weight:600;line-height:1;">${score}</div>
          <div style="color:#7d8590;font-size:9px;letter-spacing:1px;">/ 100</div>
        </div>
        <div>
          <div style="color:${accentColor};font-size:11px;font-weight:600;letter-spacing:2px;text-transform:uppercase;margin-bottom:6px;">
            ${levelIcon} ${levelText}
          </div>
          <div style="color:#c9d1d9;font-size:12px;line-height:1.65;">${result.explanation_sr || ''}</div>
        </div>
      </div>

      <!-- signals -->
      <div style="padding:18px 22px;border-bottom:1px solid #1c2333;">
        <div style="color:#7d8590;font-size:10px;letter-spacing:1.2px;text-transform:uppercase;margin-bottom:10px;">// Detektovani signali</div>
        ${signalsHtml}
      </div>

      <!-- advice -->
      ${result.advice_sr ? `
      <div style="padding:18px 22px;border-bottom:1px solid #1c2333;">
        <div style="color:#7d8590;font-size:10px;letter-spacing:1.2px;text-transform:uppercase;margin-bottom:10px;">// Preporuka</div>
        <div style="
          border-left:2px solid ${accentColor};padding:10px 14px;
          background:${accentColor}0a;color:#c9d1d9;font-size:11px;line-height:1.7;
        ">${result.advice_sr}</div>
      </div>` : ''}

      <!-- footer -->
      <div style="padding:14px 22px;display:flex;justify-content:flex-end;">
        <button class="pg-close-modal" style="
          background:transparent;border:1px solid #1c2333;color:#7d8590;
          padding:7px 18px;font-family:'IBM Plex Mono',monospace;font-size:11px;
          letter-spacing:1px;cursor:pointer;text-transform:uppercase;
        ">↩ ZATVORI</button>
      </div>
    </div>
  `;

  document.body.appendChild(overlay);

  requestAnimationFrame(() => {
    overlay.style.opacity = '1';
    document.getElementById('pg-modal-box').style.transform = 'translateY(0)';
  });

  overlay.addEventListener('click', (e) => { if (e.target === overlay) overlay.remove(); });
  overlay.querySelectorAll('.pg-close-modal').forEach(btn =>
    btn.addEventListener('click', () => overlay.remove())
  );
}

// ─── CHROME MESSAGE LISTENER ───────────────────────────────────────────────

chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
  if (request.action === 'analyze_current') {
    checkCurrentEmail();
    sendResponse({ success: true });
  }
});

// ─── INIT ──────────────────────────────────────────────────────────────────

if (location.hostname === 'mail.google.com' && window === window.top) {
  startMonitoring();
}