// Paddle webhook -> mint an OpenX Pro licence key (OX1) and email it to the buyer.
// Vercel serverless function. Deploy with the showcase repo (api/paddle-webhook.js).
//
// Env vars (set in the Vercel dashboard, never in code):
//   PADDLE_WEBHOOK_SECRET - LIVE notification destination secret (pdl_ntfset_...)
//   PADDLE_API_KEY        - LIVE server-side API key (resolves customer email)
//   PADDLE_SANDBOX_WEBHOOK_SECRET - optional SANDBOX destination secret; sandbox and
//                           live are separate Paddle accounts with separate secrets,
//                           API keys, products and prices, so one endpoint must be
//                           able to tell them apart (it does, by which secret verifies).
//   PADDLE_SANDBOX_API_KEY - optional SANDBOX server-side API key
//   PRO_SECRET            - same HMAC secret as api/pro/validate.js (already set)
//   RESEND_API_KEY        - Resend API key for sending the key email (free tier is fine)
//   KEY_FROM_EMAIL        - sender, e.g. "OpenX Pro <pro@openx-mo.vercel.app>" (optional)
//
// How keys work (same as pro-keys/keygen.js, no database needed):
//   key = OX1-<base32(id 5 bytes)>-<base32(HMAC-SHA256(PRO_SECRET, id)[0:5])>
//   The id is derived deterministically from the purchase, so Paddle retries and
//   subscription renewals mint the SAME key instead of a new one each time:
//     subscription purchase/renewal -> id = SHA256("sub:" + subscription_id)[0:5]
//     one-time (Lifetime) purchase  -> id = SHA256("txn:" + transaction_id)[0:5]
//   api/pro/validate.js already validates OX1 keys with PRO_SECRET, unchanged.
//
// Known v1 limits (be honest about them):
//   - A cancelled subscription's key keeps validating until a status check is
//     built (needs key->subscription mapping storage). Refunds/cancellations
//     are logged here for manual handling.
//   - The key is derivable from the Paddle transaction/subscription id, which
//     only the buyer (via their receipt) and Paddle know. Treat as equivalent
//     to "whoever holds the receipt holds the key".
//   - If the email step is not configured, the key is only written to the
//     Vercel function logs. Register the webhook destination only after the
//     env vars above are set.
const crypto = require('crypto');

const ALPH = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
function b32enc(buf) {
  let bits = 0, val = 0, out = '';
  for (const b of buf) { val = (val << 8) | b; bits += 8; while (bits >= 5) { out += ALPH[(val >>> (bits - 5)) & 31]; bits -= 5; } }
  if (bits > 0) out += ALPH[(val << (5 - bits)) & 31];
  return out;
}

function mintKeyFor(ref, secret) {
  const id = crypto.createHash('sha256').update(ref).digest().subarray(0, 5);
  const sig = crypto.createHmac('sha256', secret).update(id).digest().subarray(0, 5);
  return `OX1-${b32enc(id)}-${b32enc(sig)}`;
}

// Paddle-Signature header: "ts=<unix seconds>;h1=<hex hmac>".
// Signature = HMAC-SHA256(webhookSecret, ts + ":" + rawBody).
function verifySignature(rawBody, header, secret) {
  if (!header || !secret) return false;
  const parts = {};
  for (const kv of header.split(';')) {
    const i = kv.indexOf('=');
    if (i > 0) parts[kv.slice(0, i).trim()] = kv.slice(i + 1).trim();
  }
  if (!parts.ts || !parts.h1) return false;
  const ts = parseInt(parts.ts, 10);
  if (!Number.isFinite(ts) || Math.abs(Date.now() / 1000 - ts) > 300) return false; // 5-min replay window
  const expected = crypto.createHmac('sha256', secret).update(`${parts.ts}:${rawBody}`).digest('hex');
  try {
    return crypto.timingSafeEqual(Buffer.from(expected, 'hex'), Buffer.from(parts.h1, 'hex'));
  } catch (e) { return false; }
}

async function paddleGet(path, apiKey, env) {
  const base = env === 'sandbox' ? 'https://sandbox-api.paddle.com' : 'https://api.paddle.com';
  const r = await fetch(`${base}${path}`, {
    headers: { Authorization: `Bearer ${apiKey}`, 'Content-Type': 'application/json' },
  });
  if (!r.ok) throw new Error(`Paddle API ${r.status} on ${path}`);
  return r.json();
}

// MGL Pro licence-key email template v2 (2026-12-17, awaiting user approval — NOT deployed)
// v2 changes per user feedback: one-tap copy button (links to copy-key.html, key in URL
// fragment so it never reaches a server), metallic 3D key block with iridescent sheen
// (static gradients everywhere + Apple Mail-only sweep animation), more elegant typography,
// English by default with a 繁體中文 button anchoring to the Chinese version below.
// Approach: hand-written single-file table HTML in the Cerberus "fluid" pattern style
// (emailmonday/Cerberus, MIT — patterns adapted, code written for MGL). No build step.
// Before deploy: host assets/mgl-logo.png AND copy-key.html at mountaingrey.org root.

const LOGO_URL = 'https://mountaingrey.org/assets/mgl-logo.png';
const SITE_URL = 'https://mountaingrey.org';
const COPY_URL = 'https://mountaingrey.org/copy-key.html';
const SUPPORT_EMAIL = 'mountain.grey.design@gmail.com';

const FONT = "-apple-system,'Helvetica Neue','Segoe UI',Roboto,Arial,'PingFang TC','Microsoft JhengHei',sans-serif";
const DISPLAY = "'Dela Gothic One','Arial Black','Helvetica Neue',Arial,sans-serif";
const MONO = "'SF Mono',Consolas,'Roboto Mono',Menlo,monospace";

// Brushed gunmetal + faint iridescent wash. Outlook ignores gradients -> bgcolor #14171b.
const METAL_BG = 'background-color:#14171b;background-image:' +
  'linear-gradient(115deg,rgba(130,190,255,0.16) 0%,rgba(255,175,225,0.10) 32%,rgba(165,255,225,0.08) 58%,rgba(255,225,170,0.06) 78%,rgba(130,190,255,0) 100%),' +
  'linear-gradient(160deg,#050607 0%,#1d2126 26%,#3d434c 41%,#12151a 54%,#2c313a 70%,#0a0c0e 88%,#050607 100%);';

function keyBlock(key, copyUrl, label, copyLabel) {
  return `
  <tr><td class="pad" style="padding:34px 44px 0 44px;">
    <table role="presentation" width="100%" cellpadding="0" cellspacing="0" class="keyblock" bgcolor="#14171b" style="${METAL_BG}border:1px solid #4b525c;border-radius:16px;box-shadow:inset 0 1px 0 rgba(255,255,255,0.28),inset 0 -1px 0 rgba(0,0,0,0.85),inset 1px 0 0 rgba(255,255,255,0.07),inset -1px 0 0 rgba(0,0,0,0.6),0 18px 34px rgba(17,19,22,0.28);">
      <tr><td align="center" style="padding:30px 24px 0 24px;font-family:${FONT};font-size:10px;font-weight:700;letter-spacing:4px;color:#aeb6c0;">${label}</td></tr>
      <tr><td align="center" style="padding:14px 24px 0 24px;"><div style="height:1px;background-color:rgba(255,255,255,0.14);font-size:0;line-height:0;">&nbsp;</div></td></tr>
      <tr><td align="center" class="keycode" style="padding:20px 18px 6px 18px;font-family:${MONO};font-size:27px;font-weight:700;letter-spacing:2px;color:#ffffff;text-shadow:0 1px 0 rgba(0,0,0,0.9),0 0 18px rgba(170,205,255,0.35);word-break:break-all;">${key}</td></tr>
      <tr><td align="center" style="padding:18px 24px 30px 24px;">
        <table role="presentation" cellpadding="0" cellspacing="0"><tr>
          <td align="center" bgcolor="#e8ebee" style="border-radius:999px;background-color:#e8ebee;background-image:linear-gradient(180deg,#ffffff 0%,#dfe4e9 45%,#b9c1ca 100%);box-shadow:inset 0 1px 0 rgba(255,255,255,0.95),0 6px 16px rgba(0,0,0,0.45);">
            <a href="${copyUrl}" target="_blank" style="display:inline-block;padding:13px 30px;font-family:${FONT};font-size:14px;font-weight:700;letter-spacing:1.5px;color:#14171b;">&#10697;&nbsp;&nbsp;${copyLabel}</a>
          </td>
        </tr></table>
      </td></tr>
    </table>
  </td></tr>`;
}

function steps(items) {
  return items.map((item) => { const t = item; const last = item[2]; return `
      <tr>
        <td valign="top" style="width:38px;${last ? '' : 'padding-bottom:20px;'}"><div style="width:26px;height:26px;border-radius:13px;border:1px solid #D5D9DC;background-color:#F6F8F9;font-family:${FONT};font-size:13px;font-weight:700;line-height:26px;text-align:center;color:#111111;">${t[0]}</div></td>
        <td valign="top" style="${last ? '' : 'padding-bottom:20px;'}font-family:${FONT};font-size:15.5px;line-height:26px;color:#3c4147;">${t[1]}</td>
      </tr>`; }).join('');
}

function langToggle(active) {
  const en = active === 'en';
  const btn = (href, label, on) => `<td align="center" ${on ? 'bgcolor="#111111"' : ''} style="border-radius:999px;${on ? 'background-color:#111111;' : 'border:1px solid #c9ced4;background-color:#ffffff;'}"><a href="${href}" style="display:inline-block;padding:10px 22px;font-family:${FONT};font-size:13px;font-weight:700;letter-spacing:1px;color:${on ? '#ffffff' : '#3c4147'};">${label}</a></td>`;
  return `
  <tr><td class="pad" align="center" style="padding:36px 44px 0 44px;">
    <table role="presentation" cellpadding="0" cellspacing="0"><tr>
      ${btn('#en', 'ENGLISH', en)}<td style="width:10px;font-size:0;">&nbsp;</td>${btn('#zh', '繁體中文', !en)}
    </tr></table>
  </td></tr>`;
}

function keyEmailHtml({ key, planLabel, logoUrl = LOGO_URL }) {
  const plan = planLabel || 'MGL Pro';
  const copyUrl = COPY_URL + '#' + encodeURIComponent(key);
  const copyUrlZh = COPY_URL + '?lang=zh#' + encodeURIComponent(key);
  return `<!DOCTYPE html>
<html lang="en" xmlns="http://www.w3.org/1999/xhtml" xmlns:v="urn:schemas-microsoft-com:vml" xmlns:o="urn:schemas-microsoft-com:office:office">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light">
<meta name="supported-color-schemes" content="light">
<title>Your MGL Pro licence key</title>
<!--[if mso]><xml><o:OfficeDocumentSettings><o:PixelsPerInch>96</o:PixelsPerInch></o:OfficeDocumentSettings></xml><![endif]-->
<style>
  @import url('https://fonts.googleapis.com/css2?family=Dela+Gothic+One&display=swap');
  html,body{margin:0!important;padding:0!important;height:100%!important;width:100%!important}
  *{-ms-text-size-adjust:100%;-webkit-text-size-adjust:100%}
  table,td{mso-table-lspace:0pt!important;mso-table-rspace:0pt!important;border-collapse:collapse!important}
  img{-ms-interpolation-mode:bicubic;border:0;height:auto;line-height:100%;outline:none;text-decoration:none}
  a{text-decoration:none}
  /* Apple Mail only: slow iridescent sheen sweeping across the metal key block.
     Gmail/Outlook strip this and keep the static metallic gradients. */
  @media (prefers-reduced-motion: no-preference){
    .keyblock{background-size:220% 220%,100% 100%!important;animation:mgl-sheen 7s ease-in-out infinite alternate}
    @keyframes mgl-sheen{from{background-position:0% 0%,0 0}to{background-position:100% 60%,0 0}}
  }
  @media only screen and (max-width:620px){
    .card{border-radius:0!important;border-left:0!important;border-right:0!important}
    .pad{padding-left:24px!important;padding-right:24px!important}
    .h1{font-size:31px!important;line-height:38px!important}
    .keycode{font-size:19px!important;letter-spacing:1px!important}
    .wordmark{font-size:13px!important;letter-spacing:1.5px!important}
  }
</style>
</head>
<body style="margin:0;padding:0;word-spacing:normal;background-color:#EAEDEF;">
<div style="display:none;font-size:1px;line-height:1px;max-height:0;max-width:0;opacity:0;overflow:hidden;mso-hide:all;">Your MGL Pro licence key is inside — unlocks every Mountain Grey Lab tool.&zwnj;&nbsp;&zwnj;&nbsp;&zwnj;&nbsp;&zwnj;&nbsp;&zwnj;&nbsp;&zwnj;&nbsp;</div>
<center role="article" aria-roledescription="email" lang="en" style="width:100%;background-color:#EAEDEF;">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background-color:#EAEDEF;">
<tr><td align="center" style="padding:36px 12px 44px 12px;">
<!--[if mso]><table role="presentation" width="600" cellpadding="0" cellspacing="0"><tr><td><![endif]-->
<table role="presentation" class="card" width="100%" cellpadding="0" cellspacing="0" style="max-width:600px;background-color:#ffffff;border:1px solid #D5D9DC;border-radius:18px;overflow:hidden;box-shadow:0 24px 48px rgba(17,19,22,0.10);">

  <!-- Header -->
  <tr><td class="pad" style="padding:36px 44px 0 44px;">
    <table role="presentation" width="100%" cellpadding="0" cellspacing="0"><tr>
      <td valign="middle" style="width:80px;"><img src="${logoUrl}" width="66" alt="Mountain Grey Lab" style="display:block;width:66px;max-width:66px;"></td>
      <td valign="middle" class="wordmark" style="font-family:${DISPLAY};font-size:15px;letter-spacing:2.5px;line-height:21px;color:#111111;">MOUNTAIN GREY<br>LAB</td>
      <td valign="middle" align="right" style="font-family:${FONT};font-size:11px;font-weight:700;letter-spacing:3px;color:#8a867e;">MGL&nbsp;PRO</td>
    </tr></table>
  </td></tr>
  <tr><td class="pad" style="padding:26px 44px 0 44px;"><div style="border-top:1px solid #e3e7ea;font-size:0;line-height:0;">&nbsp;</div></td></tr>

  <!-- English (default) -->
  <tr><td class="pad" style="padding:36px 44px 0 44px;">
    <a name="en" id="en"></a>
    <div style="font-family:${FONT};font-size:11px;font-weight:700;letter-spacing:4px;color:#8a867e;">LICENCE KEY</div>
    <h1 class="h1" style="margin:16px 0 0 0;font-family:${DISPLAY};font-size:40px;line-height:47px;font-weight:400;letter-spacing:0.5px;color:#111111;">Your key<br>is ready.</h1>
    <p style="margin:20px 0 0 0;font-family:${FONT};font-size:16.5px;line-height:28px;color:#3c4147;">Thank you for buying <strong style="color:#111111;">MGL Pro (${plan})</strong>. One key unlocks Pro in every Mountain Grey Lab tool &mdash; keep this email somewhere safe.</p>
  </td></tr>
${keyBlock(key, copyUrl, 'YOUR LICENCE KEY', 'COPY KEY')}
  <tr><td class="pad" align="center" style="padding:16px 44px 0 44px;font-family:${FONT};font-size:12.5px;line-height:19px;color:#8a867e;">Tap Copy Key and it opens a page with a one-tap copy button.<br>Or long-press the key above to select it.</td></tr>

  <tr><td class="pad" style="padding:38px 44px 0 44px;">
    <div style="font-family:${FONT};font-size:11px;font-weight:700;letter-spacing:4px;color:#8a867e;">HOW TO USE IT</div>
    <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="margin-top:20px;">${steps([
      ['1', `Open any tool at <a href="${SITE_URL}" style="color:#111111;font-weight:700;text-decoration:underline;">mountaingrey.org</a>`],
      ['2', 'Tap <strong style="color:#111111;">Pro</strong> and paste your key'],
      ['3', 'Done &mdash; Pro is unlocked on that device, in every tool', true],
    ])}
    </table>
  </td></tr>

  <tr><td class="pad" align="center" style="padding:38px 44px 0 44px;">
    <table role="presentation" cellpadding="0" cellspacing="0"><tr>
      <td align="center" bgcolor="#111111" style="border-radius:999px;background-color:#111111;background-image:linear-gradient(180deg,#2b3038 0%,#111111 55%);box-shadow:inset 0 1px 0 rgba(255,255,255,0.25),0 10px 22px rgba(17,19,22,0.22);">
        <a href="${SITE_URL}" target="_blank" style="display:inline-block;padding:16px 38px;font-family:${FONT};font-size:15px;font-weight:700;letter-spacing:1.5px;color:#ffffff;">OPEN MOUNTAIN GREY LAB&nbsp;&rarr;</a>
      </td>
    </tr></table>
  </td></tr>

  <tr><td class="pad" style="padding:34px 44px 0 44px;">
    <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background-color:#F6F8F9;border:1px solid #e3e7ea;border-radius:14px;">
      <tr><td style="padding:22px 26px;font-family:${FONT};font-size:13.5px;line-height:22px;color:#6b7078;">
        This key is your proof of purchase. Lost it, or anything not working? Write to <a href="mailto:${SUPPORT_EMAIL}" style="color:#111111;font-weight:700;">${SUPPORT_EMAIL}</a> and we will sort it out.<br><br>
        Didn&rsquo;t make this purchase? Just reply to this email and let us know.
      </td></tr>
    </table>
  </td></tr>
${langToggle('en')}

  <!-- Divider to Chinese version -->
  <tr><td class="pad" style="padding:40px 44px 0 44px;">
    <table role="presentation" width="100%" cellpadding="0" cellspacing="0"><tr>
      <td style="border-top:1px solid #e3e7ea;font-size:0;">&nbsp;</td>
      <td align="center" style="width:120px;font-family:${FONT};font-size:11px;font-weight:700;letter-spacing:3px;color:#b3b9c0;">繁體中文版</td>
      <td style="border-top:1px solid #e3e7ea;font-size:0;">&nbsp;</td>
    </tr></table>
  </td></tr>

  <!-- Chinese -->
  <tr><td class="pad" style="padding:32px 44px 0 44px;">
    <a name="zh" id="zh"></a>
    <div style="font-family:${FONT};font-size:11px;font-weight:700;letter-spacing:4px;color:#8a867e;">授權碼</div>
    <h2 class="h1" style="margin:16px 0 0 0;font-family:${FONT};font-size:32px;line-height:42px;font-weight:800;letter-spacing:1px;color:#111111;">你嘅授權碼<br>準備好喇。</h2>
    <p style="margin:20px 0 0 0;font-family:${FONT};font-size:16px;line-height:28px;color:#3c4147;">多謝你購買 <strong style="color:#111111;">MGL Pro（${plan}）</strong>。一條授權碼，解鎖所有 Mountain Grey Lab 工具嘅 Pro 功能——請保管好呢封電郵。</p>
  </td></tr>
${keyBlock(key, copyUrlZh, '你嘅授權碼', '複製授權碼')}
  <tr><td class="pad" align="center" style="padding:16px 44px 0 44px;font-family:${FONT};font-size:12.5px;line-height:19px;color:#8a867e;">撳「複製授權碼」會開一個有一鍵複製掣嘅頁面；<br>或者長按上面條碼全行選取。</td></tr>

  <tr><td class="pad" style="padding:38px 44px 0 44px;">
    <div style="font-family:${FONT};font-size:11px;font-weight:700;letter-spacing:4px;color:#8a867e;">點用</div>
    <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="margin-top:20px;">${steps([
      ['1', `去 <a href="${SITE_URL}" style="color:#111111;font-weight:700;text-decoration:underline;">mountaingrey.org</a> 開任何一個工具`],
      ['2', '撳 <strong style="color:#111111;">Pro</strong>，貼上授權碼'],
      ['3', '搞掂——嗰部裝置所有工具都解鎖 Pro', true],
    ])}
    </table>
  </td></tr>

  <tr><td class="pad" style="padding:34px 44px 0 44px;">
    <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background-color:#F6F8F9;border:1px solid #e3e7ea;border-radius:14px;">
      <tr><td style="padding:22px 26px;font-family:${FONT};font-size:13.5px;line-height:22px;color:#6b7078;">
        授權碼係你嘅購買證明。唔見咗或者用唔到，寫信去 <a href="mailto:${SUPPORT_EMAIL}" style="color:#111111;font-weight:700;">${SUPPORT_EMAIL}</a>，我哋幫你搞掂。<br><br>
        如果你冇買過，直接回覆呢封電郵話我哋知。
      </td></tr>
    </table>
  </td></tr>
${langToggle('zh')}

  <!-- Footer -->
  <tr><td class="pad" align="center" style="padding:40px 44px 38px 44px;">
    <img src="${logoUrl}" width="42" alt="" style="display:block;width:42px;max-width:42px;margin:0 auto;">
    <div style="margin-top:16px;font-family:${FONT};font-size:12px;line-height:20px;letter-spacing:0.5px;color:#8a867e;">
      Mountain Grey Lab &middot; <a href="${SITE_URL}" style="color:#8a867e;text-decoration:underline;">mountaingrey.org</a><br>
      Mountain Grey Design LTD.
    </div>
  </td></tr>

</table>
<!--[if mso]></td></tr></table><![endif]-->
</td></tr>
</table>
</center>
</body>
</html>`;
}

function keyEmailText({ key, planLabel }) {
  const plan = planLabel || 'MGL Pro';
  const copyUrl = COPY_URL + '#' + encodeURIComponent(key);
  return [
    'MOUNTAIN GREY LAB — MGL PRO',
    '',
    'Your key is ready.',
    `Thank you for buying MGL Pro (${plan}). One key unlocks Pro in every`,
    'Mountain Grey Lab tool — keep this email somewhere safe.',
    '',
    'YOUR LICENCE KEY',
    '',
    `    ${key}`,
    '',
    `Copy it here: ${copyUrl}`,
    '',
    'HOW TO USE IT',
    '1. Open any tool at https://mountaingrey.org',
    '2. Tap Pro and paste your key',
    '3. Done — Pro is unlocked on that device, in every tool',
    '',
    'This key is your proof of purchase.',
    `Lost it, or anything not working? Write to ${SUPPORT_EMAIL}.`,
    '',
    "Didn't make this purchase? Just reply to this email and let us know.",
    '',
    '— — — 繁體中文版 — — —',
    '',
    '你嘅授權碼準備好喇。',
    `多謝你購買 MGL Pro（${plan}）。一條授權碼，解鎖所有工具嘅 Pro 功能。`,
    '',
    '你嘅授權碼',
    '',
    `    ${key}`,
    '',
    `喺呢度複製：${COPY_URL}?lang=zh#${encodeURIComponent(key)}`,
    '',
    '點用',
    '1. 去 mountaingrey.org 開任何一個工具',
    '2. 撳 Pro，貼上授權碼',
    '3. 搞掂——嗰部裝置所有工具都解鎖 Pro',
    '',
    '授權碼係你嘅購買證明。',
    `唔見咗或者用唔到，寫信去 ${SUPPORT_EMAIL}。`,
    '',
    '如果你冇買過，直接回覆呢封電郵話我哋知。',
    '',
    '— Mountain Grey Lab (Mountain Grey Design LTD.)',
    'https://mountaingrey.org',
  ].join('\n');
}

if (typeof module !== 'undefined') module.exports = { keyEmailHtml, keyEmailText };

async function sendKeyEmail(to, key, planLabel, resendKey, from) {
  const r = await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: { Authorization: `Bearer ${resendKey}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      from: from || 'Mountain Grey Lab <pro@mountaingrey.org>',
      to: [to],
      subject: 'Your MGL Pro licence key',
      html: keyEmailHtml({ key, planLabel }),
      text: keyEmailText({ key, planLabel }),
    }),
  });
  if (!r.ok) throw new Error(`Resend ${r.status}: ${await r.text()}`);
}

// Is this the first transaction for the subscription? Renewals must not re-email.
async function isFirstSubscriptionTransaction(subscriptionId, apiKey, env) {
  try {
    const j = await paddleGet(`/transactions?subscription_id=${encodeURIComponent(subscriptionId)}&per_page=2`, apiKey, env);
    const list = (j && j.data) || [];
    return list.length <= 1;
  } catch (e) {
    return true; // if we cannot check, send the key rather than lose it
  }
}

function readRawBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

async function handleEvent(event, env) {
  const type = event.event_type;
  const data = event.data || {};
  const log = (...a) => console.log('[paddle-webhook]', ...a);

  if (type === 'transaction.completed') {
    const secret = (process.env.PRO_SECRET || '').trim();
    if (!secret) { log('PRO_SECRET missing, cannot mint key'); return { ok: false, reason: 'no-pro-secret' }; }
    const subId = data.subscription_id || null;
    const txnId = data.id || '';
    const ref = subId ? `sub:${subId}` : `txn:${txnId}`;
    const key = mintKeyFor(ref, secret);
    const priceId = (data.items && data.items[0] && data.items[0].price && data.items[0].price.id) || '';
    const planLabel = subId ? 'subscription' : 'Lifetime';
    const apiKey = (env === 'sandbox' ? process.env.PADDLE_SANDBOX_API_KEY : process.env.PADDLE_API_KEY) || '';
    log(`transaction.completed env=${env} price=${priceId} sub=${subId || '-'} txn=${txnId} key=${key}`);

    // Renewals: same key, no new email.
    if (subId && apiKey) {
      const first = await isFirstSubscriptionTransaction(subId, apiKey, env);
      if (!first) { log('renewal, key unchanged, no email'); return { ok: true, emailed: false, renewal: true }; }
    }

    // Resolve buyer email via Paddle API (webhooks carry customer_id, not email).
    let email = null;
    if (apiKey && data.customer_id) {
      try {
        const c = await paddleGet(`/customers/${encodeURIComponent(data.customer_id)}`, apiKey, env);
        email = c && c.data && c.data.email;
      } catch (e) { log('customer lookup failed:', e.message); }
    }
    if (!email) { log('no buyer email resolved; key only in logs'); return { ok: true, emailed: false, keyLogged: true }; }
    if (!process.env.RESEND_API_KEY) { log('RESEND_API_KEY missing; key only in logs'); return { ok: true, emailed: false, keyLogged: true }; }
    try {
      await sendKeyEmail(email, key, planLabel, process.env.RESEND_API_KEY, process.env.KEY_FROM_EMAIL);
    } catch (e) {
      // Email failure must not fail the webhook: Paddle would retry and mark
      // the delivery failed even though the key was minted. Key stays in logs.
      log('key email failed:', e.message);
      return { ok: true, emailed: false, keyLogged: true };
    }
    log(`key emailed to ${email}`);
    return { ok: true, emailed: true };
  }

  if (type === 'subscription.canceled' || type === 'adjustment.created') {
    // v1: log for manual revocation. The key keeps validating until a status
    // check is built; handle refunds/cancellations by hand for now.
    log(`${type} sub=${data.subscription_id || '-'} txn=${data.transaction_id || data.id || '-'}`);
    return { ok: true, noted: true };
  }

  log(`ignored ${type}`);
  return { ok: true, ignored: true };
}

module.exports = async (req, res) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Paddle-Signature');
  if (req.method === 'OPTIONS') { res.status(200).end(); return; }
  if (req.method !== 'POST') { res.status(405).json({ ok: false, error: 'POST only' }); return; }
  try {
    const raw = await readRawBody(req);
    const sig = req.headers['paddle-signature'];
    let env = null;
    if (verifySignature(raw, sig, (process.env.PADDLE_WEBHOOK_SECRET || '').trim())) env = 'live';
    else if (verifySignature(raw, sig, (process.env.PADDLE_SANDBOX_WEBHOOK_SECRET || '').trim())) env = 'sandbox';
    if (!env) {
      res.status(401).json({ ok: false, error: 'bad signature' });
      return;
    }
    let event;
    try { event = JSON.parse(raw); } catch (e) { res.status(400).json({ ok: false, error: 'bad json' }); return; }
    const result = await handleEvent(event, env);
    res.status(200).json({ ok: true, ...result });
  } catch (e) {
    console.error('[paddle-webhook] error:', e);
    res.status(500).json({ ok: false, error: 'handler error' });
  }
};

// Exported for local testing.
module.exports._test = { verifySignature, mintKeyFor, b32enc, handleEvent };
