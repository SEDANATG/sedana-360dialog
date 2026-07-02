import express from 'express';
import P from 'pino';
import crypto from 'node:crypto';
import net from 'node:net';
import dns from 'node:dns/promises';

const logger = P({ level: process.env.LOG_LEVEL || 'info' });
const app = express();

app.use(express.json({ limit: '1mb' }));
app.use(express.urlencoded({ extended: true, limit: '1mb' }));

const port = Number(process.env.DIALOG360_PORT || 3031);
const apiSecret = process.env.DIALOG360_API_SECRET || '';
const d360ApiKey = process.env.DIALOG360_API_KEY || '';
const d360ApiBase = (process.env.DIALOG360_API_BASE_URL || 'https://waba-v2.360dialog.io').replace(/\/$/, '');
const inboundWebhookSecret = process.env.DIALOG360_INBOUND_WEBHOOK_SECRET || '';
const businessPhone = process.env.DIALOG360_PHONE_NUMBER || '';
const wordpressWebhookUrl = process.env.WORDPRESS_WEBHOOK_URL || '';
const wordpressWebhookToken = process.env.WORDPRESS_WEBHOOK_TOKEN || '';

const startedAt = new Date().toISOString();

function secretMatches(provided, expected = apiSecret) {
  if (!expected || !provided) return false;
  const a = Buffer.from(String(provided));
  const b = Buffer.from(String(expected));
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

const RL_WINDOW_MS = 60_000;
const rlBuckets = new Map();
function rateLimit(max, keyFn = (req) => req.ip) {
  return (req, res, next) => {
    const key = keyFn(req) || 'unknown';
    const now = Date.now();
    const entry = rlBuckets.get(key);
    if (!entry || entry.resetAt < now) {
      rlBuckets.set(key, { count: 1, resetAt: now + RL_WINDOW_MS });
      return next();
    }
    entry.count += 1;
    if (entry.count > max) {
      return res.status(429).json({ ok: false, error: 'rate_limited' });
    }
    return next();
  };
}
setInterval(() => {
  const now = Date.now();
  for (const [k, v] of rlBuckets) if (v.resetAt < now) rlBuckets.delete(k);
}, 300_000).unref?.();

const privateBlockList = new net.BlockList();
privateBlockList.addSubnet('127.0.0.0', 8, 'IPv4');
privateBlockList.addSubnet('10.0.0.0', 8, 'IPv4');
privateBlockList.addSubnet('172.16.0.0', 12, 'IPv4');
privateBlockList.addSubnet('192.168.0.0', 16, 'IPv4');
privateBlockList.addSubnet('169.254.0.0', 16, 'IPv4');
privateBlockList.addSubnet('0.0.0.0', 8, 'IPv4');
privateBlockList.addSubnet('::1', 128, 'IPv6');
privateBlockList.addSubnet('fc00::', 7, 'IPv6');
privateBlockList.addSubnet('fe80::', 10, 'IPv6');

function isPrivateHost(ip) {
  const fam = net.isIP(ip);
  if (fam === 4) return privateBlockList.check(ip, 'IPv4');
  if (fam === 6) return privateBlockList.check(ip, 'IPv6');
  return true;
}

async function assertSafeImageUrl(rawUrl) {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { ok: false, error: 'invalid_url' };
  }
  if (parsed.protocol !== 'https:') {
    return { ok: false, error: 'https_required' };
  }
  const host = parsed.hostname;
  if (net.isIP(host)) {
    if (isPrivateHost(host)) return { ok: false, error: 'private_host' };
    return { ok: true, url: parsed.href };
  }
  try {
    const addrs = await dns.lookup(host, { all: true });
    if (addrs.length === 0) return { ok: false, error: 'unresolved_host' };
    for (const a of addrs) {
      if (isPrivateHost(a.address)) return { ok: false, error: 'private_host' };
    }
    return { ok: true, url: parsed.href };
  } catch {
    return { ok: false, error: 'unresolved_host' };
  }
}

function requireAuth(req, res, next) {
  if (!apiSecret) {
    return res.status(503).json({ ok: false, error: 'api_secret_not_configured' });
  }
  const headerSecret = req.get('x-sedana-360dialog-secret') || req.get('x-sedana-baileys-secret') || '';
  const bearer = (req.get('authorization') || '').replace(/^Bearer\s+/i, '');
  if (secretMatches(headerSecret) || secretMatches(bearer)) {
    return next();
  }
  return res.status(401).json({ ok: false, error: 'unauthorized' });
}

function normalizePhone(to) {
  return String(to || '').replace(/[^\d]/g, '');
}

function toWebhookContactJid(phone) {
  const digits = normalizePhone(phone);
  if (!digits) return '';
  return `${digits}@c.us`;
}

function connectionState() {
  if (!d360ApiKey) return 'not_configured';
  return 'connected';
}

function publicStatus() {
  const state = connectionState();
  return {
    ok: true,
    state,
    connected: state === 'connected',
    qr_available: false,
    provider: '360dialog',
    user: businessPhone
      ? { id: businessPhone.includes('@') ? businessPhone : `${normalizePhone(businessPhone)}@s.whatsapp.net` }
      : null,
    started_at: startedAt,
    last_disconnect_reason: null
  };
}

async function d360Request(path, body) {
  if (!d360ApiKey) {
    throw new Error('api_key_not_configured');
  }
  const response = await fetch(`${d360ApiBase}${path}`, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      'D360-API-KEY': d360ApiKey
    },
    body: JSON.stringify(body)
  });
  const text = await response.text();
  let decoded;
  try {
    decoded = JSON.parse(text);
  } catch {
    decoded = { raw: text };
  }
  if (!response.ok) {
    const err = new Error('d360_request_failed');
    err.status = response.status;
    err.payload = decoded;
    throw err;
  }
  return decoded;
}

async function postWordPressWebhook(payload) {
  if (!wordpressWebhookUrl) {
    logger.warn({ payload }, 'WORDPRESS_WEBHOOK_URL not configured; incoming message ignored');
    return;
  }
  const body = JSON.stringify(payload);
  const signature = wordpressWebhookToken
    ? `sha256=${crypto.createHmac('sha256', wordpressWebhookToken).update(body).digest('hex')}`
    : '';
  const response = await fetch(wordpressWebhookUrl, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      ...(signature ? { 'x-hcte-webhook-signature': signature } : {})
    },
    body
  });
  if (!response.ok) {
    const errBody = await response.text();
    logger.warn({ status: response.status, body: errBody }, 'WordPress webhook rejected payload');
  }
}

function readMessageBody(message) {
  if (!message || typeof message !== 'object') return '';
  if (message.type === 'text' && message.text?.body) return String(message.text.body);
  if (message.type === 'image' && message.image?.caption) return String(message.image.caption);
  if (message.type === 'button' && message.button?.text) return String(message.button.text);
  if (message.type === 'interactive') {
    if (message.interactive?.button_reply?.title) return String(message.interactive.button_reply.title);
    if (message.interactive?.list_reply?.title) return String(message.interactive.list_reply.title);
  }
  return '';
}

function extractInboundMessages(payload) {
  const results = [];
  if (!payload || payload.object !== 'whatsapp_business_account' || !Array.isArray(payload.entry)) {
    return results;
  }
  for (const entry of payload.entry) {
    for (const change of entry?.changes || []) {
      if (change?.field !== 'messages') continue;
      const value = change.value || {};
      const metadata = value.metadata || {};
      const toPhone = metadata.display_phone_number || businessPhone || '';
      for (const message of value.messages || []) {
        if (!message.from) continue;
        const body = readMessageBody(message);
        results.push({
          id: message.id || '',
          from: toWebhookContactJid(message.from),
          rawFrom: message.from,
          to: toPhone ? toWebhookContactJid(toPhone) : '',
          type: 'chat',
          body,
          fromMe: false,
          self: false,
          time: Number(message.timestamp || Math.floor(Date.now() / 1000))
        });
      }
    }
  }
  return results;
}

async function forwardInboundPayload(payload) {
  const messages = extractInboundMessages(payload);
  for (const data of messages) {
    await postWordPressWebhook({
      event_type: 'message_received',
      instanceId: '360dialog',
      data
    });
  }
}

function verifyInboundWebhook(req) {
  if (!inboundWebhookSecret) return true;
  const provided = req.get('x-sedana-360dialog-webhook-secret') || req.get('x-dialog360-webhook-secret') || '';
  return secretMatches(provided, inboundWebhookSecret);
}

app.use(rateLimit(120));
const sendLimiter = rateLimit(30);

app.get('/health', (_req, res) => {
  res.json({ ok: true, state: connectionState(), provider: '360dialog' });
});

app.get('/status', requireAuth, (_req, res) => {
  res.json(publicStatus());
});

app.get('/qr', requireAuth, (_req, res) => {
  res.json({
    ok: true,
    state: connectionState(),
    qr: null,
    qr_image: null,
    message: '360dialog uses the official WhatsApp Business API — no QR pairing required.'
  });
});

app.post('/send/text', sendLimiter, requireAuth, async (req, res) => {
  try {
    if (connectionState() !== 'connected') {
      return res.status(409).json({ ok: false, error: 'not_connected', state: connectionState() });
    }
    const to = normalizePhone(req.body.to);
    if (!to) {
      return res.status(400).json({ ok: false, error: 'missing_phone' });
    }
    const sent = await d360Request('/messages', {
      messaging_product: 'whatsapp',
      recipient_type: 'individual',
      to,
      type: 'text',
      text: { body: String(req.body.message || '') }
    });
    const id = sent?.messages?.[0]?.id || null;
    res.json({ ok: true, id, to: `${to}@s.whatsapp.net`, provider: '360dialog' });
  } catch (err) {
    logger.error({ err, status: err.status, payload: err.payload }, 'Failed to send WhatsApp text via 360dialog');
    res.status(500).json({ ok: false, error: 'send_failed' });
  }
});

app.post('/send/template', sendLimiter, requireAuth, async (req, res) => {
  try {
    if (connectionState() !== 'connected') {
      return res.status(409).json({ ok: false, error: 'not_connected', state: connectionState() });
    }
    const to = normalizePhone(req.body.to);
    const template = req.body.template;
    if (!to) {
      return res.status(400).json({ ok: false, error: 'missing_phone' });
    }
    if (!template || typeof template !== 'object' || !template.name) {
      return res.status(400).json({ ok: false, error: 'missing_template' });
    }
    const sent = await d360Request('/messages', {
      messaging_product: 'whatsapp',
      recipient_type: 'individual',
      to,
      type: 'template',
      template
    });
    const id = sent?.messages?.[0]?.id || null;
    res.json({ ok: true, id, to: `${to}@s.whatsapp.net`, provider: '360dialog', kind: 'template' });
  } catch (err) {
    logger.error({ err, status: err.status, payload: err.payload }, 'Failed to send WhatsApp template via 360dialog');
    res.status(500).json({ ok: false, error: 'send_failed' });
  }
});

app.post('/send/image', sendLimiter, requireAuth, async (req, res) => {
  try {
    if (connectionState() !== 'connected') {
      return res.status(409).json({ ok: false, error: 'not_connected', state: connectionState() });
    }
    const to = normalizePhone(req.body.to);
    const imageUrl = String(req.body.image_url || req.body.image || '');
    if (!to) {
      return res.status(400).json({ ok: false, error: 'missing_phone' });
    }
    if (!imageUrl) {
      return res.status(400).json({ ok: false, error: 'missing_image_url' });
    }
    const safe = await assertSafeImageUrl(imageUrl);
    if (!safe.ok) {
      return res.status(400).json({ ok: false, error: safe.error });
    }
    const sent = await d360Request('/messages', {
      messaging_product: 'whatsapp',
      recipient_type: 'individual',
      to,
      type: 'image',
      image: {
        link: safe.url,
        caption: String(req.body.caption || req.body.message || '')
      }
    });
    const id = sent?.messages?.[0]?.id || null;
    res.json({ ok: true, id, to: `${to}@s.whatsapp.net`, provider: '360dialog' });
  } catch (err) {
    logger.error({ err, status: err.status, payload: err.payload }, 'Failed to send WhatsApp image via 360dialog');
    res.status(500).json({ ok: false, error: 'send_failed' });
  }
});

app.post('/session/restart', requireAuth, (_req, res) => {
  res.json(publicStatus());
});

app.post('/session/logout', requireAuth, (_req, res) => {
  res.json({
    ...publicStatus(),
    message: '360dialog sessions are managed in the 360dialog / Meta Business dashboard.'
  });
});

app.get('/webhook/config', requireAuth, async (_req, res) => {
  try {
    if (!d360ApiKey) {
      return res.status(409).json({ ok: false, error: 'api_key_not_configured' });
    }
    const response = await fetch(`${d360ApiBase}/v1/configs/webhook`, {
      headers: { 'D360-API-KEY': d360ApiKey }
    });
    const body = await response.json().catch(() => ({}));
    res.status(response.ok ? 200 : 502).json({ ok: response.ok, config: body });
  } catch (err) {
    logger.error({ err }, 'Failed to fetch 360dialog webhook config');
    res.status(500).json({ ok: false, error: 'config_fetch_failed' });
  }
});

app.post('/webhook/configure', requireAuth, async (req, res) => {
  try {
    if (!d360ApiKey) {
      return res.status(409).json({ ok: false, error: 'api_key_not_configured' });
    }
    const url = String(req.body.url || '').trim();
    if (!url) {
      return res.status(400).json({ ok: false, error: 'missing_url' });
    }
    const headers = {};
    if (inboundWebhookSecret) {
      headers['X-Sedana-360dialog-Webhook-Secret'] = inboundWebhookSecret;
    }
    const response = await fetch(`${d360ApiBase}/v1/configs/webhook`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'D360-API-KEY': d360ApiKey
      },
      body: JSON.stringify({ url, headers })
    });
    const body = await response.json().catch(() => ({}));
    res.status(response.ok ? 200 : 502).json({ ok: response.ok, config: body });
  } catch (err) {
    logger.error({ err }, 'Failed to configure 360dialog webhook');
    res.status(500).json({ ok: false, error: 'config_set_failed' });
  }
});

app.post('/webhook/inbound', rateLimit(300), async (req, res) => {
  if (!verifyInboundWebhook(req)) {
    return res.status(401).json({ ok: false, error: 'unauthorized' });
  }
  try {
    await forwardInboundPayload(req.body);
    res.status(200).json({ ok: true });
  } catch (err) {
    logger.error({ err }, 'Failed to process 360dialog inbound webhook');
    res.status(500).json({ ok: false, error: 'processing_failed' });
  }
});

app.listen(port, () => {
  logger.info({ port, provider: '360dialog', state: connectionState() }, 'Sedana 360dialog service listening');
});