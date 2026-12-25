/**
 * Rewuu Feedback Forms — Notion integration (Cloudflare Worker, zero dependencies).
 *
 * Public OAuth 2.0 integration for Notion:
 *   GET  /health            Health check.
 *   GET  /                  Landing page.
 *   GET  /oauth/start       Sets a CSRF state cookie and redirects to Notion's authorize URL.
 *   GET  /oauth/callback    Verifies state, exchanges the code for a workspace access token,
 *                           stores the connection and shows a confirmation page.
 *   POST /webhooks/rewuu    Authenticated (Bearer or HMAC-SHA256) sync endpoint that turns a
 *                           completed Rewuu feedback conversation into a Notion database page.
 *
 * Secrets (set with `wrangler secret put`, never committed):
 *   NOTION_CLIENT_ID, NOTION_CLIENT_SECRET, REWUU_SYNC_SECRET
 */

export const SERVICE_NAME = 'rewuu-notion-app';
export const APP_NAME = 'Rewuu Feedback Forms';
export const CATEGORY = 'AI customer feedback software';

export const REWUU_SITE_URL = 'https://rewuu.com';
export const REWUU_PRIVACY_URL = 'https://rewuu.com/privacy';
export const REWUU_TERMS_URL = 'https://rewuu.com/terms';
export const GITHUB_REPO_URL = 'https://github.com/madashti23/rewuu-notion-app';

export const NOTION_AUTHORIZE_URL = 'https://api.notion.com/v1/oauth/authorize';
export const NOTION_TOKEN_URL = 'https://api.notion.com/v1/oauth/token';
export const NOTION_API_BASE = 'https://api.notion.com/v1';
export const NOTION_VERSION = '2022-06-28';

export const STATE_COOKIE = 'rewuu_notion_state';
export const STATE_TTL_SECONDS = 600;

const MAX_TEXT_LENGTH = 2000;
const MAX_ANSWERS = 200;

const PAGE_CSP =
  "default-src 'none'; style-src 'unsafe-inline'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

// Fallback connection store used only when no KV binding is configured.
const memoryStore = new Map();

function getStore(env) {
  if (env.NOTION_KV && typeof env.NOTION_KV.get === 'function') return env.NOTION_KV;
  return {
    async get(key) {
      return memoryStore.has(key) ? memoryStore.get(key) : null;
    },
    async put(key, value) {
      memoryStore.set(key, value);
    },
  };
}

function json(data, { status = 200 } = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store',
    },
  });
}

function html(markup, status = 200, extraHeaders = {}) {
  return new Response(markup, {
    status,
    headers: {
      'content-type': 'text/html; charset=utf-8',
      'cache-control': 'no-store',
      'x-content-type-options': 'nosniff',
      'referrer-policy': 'no-referrer',
      'content-security-policy': PAGE_CSP,
      ...extraHeaders,
    },
  });
}

function redirect(location, extraHeaders = {}) {
  return new Response(null, {
    status: 302,
    headers: { location, 'cache-control': 'no-store', ...extraHeaders },
  });
}

function escapeHtml(value) {
  return String(value ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function randomHex(bytes = 24) {
  const buf = new Uint8Array(bytes);
  crypto.getRandomValues(buf);
  return Array.from(buf, (b) => b.toString(16).padStart(2, '0')).join('');
}

function safeEqual(a, b) {
  const x = String(a ?? '');
  const y = String(b ?? '');
  if (x.length !== y.length) return false;
  let diff = 0;
  for (let i = 0; i < x.length; i++) diff |= x.charCodeAt(i) ^ y.charCodeAt(i);
  return diff === 0;
}

function base64(bytes) {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

function textEncoder() {
  return new TextEncoder();
}

/** Verify an HMAC-SHA256 hex signature (optionally prefixed with "sha256="). */
export async function verifyHmacSignature(secret, bodyText, signatureHeader) {
  if (!secret || !signatureHeader) return false;
  const provided = String(signatureHeader).trim().replace(/^sha256=/i, '').toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(provided)) return false;
  const key = await crypto.subtle.importKey(
    'raw',
    textEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const mac = new Uint8Array(await crypto.subtle.sign('HMAC', key, textEncoder().encode(bodyText)));
  const expected = Array.from(mac, (b) => b.toString(16).padStart(2, '0')).join('');
  return safeEqual(provided, expected);
}

function parseCookies(request) {
  const out = {};
  const header = request.headers.get('cookie') || '';
  for (const part of header.split(';')) {
    const index = part.indexOf('=');
    if (index === -1) continue;
    const name = part.slice(0, index).trim();
    const value = part.slice(index + 1).trim();
    if (name) out[name] = decodeURIComponent(value);
  }
  return out;
}

function stateCookie(value) {
  return `${STATE_COOKIE}=${encodeURIComponent(value)}; HttpOnly; Secure; SameSite=Lax; Path=/oauth; Max-Age=${STATE_TTL_SECONDS}`;
}

function clearStateCookie() {
  return `${STATE_COOKIE}=; HttpOnly; Secure; SameSite=Lax; Path=/oauth; Max-Age=0`;
}

function redirectUriFor(request, env) {
  return env.REDIRECT_URI || `${new URL(request.url).origin}/oauth/callback`;
}

const PAGE_STYLE = `
  :root { color-scheme: light; }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
         background: #f6f7fb; color: #16181d; line-height: 1.55; }
  main { max-width: 700px; margin: 0 auto; padding: 48px 20px 64px; }
  .card { background: #fff; border: 1px solid #e4e6eb; border-radius: 18px; padding: 32px; box-shadow: 0 12px 32px rgba(20, 24, 40, 0.06); }
  h1 { margin: 0 0 12px; font-size: 28px; line-height: 1.2; letter-spacing: -0.02em; }
  h2 { margin: 22px 0 8px; font-size: 17px; }
  p { margin: 0 0 14px; color: #3a3f4b; }
  ol, ul { margin: 0 0 18px; padding-left: 20px; color: #3a3f4b; }
  li { margin-bottom: 6px; }
  .btn { display: inline-block; margin: 10px 8px 6px 0; padding: 12px 20px; border-radius: 12px; border: 1px solid #d0d5dd;
         background: #fff; color: #16181d; font-weight: 600; font-size: 15px; cursor: pointer; text-decoration: none; }
  .btn.primary { background: #16181d; border-color: #16181d; color: #fff; }
  .muted { color: #6b7280; font-size: 14px; }
  .brand { display: inline-flex; align-items: center; gap: 10px; margin-bottom: 18px; font-weight: 700; font-size: 15px; color: #16181d; }
  .brand-badge { display: inline-flex; align-items: center; justify-content: center; width: 32px; height: 32px; border-radius: 9px; background: #16181d; color: #fff; font-weight: 800; font-size: 16px; }
  a { color: #3730a3; }
  footer { margin-top: 24px; color: #6b7280; font-size: 14px; }
`;

function landingPage() {
  return html(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Rewuu Feedback Forms for Notion</title>
<meta name="description" content="AI customer feedback software for Notion workspaces.">
<style>${PAGE_STYLE}</style>
</head>
<body>
<main>
  <div class="card">
    <div class="brand"><span class="brand-badge">R</span> Rewuu Feedback Forms</div>
    <h1>Rewuu Feedback Forms for Notion</h1>
    <p>AI customer feedback software for Notion workspaces. Connect Notion to send completed customer feedback conversations into a Notion database you choose. Each conversation keeps the questions and the customer's answers in their own words.</p>
    <h2>How it works</h2>
    <ol>
      <li>Connect your Notion workspace with OAuth 2.0.</li>
      <li>Select the Notion database that should receive feedback conversations.</li>
      <li>Completed feedback conversations from Rewuu appear in that database as pages.</li>
    </ol>
    <a class="btn primary" href="/oauth/start">Connect to Notion</a>
    <a class="btn" href="${REWUU_SITE_URL}">rewuu.com</a>
    <p class="muted" style="margin-top:16px">You can disconnect Rewuu Feedback Forms from your Notion workspace settings at any time.</p>
  </div>
  <footer>Rewuu Feedback Forms — ${CATEGORY} · <a href="${REWUU_SITE_URL}">rewuu.com</a> · <a href="${REWUU_PRIVACY_URL}">Privacy</a> · <a href="${REWUU_TERMS_URL}">Terms</a></footer>
</main>
</body>
</html>`);
}

function messagePage({ title, heading, message, status = 200 }) {
  return html(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${escapeHtml(title)} — Rewuu Feedback Forms</title>
<style>${PAGE_STYLE}</style>
</head>
<body>
<main>
  <div class="card">
    <div class="brand"><span class="brand-badge">R</span> Rewuu Feedback Forms</div>
    <h1>${escapeHtml(heading)}</h1>
    <p>${escapeHtml(message)}</p>
    <a class="btn" href="${REWUU_SITE_URL}">rewuu.com</a>
  </div>
  <footer>Rewuu Feedback Forms — ${CATEGORY}</footer>
</main>
</body>
</html>`, status);
}

function connectedPage({ workspaceName, workspaceId }) {
  const workspace = workspaceName
    ? `<strong>${escapeHtml(workspaceName)}</strong>`
    : 'your Notion workspace';
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Connected — Rewuu Feedback Forms</title>
<style>${PAGE_STYLE}</style>
</head>
<body>
<main>
  <div class="card">
    <div class="brand"><span class="brand-badge">R</span> Rewuu Feedback Forms</div>
    <h1>Rewuu Feedback Forms is connected to Notion</h1>
    <p>Connected to ${workspace}. Feedback conversations you send from Rewuu will be added to the database you select below.</p>
    <h2>Choose your target database</h2>
    <ol>
      <li>Open the Notion database that should receive feedback conversations.</li>
      <li>Select the <strong>&hellip;</strong> menu at the top right of the database and choose <strong>Connections</strong>.</li>
      <li>Confirm that <strong>Rewuu Feedback Forms</strong> is listed for that database.</li>
      <li>Copy the database ID from the database link and use it as the target database for your Rewuu sync.</li>
    </ol>
    <p class="muted">Connected workspace ID: ${escapeHtml(workspaceId)}</p>
    <p class="muted">You can disconnect Rewuu Feedback Forms from your Notion workspace settings at any time.</p>
  </div>
  <footer>Rewuu Feedback Forms — ${CATEGORY} · <a href="${REWUU_SITE_URL}">rewuu.com</a> · <a href="${REWUU_PRIVACY_URL}">Privacy</a> · <a href="${REWUU_TERMS_URL}">Terms</a></footer>
</main>
</body>
</html>`;
}

function handleHealth() {
  return json({ ok: true, service: SERVICE_NAME });
}

function handleOauthStart(request, env, url) {
  const clientId = env.NOTION_CLIENT_ID;
  if (!clientId) {
    return messagePage({
      title: 'Not configured',
      heading: 'Notion connection is not configured yet',
      message: 'The NOTION_CLIENT_ID setting is missing. Please try again later.',
      status: 503,
    });
  }
  const state = randomHex(24);
  const redirectUri = redirectUriFor(request, env);
  const authorize = new URL(NOTION_AUTHORIZE_URL);
  authorize.searchParams.set('client_id', clientId);
  authorize.searchParams.set('response_type', 'code');
  authorize.searchParams.set('owner', 'user');
  authorize.searchParams.set('redirect_uri', redirectUri);
  authorize.searchParams.set('state', state);
  return redirect(authorize.toString(), { 'set-cookie': stateCookie(state) });
}

async function handleOauthCallback(request, env, url, fetchImpl) {
  const cookieState = parseCookies(request)[STATE_COOKIE] || '';
  const queryState = url.searchParams.get('state') || '';
  const error = url.searchParams.get('error');

  if (error) {
    return messagePage({
      title: 'Not connected',
      heading: 'Notion authorization was not completed',
      message: `Notion returned: ${error}. You can close this page and start again from the Rewuu Feedback Forms page.`,
      status: 400,
    });
  }
  if (!cookieState || !queryState || !safeEqual(cookieState, queryState)) {
    return messagePage({
      title: 'Invalid state',
      heading: 'This connection link is no longer valid',
      message: 'Start the connection again from the Rewuu Feedback Forms page.',
      status: 400,
    });
  }
  const code = url.searchParams.get('code') || '';
  if (!code) {
    return messagePage({
      title: 'Missing code',
      heading: 'Notion did not return an authorization code',
      message: 'Start the connection again from the Rewuu Feedback Forms page.',
      status: 400,
    });
  }
  if (!env.NOTION_CLIENT_ID || !env.NOTION_CLIENT_SECRET) {
    return messagePage({
      title: 'Not configured',
      heading: 'Notion connection is not configured yet',
      message: 'The Notion client credentials are missing. Please try again later.',
      status: 503,
    });
  }

  const redirectUri = redirectUriFor(request, env);
  const basic = base64(textEncoder().encode(`${env.NOTION_CLIENT_ID}:${env.NOTION_CLIENT_SECRET}`));

  let tokenResponse;
  let tokenData;
  try {
    tokenResponse = await fetchImpl(NOTION_TOKEN_URL, {
      method: 'POST',
      headers: {
        authorization: `Basic ${basic}`,
        'content-type': 'application/json',
        accept: 'application/json',
        'notion-version': NOTION_VERSION,
      },
      body: JSON.stringify({
        grant_type: 'authorization_code',
        code,
        redirect_uri: redirectUri,
      }),
    });
    tokenData = await tokenResponse.json();
  } catch {
    return messagePage({
      title: 'Connection failed',
      heading: 'Notion did not respond',
      message: 'The connection could not be completed. Please try again in a moment.',
      status: 502,
    });
  }

  if (!tokenResponse.ok || !tokenData?.access_token) {
    return messagePage({
      title: 'Connection failed',
      heading: 'Notion declined the connection',
      message: 'The authorization could not be completed. Please try again in a moment.',
      status: 502,
    });
  }

  const workspaceId = String(tokenData.workspace_id || 'unknown');
  const workspaceName = tokenData.workspace_name ? String(tokenData.workspace_name) : '';
  const record = {
    access_token: tokenData.access_token,
    token_type: tokenData.token_type || 'bearer',
    bot_id: tokenData.bot_id || '',
    workspace_id: workspaceId,
    workspace_name: workspaceName,
    owner: tokenData.owner || null,
    connected_at: new Date().toISOString(),
  };
  try {
    await getStore(env).put(`workspace:${workspaceId}`, JSON.stringify(record));
  } catch {
    return messagePage({
      title: 'Connection failed',
      heading: 'The connection could not be saved',
      message: 'Please try again in a moment.',
      status: 500,
    });
  }

  return htmlResponseWithCookie(connectedPage({ workspaceName, workspaceId }));
}

function htmlResponseWithCookie(markup) {
  const response = html(markup, 200);
  response.headers.set('set-cookie', clearStateCookie());
  return response;
}

function richText(content) {
  return [{ type: 'text', text: { content: String(content ?? '').slice(0, MAX_TEXT_LENGTH) } }];
}

/** Build the Notion page payload (properties + body blocks) for a completed conversation. */
export function buildNotionPagePayload({ conversation, databaseId, titleProperty = 'Name' }) {
  const formName = String(conversation?.form_name || '').trim();
  const conversationId = String(conversation?.id || '').trim();
  const completedAt = String(conversation?.completed_at || conversation?.completedAt || '').trim();
  const answers = Array.isArray(conversation?.answers) ? conversation.answers.slice(0, MAX_ANSWERS) : [];

  const titleText = formName
    ? `Feedback — ${formName}`
    : conversationId
      ? `Feedback — ${conversationId}`
      : 'Feedback conversation';

  const dateValue = completedAt && !Number.isNaN(Date.parse(completedAt))
    ? new Date(completedAt).toISOString()
    : new Date().toISOString();

  const children = [
    { object: 'block', type: 'paragraph', paragraph: { rich_text: richText(`Conversation: ${conversationId || 'unknown'}`) } },
    { object: 'block', type: 'paragraph', paragraph: { rich_text: richText(`Form: ${formName || 'Customer feedback'}`) } },
    { object: 'block', type: 'paragraph', paragraph: { rich_text: richText(`Completed: ${dateValue}`) } },
  ];

  if (answers.length === 0) {
    children.push({ object: 'block', type: 'paragraph', paragraph: { rich_text: richText('No answers were recorded.') } });
  } else {
    for (const entry of answers) {
      const question = String(entry?.question ?? '').trim() || 'Question';
      const answer = String(entry?.answer ?? '').trim();
      children.push({
        object: 'block',
        type: 'heading_3',
        heading_3: { rich_text: richText(question) },
      });
      children.push({
        object: 'block',
        type: 'paragraph',
        paragraph: { rich_text: richText(answer || '(no answer)') },
      });
    }
  }

  return {
    parent: { database_id: databaseId },
    properties: {
      [titleProperty || 'Name']: {
        title: richText(titleText),
      },
    },
    children,
  };
}

/** Auth check for the Rewuu sync webhook. Fail-closed when REWUU_SYNC_SECRET is unset. */
export async function authenticateWebhook(request, env, bodyText) {
  const secret = env.REWUU_SYNC_SECRET;
  if (!secret) return { ok: false, status: 503, error: 'Webhook is not configured' };

  const bearer = (request.headers.get('authorization') || '').match(/^Bearer\s+(.+)$/i);
  if (bearer && safeEqual(bearer[1].trim(), secret)) return { ok: true };

  const signature = request.headers.get('x-rewuu-signature');
  if (signature && (await verifyHmacSignature(secret, bodyText, signature))) return { ok: true };

  return { ok: false, status: 401, error: 'Unauthorized' };
}

async function notionHeaders(accessToken) {
  return {
    authorization: `Bearer ${accessToken}`,
    'notion-version': NOTION_VERSION,
    'content-type': 'application/json',
    accept: 'application/json',
  };
}

async function findTitleProperty({ databaseId, accessToken, fetchImpl }) {
  try {
    const response = await fetchImpl(`${NOTION_API_BASE}/databases/${encodeURIComponent(databaseId)}`, {
      method: 'GET',
      headers: await notionHeaders(accessToken),
    });
    if (!response.ok) return 'Name';
    const schema = await response.json();
    const properties = schema?.properties || {};
    for (const [name, prop] of Object.entries(properties)) {
      if (prop?.type === 'title') return name;
    }
  } catch {
    // Fall back to the common default title property name.
  }
  return 'Name';
}

async function handleWebhook(request, env, fetchImpl) {
  let bodyText;
  try {
    bodyText = await request.text();
  } catch {
    return json({ ok: false, error: 'Unreadable request body' }, { status: 400 });
  }

  const auth = await authenticateWebhook(request, env, bodyText);
  if (!auth.ok) return json({ ok: false, error: auth.error }, { status: auth.status });

  let body;
  try {
    body = JSON.parse(bodyText);
  } catch {
    return json({ ok: false, error: 'Invalid JSON body' }, { status: 400 });
  }

  const databaseId = String(body?.database_id || env.NOTION_DEFAULT_DATABASE_ID || '').trim();
  if (!databaseId) {
    return json({ ok: false, error: 'database_id is required' }, { status: 400 });
  }
  const conversation = body?.conversation;
  if (!conversation || typeof conversation !== 'object') {
    return json({ ok: false, error: 'conversation is required' }, { status: 400 });
  }
  if (!Array.isArray(conversation.answers)) {
    return json({ ok: false, error: 'conversation.answers must be an array' }, { status: 400 });
  }

  const workspaceId = String(body?.workspace_id || '').trim();
  if (!workspaceId) {
    return json({ ok: false, error: 'workspace_id is required' }, { status: 400 });
  }

  let record = null;
  try {
    const raw = await getStore(env).get(`workspace:${workspaceId}`);
    record = raw ? JSON.parse(raw) : null;
  } catch {
    record = null;
  }
  if (!record?.access_token) {
    return json(
      { ok: false, error: 'Workspace is not connected. Connect Rewuu Feedback Forms to Notion first.' },
      { status: 404 },
    );
  }

  const titleProperty = body?.title_property
    ? String(body.title_property)
    : await findTitleProperty({ databaseId, accessToken: record.access_token, fetchImpl });

  const payload = buildNotionPagePayload({ conversation, databaseId, titleProperty });

  let notionResponse;
  let notionData;
  try {
    notionResponse = await fetchImpl(`${NOTION_API_BASE}/pages`, {
      method: 'POST',
      headers: await notionHeaders(record.access_token),
      body: JSON.stringify(payload),
    });
    notionData = await notionResponse.json();
  } catch {
    return json({ ok: false, error: 'Notion did not respond' }, { status: 502 });
  }

  if (!notionResponse.ok) {
    return json(
      {
        ok: false,
        error: 'Notion rejected the page',
        notion_status: notionResponse.status,
        notion_code: notionData?.code || null,
      },
      { status: 502 },
    );
  }

  return json(
    {
      ok: true,
      page_id: notionData?.id || null,
      url: notionData?.url || null,
    },
    { status: 201 },
  );
}

export function createWorker({ fetchImpl = fetch } = {}) {
  return {
    async fetch(request, env = {}) {
      const url = new URL(request.url);
      const path = url.pathname.replace(/\/+$/, '') || '/';
      const method = request.method.toUpperCase();

      if (method === 'GET' && path === '/health') return handleHealth();
      if (method === 'GET' && path === '/') return landingPage();
      if (method === 'GET' && path === '/oauth/start') return handleOauthStart(request, env, url);
      if (method === 'GET' && path === '/oauth/callback') {
        return handleOauthCallback(request, env, url, fetchImpl);
      }
      if (method === 'POST' && path === '/webhooks/rewuu') return handleWebhook(request, env, fetchImpl);

      return json({ ok: false, error: 'Not found' }, { status: 404 });
    },
  };
}

export default createWorker();
