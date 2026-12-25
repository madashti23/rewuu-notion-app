import test from 'node:test';
import assert from 'node:assert/strict';

import {
  createWorker,
  buildNotionPagePayload,
  verifyHmacSignature,
  STATE_COOKIE,
  NOTION_AUTHORIZE_URL,
  NOTION_TOKEN_URL,
  NOTION_VERSION,
} from '../src/index.js';
import { scanPublicCopy } from '../scripts/wording-scan.mjs';

const CLIENT_ID = 'notion-client-id-value';
const CLIENT_SECRET = 'notion-client-secret-value';
const SYNC_SECRET = 'rewuu-sync-secret-value';
const REDIRECT_URI = 'https://rewuu-notion-app.example.workers.dev/oauth/callback';

function makeKv() {
  const store = new Map();
  return {
    store,
    async get(key) {
      return store.has(key) ? store.get(key) : null;
    },
    async put(key, value) {
      store.set(key, value);
    },
  };
}

function envFor(overrides = {}) {
  return {
    NOTION_CLIENT_ID: CLIENT_ID,
    NOTION_CLIENT_SECRET: CLIENT_SECRET,
    REWUU_SYNC_SECRET: SYNC_SECRET,
    REDIRECT_URI,
    NOTION_KV: makeKv(),
    ...overrides,
  };
}

function get(path, headers = {}) {
  return new Request(`https://rewuu-notion-app.example.workers.dev${path}`, { method: 'GET', headers });
}

function post(path, body, headers = {}) {
  return new Request(`https://rewuu-notion-app.example.workers.dev${path}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...headers },
    body: typeof body === 'string' ? body : JSON.stringify(body),
  });
}

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

async function hmacHex(secret, text) {
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const mac = new Uint8Array(await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(text)));
  return Array.from(mac, (b) => b.toString(16).padStart(2, '0')).join('');
}

function sampleConversation() {
  return {
    id: 'conv_123',
    form_name: 'Customer feedback',
    completed_at: '2026-12-20T10:00:00.000Z',
    answers: [
      { question: 'What were you trying to do today?', answer: 'Set up a feedback form for my store.' },
      { question: 'What made that easy or hard?', answer: 'The questions felt natural and the form was quick to share.' },
    ],
  };
}

test('GET /health returns the expected service payload', async () => {
  const worker = createWorker();
  const response = await worker.fetch(get('/health'), envFor());
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), { ok: true, service: 'rewuu-notion-app' });
});

test('GET / serves the landing page with required links and product wording', async () => {
  const worker = createWorker();
  const response = await worker.fetch(get('/'), envFor());
  assert.equal(response.status, 200);
  const body = await response.text();
  assert.match(body, /Rewuu Feedback Forms/);
  assert.match(body, /AI customer feedback software/);
  assert.match(body, /https:\/\/rewuu\.com/);
  assert.match(body, /https:\/\/rewuu\.com\/privacy/);
  assert.match(body, /https:\/\/rewuu\.com\/terms/);
  assert.match(body, /\/oauth\/start/);
});

test('GET /oauth/start sets a CSRF state cookie and redirects to Notion authorize', async () => {
  const worker = createWorker();
  const response = await worker.fetch(get('/oauth/start'), envFor());
  assert.equal(response.status, 302);
  const location = new URL(response.headers.get('location'));
  assert.equal(`${location.origin}${location.pathname}`, NOTION_AUTHORIZE_URL);
  assert.equal(location.searchParams.get('client_id'), CLIENT_ID);
  assert.equal(location.searchParams.get('response_type'), 'code');
  assert.equal(location.searchParams.get('owner'), 'user');
  assert.equal(location.searchParams.get('redirect_uri'), REDIRECT_URI);
  const state = location.searchParams.get('state');
  assert.match(state, /^[0-9a-f]{48}$/);

  const cookie = response.headers.get('set-cookie');
  assert.match(cookie, new RegExp(`^${STATE_COOKIE}=${state}`));
  assert.match(cookie, /HttpOnly/);
  assert.match(cookie, /Secure/);
  assert.match(cookie, /SameSite=Lax/);
});

test('GET /oauth/start fails clearly when NOTION_CLIENT_ID is missing', async () => {
  const worker = createWorker();
  const response = await worker.fetch(get('/oauth/start'), envFor({ NOTION_CLIENT_ID: '' }));
  assert.equal(response.status, 503);
});

test('GET /oauth/callback rejects a missing or mismatched state', async () => {
  const worker = createWorker();
  const none = await worker.fetch(get('/oauth/callback?code=abc&state=xyz'), envFor());
  assert.equal(none.status, 400);

  const mismatch = await worker.fetch(
    get('/oauth/callback?code=abc&state=xyz', { cookie: `${STATE_COOKIE}=different` }),
    envFor(),
  );
  assert.equal(mismatch.status, 400);
});

test('GET /oauth/callback reports a Notion error without calling the token endpoint', async () => {
  let called = false;
  const worker = createWorker({
    fetchImpl: async () => {
      called = true;
      return jsonResponse({}, 500);
    },
  });
  const response = await worker.fetch(
    get('/oauth/callback?error=access_denied&state=abc', { cookie: `${STATE_COOKIE}=abc` }),
    envFor(),
  );
  assert.equal(response.status, 400);
  assert.equal(called, false);
});

test('GET /oauth/callback exchanges the code, stores the workspace, and confirms', async () => {
  const calls = [];
  const worker = createWorker({
    fetchImpl: async (url, init) => {
      calls.push({ url, init });
      return jsonResponse({
        access_token: 'secret_notion_token',
        token_type: 'bearer',
        bot_id: 'bot-1',
        workspace_id: 'ws-1',
        workspace_name: 'Acme Studio',
      });
    },
  });
  const env = envFor();
  const response = await worker.fetch(
    get('/oauth/callback?code=auth-code-1&state=state-1', { cookie: `${STATE_COOKIE}=state-1` }),
    env,
  );
  assert.equal(response.status, 200);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, NOTION_TOKEN_URL);
  assert.equal(calls[0].init.method, 'POST');

  const auth = calls[0].init.headers.authorization;
  assert.equal(auth, `Basic ${Buffer.from(`${CLIENT_ID}:${CLIENT_SECRET}`).toString('base64')}`);
  assert.equal(calls[0].init.headers['notion-version'], NOTION_VERSION);
  const sent = JSON.parse(calls[0].init.body);
  assert.equal(sent.grant_type, 'authorization_code');
  assert.equal(sent.code, 'auth-code-1');
  assert.equal(sent.redirect_uri, REDIRECT_URI);

  const body = await response.text();
  assert.match(body, /Acme Studio/);
  assert.match(body, /Connections/);
  assert.doesNotMatch(body, /secret_notion_token/);
  assert.match(response.headers.get('set-cookie'), /Max-Age=0/);

  const stored = JSON.parse(env.NOTION_KV.store.get('workspace:ws-1'));
  assert.equal(stored.access_token, 'secret_notion_token');
  assert.equal(stored.workspace_name, 'Acme Studio');
});

test('GET /oauth/callback surfaces a Notion token failure as 502', async () => {
  const worker = createWorker({
    fetchImpl: async () => jsonResponse({ error: 'invalid_grant' }, 400),
  });
  const response = await worker.fetch(
    get('/oauth/callback?code=bad&state=state-1', { cookie: `${STATE_COOKIE}=state-1` }),
    envFor(),
  );
  assert.equal(response.status, 502);
});

test('POST /webhooks/rewuu fails closed when REWUU_SYNC_SECRET is unset', async () => {
  const worker = createWorker();
  const response = await worker.fetch(
    post('/webhooks/rewuu', { workspace_id: 'ws-1', database_id: 'db-1', conversation: sampleConversation() }),
    envFor({ REWUU_SYNC_SECRET: '' }),
  );
  assert.equal(response.status, 503);
});

test('POST /webhooks/rewuu rejects a wrong Bearer token and a bad signature', async () => {
  const worker = createWorker();
  const body = { workspace_id: 'ws-1', database_id: 'db-1', conversation: sampleConversation() };
  const env = envFor();

  const wrongBearer = await worker.fetch(post('/webhooks/rewuu', body, { authorization: 'Bearer nope' }), env);
  assert.equal(wrongBearer.status, 401);

  const wrongSignature = await worker.fetch(
    post('/webhooks/rewuu', body, { 'x-rewuu-signature': `sha256=${'0'.repeat(64)}` }),
    env,
  );
  assert.equal(wrongSignature.status, 401);

  const missing = await worker.fetch(post('/webhooks/rewuu', body), env);
  assert.equal(missing.status, 401);
});

test('POST /webhooks/rewuu returns 404 for a workspace that is not connected', async () => {
  const worker = createWorker();
  const response = await worker.fetch(
    post('/webhooks/rewuu', { workspace_id: 'ws-missing', database_id: 'db-1', conversation: sampleConversation() }, {
      authorization: `Bearer ${SYNC_SECRET}`,
    }),
    envFor(),
  );
  assert.equal(response.status, 404);
});

test('POST /webhooks/rewuu maps a conversation into a Notion page with a signature', async () => {
  const env = envFor();
  env.NOTION_KV.store.set(
    'workspace:ws-1',
    JSON.stringify({ access_token: 'secret_notion_token', workspace_id: 'ws-1' }),
  );

  const calls = [];
  const worker = createWorker({
    fetchImpl: async (url, init) => {
      calls.push({ url, init });
      if (String(url).includes('/databases/')) {
        return jsonResponse({
          properties: {
            'Feedback title': { type: 'title' },
            'Created at': { type: 'created_time' },
          },
        });
      }
      return jsonResponse({ id: 'page-123', url: 'https://www.notion.so/page-123' }, 200);
    },
  });

  const rawBody = JSON.stringify({
    workspace_id: 'ws-1',
    database_id: 'db-1',
    conversation: sampleConversation(),
  });
  const signature = await hmacHex(SYNC_SECRET, rawBody);
  const response = await worker.fetch(
    post('/webhooks/rewuu', rawBody, { 'x-rewuu-signature': `sha256=${signature}` }),
    env,
  );

  assert.equal(response.status, 201);
  assert.deepEqual(await response.json(), {
    ok: true,
    page_id: 'page-123',
    url: 'https://www.notion.so/page-123',
  });

  assert.equal(calls.length, 2);
  assert.match(calls[0].url, /\/v1\/databases\/db-1$/);
  assert.equal(calls[1].url, 'https://api.notion.com/v1/pages');
  assert.equal(calls[1].init.method, 'POST');
  assert.equal(calls[1].init.headers.authorization, 'Bearer secret_notion_token');
  assert.equal(calls[1].init.headers['notion-version'], NOTION_VERSION);

  const payload = JSON.parse(calls[1].init.body);
  assert.deepEqual(payload.parent, { database_id: 'db-1' });
  assert.ok(payload.properties['Feedback title']);
  assert.equal(payload.properties['Feedback title'].title[0].text.content, 'Feedback — Customer feedback');
  const flattened = JSON.stringify(payload.children);
  assert.match(flattened, /What were you trying to do today\?/);
  assert.match(flattened, /Set up a feedback form for my store\./);
  assert.match(flattened, /The questions felt natural and the form was quick to share\./);
});

test('POST /webhooks/rewuu reports a Notion page rejection as 502', async () => {
  const env = envFor();
  env.NOTION_KV.store.set('workspace:ws-1', JSON.stringify({ access_token: 'secret_notion_token' }));
  const worker = createWorker({
    fetchImpl: async (url) => {
      if (String(url).includes('/databases/')) {
        return jsonResponse({ properties: { Name: { type: 'title' } } });
      }
      return jsonResponse({ code: 'validation_error', message: 'bad' }, 400);
    },
  });
  const response = await worker.fetch(
    post('/webhooks/rewuu',
      { workspace_id: 'ws-1', database_id: 'db-1', conversation: sampleConversation() },
      { authorization: `Bearer ${SYNC_SECRET}` }),
    env,
  );
  assert.equal(response.status, 502);
  const body = await response.json();
  assert.equal(body.ok, false);
  assert.equal(body.notion_code, 'validation_error');
});

test('buildNotionPagePayload keeps questions and answers in order and handles empty answers', () => {
  const payload = buildNotionPagePayload({
    conversation: sampleConversation(),
    databaseId: 'db-1',
    titleProperty: 'Title',
  });
  assert.deepEqual(payload.parent, { database_id: 'db-1' });
  const blocks = payload.children.filter((b) => b.type === 'heading_3');
  assert.equal(blocks.length, 2);
  assert.equal(blocks[0].heading_3.rich_text[0].text.content, 'What were you trying to do today?');

  const empty = buildNotionPagePayload({
    conversation: { id: 'conv_empty', answers: [] },
    databaseId: 'db-1',
  });
  assert.match(JSON.stringify(empty.children), /No answers were recorded\./);

  const tooLong = buildNotionPagePayload({
    conversation: { id: 'conv_long', answers: [{ question: 'Q', answer: 'a'.repeat(5000) }] },
    databaseId: 'db-1',
  });
  const answerBlock = tooLong.children.find(
    (b) => b.type === 'paragraph' && b.paragraph.rich_text[0].text.content.startsWith('aaaa'),
  );
  assert.equal(answerBlock.paragraph.rich_text[0].text.content.length, 2000);
});

test('webhook signature verification accepts a valid HMAC and rejects tampering', async () => {
  const body = '{"hello":"world"}';
  const valid = await hmacHex(SYNC_SECRET, body);
  assert.equal(await verifyHmacSignature(SYNC_SECRET, body, valid), true);
  assert.equal(await verifyHmacSignature(SYNC_SECRET, body, `sha256=${valid}`), true);
  assert.equal(await verifyHmacSignature(SYNC_SECRET, `${body} `, valid), false);
  assert.equal(await verifyHmacSignature('', body, valid), false);
});

test('public copy contains no banned phrases', async () => {
  const findings = await scanPublicCopy();
  assert.deepEqual(findings, []);
});
