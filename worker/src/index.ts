import { randomChallenge } from './base64';
import {
  verifyRegistration,
  verifyAssertion,
  RegistrationCredentialPayload,
  AssertionCredentialPayload,
} from './webauthn';

interface Env {
  DO_ADMIN: DurableObjectNamespace;
  DO_CREDS: DurableObjectNamespace;
  DO_CHALLENGES: DurableObjectNamespace;
  DO_SESSIONS: DurableObjectNamespace;
  DO_SUBS: DurableObjectNamespace;
  DO_LINKS: DurableObjectNamespace;
  DO_OUTBOX: DurableObjectNamespace;
  ASSETS: Fetcher;
  EMAIL_API_URL?: string;
  EMAIL_API_KEY?: string;
  EMAIL_FROM?: string;
}

interface AdminStatus {
  registered: boolean;
  email?: string;
}

interface StoredCredential {
  id: string;
  publicKeyJwk: JsonWebKey;
  counter: number;
  transports?: string[];
  createdAt: number;
}

interface SessionRecord {
  token: string;
  subject: string;
  expiresAt: number;
  createdAt: number;
}

interface SubscriptionRecord {
  id: string;
  name: string;
  linkUrl: string;
  intervalDays?: number;
  invokeAt?: number;
  createdAt: number;
  expiresAt: number;
  status: 'active' | 'expired';
  shareSlug?: string;
}

interface SubscriptionInput {
  name: string;
  linkUrl: string;
  intervalDays?: number;
  invokeAt?: number;
  expiresAt: number;
}

interface ShareLinkRecord {
  slug: string;
  subscriptionId: string;
  createdAt: number;
  lastAccessedAt?: number;
  active: boolean;
}

interface OutboxMessage {
  id: string;
  to: string;
  subject: string;
  body: string;
  createdAt: number;
  lastTriedAt?: number;
  error?: string;
  status: 'pending' | 'sent' | 'failed';
}

const SESSION_COOKIE = 'sb_session';
const SESSION_TTL_SECONDS = 60 * 60;
const CHALLENGE_TTL_SECONDS = 5 * 60;

export default {
  async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    const url = new URL(request.url);
    if (request.method === 'OPTIONS') {
      return new Response(null, {
        status: 204,
        headers: corsHeaders(),
      });
    }
    if (url.pathname.startsWith('/api/')) {
      return handleApi(request, env);
    }
    if (url.pathname.startsWith('/s/')) {
      return handlePublicLink(request, env);
    }
    if (url.pathname === '/dev/emails') {
      return handleDevEmails(env);
    }
    return serveAssetOrSpa(request, env, ctx);
  },
  async scheduled(event: ScheduledEvent, env: Env, ctx: ExecutionContext): Promise<void> {
    ctx.waitUntil(runCron(env));
  },
};

function corsHeaders() {
  return {
    'access-control-allow-origin': '*',
    'access-control-allow-methods': 'GET,POST,DELETE,OPTIONS',
    'access-control-allow-headers': 'content-type',
  };
}

async function handleApi(request: Request, env: Env): Promise<Response> {
  const url = new URL(request.url);
  const path = url.pathname.replace(/^\/api/, '');
  try {
    if (request.method === 'GET' && path === '/admin/status') {
      const status = await getAdminStatus(env);
      return json(status);
    }
    if (request.method === 'POST' && path === '/admin/register/start') {
      let body: any = {};
      try {
        body = await request.json();
      } catch {
        body = {};
      }
      return json(await startRegistration(body, request, env));
    }
    if (request.method === 'POST' && path === '/admin/register/finish') {
      const body = await request.json();
      const result = await finishRegistration(body, request, env);
      return json(result);
    }
    if (request.method === 'POST' && path === '/admin/login/start') {
      let body: any = {};
      try {
        body = await request.json();
      } catch {
        body = {};
      }
      return json(await startLogin(body, request, env));
    }
    if (request.method === 'POST' && path === '/admin/login/finish') {
      const body = await request.json();
      const { response, cookie } = await finishLogin(body, request, env);
      return json(response, cookie ? { 'set-cookie': cookie } : undefined);
    }
    if (request.method === 'POST' && path === '/admin/logout') {
      const token = getSessionToken(request);
      if (token) {
        await sessionRequest(env, 'delete', { token });
      }
      return json({ ok: true }, `${SESSION_COOKIE}=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0`);
    }

    const session = await requireSession(request, env);
    if (!session) {
      return json({ error: 'Unauthorized' }, undefined, 401);
    }

    if (request.method === 'POST' && path === '/admin/reset') {
      await resetAll(env);
      return json(
        { ok: true },
        `${SESSION_COOKIE}=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0; Expires=${new Date(0).toUTCString()}`,
      );
    }

    if (request.method === 'GET' && path === '/subscriptions') {
      const subs = await subsRequest<SubscriptionRecord[]>(env, 'list');
      return json({ items: subs });
    }
    if (request.method === 'POST' && path === '/subscriptions') {
      const payload = await request.json();
      const normalized = prepareSubscriptionPayload(payload);
      const created = await subsRequest<SubscriptionRecord>(env, 'create', normalized);
      return json(created, undefined, 201);
    }
    if (request.method === 'PUT' && path.startsWith('/subscriptions/')) {
      const id = path.split('/')[2];
      if (!id) {
        throw new Error('Subscription id is required');
      }
      const payload = await request.json();
      const updated = await updateSubscription(id, payload, env);
      return json(updated);
    }
    if (request.method === 'POST' && path === '/subscriptions/bulk/link') {
      let body: any = {};
      try {
        body = await request.json();
      } catch {
        body = {};
      }
      const linkUrl = normalizeLinkUrl(String(body?.linkUrl ?? ''));
      const result = await subsRequest<{ updated: number }>(env, 'bulkLink', { linkUrl });
      return json(result);
    }
    if (request.method === 'DELETE' && path.startsWith('/subscriptions/')) {
      const id = path.split('/')[2];
      await subsRequest(env, 'delete', { id });
      return json({ ok: true });
    }
    if (request.method === 'POST' && path.startsWith('/subscriptions/') && path.endsWith('/share')) {
      const id = path.split('/')[2];
      const subscription = await subsRequest<SubscriptionRecord | null>(env, 'get', { id });
      if (!subscription) {
        throw new Error('Subscription not found');
      }
      const share = await linkRequest<ShareLinkRecord>(env, 'create', {
        subscriptionId: id,
        slug: subscription.shareSlug,
      });
      await subsRequest<SubscriptionRecord>(env, 'update', { id, patch: { shareSlug: share.slug } });
      return json({ ...share, expiresAt: subscription.expiresAt }, undefined, 201);
    }
    return json({ error: 'Not found' }, undefined, 404);
  } catch (error) {
    return json({ error: error instanceof Error ? error.message : 'Unexpected error' }, undefined, 400);
  }
}

async function startRegistration(body: any, request: Request, env: Env) {
  const status = await getAdminStatus(env);
  if (status.registered) {
    throw new Error('Admin already registered');
  }
  const url = new URL(request.url);
  const rpId = url.hostname;
  const origin = url.origin;
  const suffix = crypto.randomUUID().split('-')[0];
  const derivedEmail = `admin+${suffix}@${rpId}`;
  const fallbackName = `Owner ${suffix}`;
  const email =
    typeof body?.email === 'string' && body.email.trim().length > 0 ? body.email.trim().toLowerCase() : derivedEmail;
  const displayName =
    typeof body?.displayName === 'string' && body.displayName.trim().length > 0
      ? body.displayName.trim()
      : fallbackName;
  const challenge = randomChallenge();
  const userId = randomChallenge(32);
  await challengeRequest(env, 'create', {
    challenge,
    purpose: 'register',
    context: { email, displayName },
    ttlSeconds: CHALLENGE_TTL_SECONDS,
  });
  return {
    challenge,
    publicKey: {
      rp: { name: 'EasySub', id: rpId },
      user: {
        id: userId,
        name: email,
        displayName,
      },
      challenge,
      timeout: 60000,
      pubKeyCredParams: [{ alg: -7, type: 'public-key' }],
      attestation: 'none',
      authenticatorSelection: { userVerification: 'preferred', residentKey: 'preferred' },
    },
    origin,
  };
}

async function finishRegistration(body: any, request: Request, env: Env) {
  const { credential, challenge } = body as {
    credential: RegistrationCredentialPayload;
    challenge: string;
  };
  if (!credential || !challenge) {
    throw new Error('Missing credential payload');
  }
  const origin = new URL(request.url).origin;
  const rpId = new URL(request.url).hostname;
  const record = await challengeRequest<ChallengeRecord>(env, 'consume', {
    challenge,
    purpose: 'register',
  });
  const verification = await verifyRegistration({
    credential,
    expectedChallenge: challenge,
    expectedOrigin: origin,
    rpId,
  });
  const stored: StoredCredential = {
    id: verification.credentialId,
    publicKeyJwk: verification.publicKeyJwk,
    counter: verification.counter,
    transports: verification.transports,
    createdAt: Date.now(),
  };
  await credsRequest<StoredCredential>(env, 'put', { credential: stored });
  const email = (record?.context as { email?: string })?.email ?? 'admin@local';
  await adminRequest(env, 'initialize', { email });
  return { registered: true };
}

async function startLogin(body: any, request: Request, env: Env) {
  const status = await getAdminStatus(env);
  if (!status.registered) {
    throw new Error('Admin not registered');
  }
  const credentials = await credsRequest<StoredCredential[]>(env, 'list');
  if (!credentials.length) {
    throw new Error('No credentials');
  }
  const challenge = randomChallenge();
  await challengeRequest(env, 'create', {
    purpose: 'login',
    challenge,
    ttlSeconds: CHALLENGE_TTL_SECONDS,
  });
  return {
    challenge,
    publicKey: {
      challenge,
      allowCredentials: credentials.map((cred: StoredCredential) => ({
        id: cred.id,
        type: 'public-key',
        transports: cred.transports ?? [],
      })),
      timeout: 60000,
      rpId: new URL(request.url).hostname,
      userVerification: 'preferred',
    },
  };
}

async function finishLogin(body: any, request: Request, env: Env) {
  const { credential, challenge } = body as {
    credential: AssertionCredentialPayload;
    challenge: string;
  };
  if (!credential || !challenge) {
    throw new Error('Missing credential payload');
  }
  const creds = await credsRequest<StoredCredential[]>(env, 'list');
  const found = creds.find((c: StoredCredential) => c.id === credential.id);
  if (!found) {
    throw new Error('Credential not recognized');
  }
  await challengeRequest(env, 'consume', { challenge, purpose: 'login' });
  const origin = new URL(request.url).origin;
  const rpId = new URL(request.url).hostname;
  const verification = await verifyAssertion({
    credential,
    expectedChallenge: challenge,
    expectedOrigin: origin,
    rpId,
    publicKeyJwk: found.publicKeyJwk,
    prevCounter: found.counter,
  });
  await credsRequest<StoredCredential>(env, 'updateCounter', { id: found.id, counter: verification.newCounter });
  const session = await sessionRequest<SessionRecord>(env, 'create', { subject: 'admin', ttlSeconds: SESSION_TTL_SECONDS });
  const cookie = `${SESSION_COOKIE}=${session.token}; Path=/; HttpOnly; Secure; SameSite=Strict; Expires=${new Date(
    session.expiresAt,
  ).toUTCString()}`;
  return {
    response: { ok: true },
    cookie,
  };
}

async function requireSession(request: Request, env: Env) {
  const token = getSessionToken(request);
  if (!token) return null;
  const result = await sessionRequest<{ valid: boolean; session?: SessionRecord }>(env, 'validate', { token });
  if (!result.valid) {
    return null;
  }
  return result.session as SessionRecord;
}

function getSessionToken(request: Request) {
  const cookie = request.headers.get('cookie');
  if (!cookie) return null;
  const match = cookie.match(new RegExp(`${SESSION_COOKIE}=([^;]+)`));
  return match ? match[1] : null;
}

function prepareSubscriptionPayload(body: any): SubscriptionInput {
  const name = String(body?.name ?? '').trim();
  const rawLink = String(body?.linkUrl ?? '').trim();
  if (!name || !rawLink) {
    throw new Error('Name and link are required');
  }
  const linkUrl = normalizeLinkUrl(rawLink);
  const intervalDaysValue = body?.intervalDays;
  const hasInterval = intervalDaysValue !== undefined && intervalDaysValue !== null && intervalDaysValue !== '';
  let intervalDays: number | undefined;
  if (hasInterval) {
    const parsedInterval = Number(intervalDaysValue);
    if (!Number.isFinite(parsedInterval) || parsedInterval <= 0) {
      throw new Error('Interval days must be a positive number');
    }
    intervalDays = Math.round(parsedInterval);
  }
  if (hasInterval && intervalDays === undefined) {
    throw new Error('Interval days must be a positive number');
  }
  const invokeInput = body?.invokeAt ?? body?.invokeDate;
  let invokeAt: number | undefined;
  if (invokeInput) {
    const parsed = new Date(invokeInput);
    const timestamp = parsed.getTime();
    if (Number.isNaN(timestamp)) {
      throw new Error('Invoke date is invalid');
    }
    invokeAt = timestamp;
  }
  let expiresAt: number | undefined;
  if (typeof body?.expiresAt === 'number') {
    expiresAt = body.expiresAt;
  } else if (invokeAt) {
    expiresAt = invokeAt;
  } else if (intervalDays) {
    expiresAt = Date.now() + intervalDays * 24 * 60 * 60 * 1000;
  }
  if (!expiresAt) {
    throw new Error('Provide either interval days or an invoke date');
  }
  return {
    name,
    linkUrl,
    intervalDays: intervalDays ?? undefined,
    invokeAt,
    expiresAt,
  };
}

function normalizeLinkUrl(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) {
    throw new Error('Link must be a valid URL');
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error('Link must be a valid URL');
  }
  if (!['http:', 'https:'].includes(parsed.protocol)) {
    throw new Error('Link must be HTTP(S)');
  }
  return parsed.toString();
}

function prepareSubscriptionUpdate(body: any, existing: SubscriptionRecord): SubscriptionInput {
  const name =
    typeof body?.name === 'string' && body.name.trim().length > 0 ? body.name.trim() : existing.name;
  const linkSource =
    typeof body?.linkUrl === 'string' && body.linkUrl.trim().length > 0 ? body.linkUrl : existing.linkUrl;
  const scheduleMode = body?.scheduleMode === 'invoke' ? 'invoke' : body?.scheduleMode === 'interval' ? 'interval' : null;
  let intervalDays = scheduleMode === 'invoke' ? undefined : existing.intervalDays;
  if (body?.intervalDays !== undefined && body.intervalDays !== null && body.intervalDays !== '') {
    const parsed = Number(body.intervalDays);
    if (!Number.isFinite(parsed) || parsed <= 0) {
      throw new Error('Interval days must be a positive number');
    }
    intervalDays = Math.round(parsed);
  }
  if (scheduleMode === 'interval' && !intervalDays) {
    throw new Error('Interval days must be a positive number');
  }
  let invokeAt = scheduleMode === 'interval' ? undefined : existing.invokeAt;
  const invokeInput = body?.invokeAt ?? body?.invokeDate;
  if (invokeInput !== undefined && invokeInput !== null && invokeInput !== '') {
    const timestamp = typeof invokeInput === 'number' ? invokeInput : new Date(invokeInput).getTime();
    if (Number.isNaN(timestamp)) {
      throw new Error('Invoke date is invalid');
    }
    invokeAt = timestamp;
  }
  if (scheduleMode === 'invoke' && !invokeAt) {
    throw new Error('Invoke date is invalid');
  }
  let expiresAt: number | undefined;
  if (typeof body?.expiresAt === 'number') {
    expiresAt = body.expiresAt;
  } else if (invokeAt) {
    expiresAt = invokeAt;
  } else if (intervalDays) {
    expiresAt = Date.now() + intervalDays * 24 * 60 * 60 * 1000;
  } else {
    expiresAt = existing.expiresAt;
  }
  return prepareSubscriptionPayload({
    name,
    linkUrl: linkSource,
    intervalDays,
    invokeAt,
    expiresAt,
  });
}

async function updateSubscription(id: string, body: any, env: Env) {
  const existing = await subsRequest<SubscriptionRecord | null>(env, 'get', { id });
  if (!existing) {
    throw new Error('Subscription not found');
  }
  const normalized = prepareSubscriptionUpdate(body, existing);
  return subsRequest<SubscriptionRecord>(env, 'update', {
    id,
    patch: {
      ...normalized,
      intervalDays: normalized.intervalDays ?? null,
      invokeAt: normalized.invokeAt ?? null,
    },
  });
}

async function runCron(env: Env) {
  await Promise.all([
    subsRequest(env, 'expire', { now: Date.now() }),
    flushOutbox(env),
  ]);
}

async function resetAll(env: Env) {
  await Promise.all([
    adminRequest(env, 'reset'),
    credsRequest(env, 'reset'),
    challengeRequest(env, 'reset'),
    sessionRequest(env, 'reset'),
    subsRequest(env, 'reset'),
    linkRequest(env, 'reset'),
    outboxRequest(env, 'reset'),
  ]);
}

async function flushOutbox(env: Env) {
  const pending = await outboxRequest<OutboxMessage[]>(env, 'pending');
  for (const message of pending as OutboxMessage[]) {
    const sent = await deliverEmail(message, env);
    if (sent) {
      await outboxRequest<OutboxMessage | null>(env, 'markSent', { id: message.id });
    } else {
      await outboxRequest<OutboxMessage | null>(env, 'recordError', { id: message.id, error: 'Missing EMAIL_* secrets' });
    }
  }
}

async function deliverEmail(message: OutboxMessage, env: Env): Promise<boolean> {
  if (!env.EMAIL_API_URL || !env.EMAIL_API_KEY) {
    return false;
  }
  try {
    const response = await fetch(env.EMAIL_API_URL, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${env.EMAIL_API_KEY}`,
      },
      body: JSON.stringify({
        to: message.to,
        from: env.EMAIL_FROM ?? 'no-reply@easysub.app',
        subject: message.subject,
        text: message.body,
      }),
    });
    return response.ok;
  } catch (error) {
    console.error('Email delivery failed', error);
    return false;
  }
}

const MIRROR_USER_AGENT =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36';
const PROXY_ALLOWED_METHODS = new Set(['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS']);
const HOP_BY_HOP_HEADERS = new Set([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
]);

// Only the selected public feed uses a canonical, anonymous GET. Other
// shares may be session-dependent HTML mirrors and must not share a cache.
const FEED_KEY = '3053aa4366a9c383d8ea8d51ef5f3353bdf3e3fbaf5e22abfa298f08faa94975';
const FRESH_MS = 300_000;

async function feedDigest(value: string) {
  const hash = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(value));
  return Array.from(new Uint8Array(hash), b => b.toString(16).padStart(2, '0')).join('');
}

interface FeedCopy {
  body: ArrayBuffer;
  headers: Record<string, string>;
  saved: number;
}

function feedResponse(copy: FeedCopy | undefined, kind: string, retry = 60) {
  const headers = new Headers(copy?.headers);
  headers.set('cache-control', 'private, no-store');
  headers.set('x-easysub-cache', kind);
  if (!copy) {
    headers.set('retry-after', String(retry));
    return new Response('Subscription temporarily unavailable', { status: 503, headers });
  }
  headers.set('x-easysub-saved-at', new Date(copy.saved).toISOString());
  return new Response(copy.body, { headers });
}

function retryDelay(value: string | null) {
  const delay = !value ? 0 : /^\d+$/.test(value)
    ? Number(value) * 1000 : Date.parse(value) - Date.now();
  return Math.max(FRESH_MS, Number.isFinite(delay) ? delay : 0);
}

async function readFeed(response: Response): Promise<FeedCopy> {
  const reader = response.body?.getReader();
  if (!reader) throw new Error('empty');
  const parts: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const {done, value} = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > 1024 * 1024) {
      void reader.cancel().catch(() => {});
      throw new Error('oversize');
    }
    parts.push(value);
  }
  const body = new Uint8Array(size);
  let pos = 0;
  for (const chunk of parts) {
    body.set(chunk, pos);
    pos += chunk.length;
  }
  // Validate the bytes, not just the MIME label. Some endpoints serve
  // plain subscriptions as text/html. Keep the original bytes for replay.
  const text = new TextDecoder().decode(body).trim();
  const type = response.headers.get('content-type') || 'text/plain';
  const markup = text.startsWith('<');
  if (!text) throw new Error('empty');
  if (response.headers.has('cf-mitigated') || response.headers.has('content-range') ||
      /^(?:bad gateway|internal server error|service unavailable|access denied|forbidden|error\b)/i.test(text) ||
      /error(?: code)?\s*:?\s*1015\b|you are being rate limited|too many requests|^1015$/i.test(text) ||
      (markup && /cf-error-details|cf-chl-|challenge-platform|>\s*1015\s*<|<title[^>]*>\s*(?:just a moment|access denied|attention required|error|[45]\d\d\b)/i.test(text))) {
    throw new Error('error-page');
  }
  const headers: Record<string, string> = {
    'content-type': !markup && /html|xml/i.test(type) ? 'text/plain; charset=utf-8' : type,
  };
  for (const key of ['subscription-userinfo', 'profile-update-interval', 'profile-title', 'content-disposition']) {
    const value = response.headers.get(key);
    if (value) headers[key] = value;
  }
  return {body: body.buffer, headers, saved: Date.now()};
}

// A separate named LinkStore per subscription, slug and source URL.
// The public handler checks access before every read, including stale hits.
async function loadFeed(storage: DurableObjectStorage, url: string) {
  const copy = await storage.get<FeedCopy>('lastGood');
  if (copy && Date.now() - copy.saved < FRESH_MS) return feedResponse(copy, 'hit');
  const until = await storage.get<number>('retryAt') ?? 0;
  if (until > Date.now()) {
    return feedResponse(copy, copy ? 'stale' : 'miss', Math.ceil((until - Date.now()) / 1000));
  }
  let response: Response | undefined;
  let next: FeedCopy;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 8000);
  try {
    response = await fetch(url, {redirect: 'manual', signal: controller.signal,
      headers: {'accept': '*/*', 'user-agent': MIRROR_USER_AGENT}});
    if (response.status !== 200) {
      void response.body?.cancel().catch(() => {});
      throw new Error('upstream');
    }
    next = await readFeed(response);
  } catch (error) {
    const reason = controller.signal.aborted ? 'timeout' :
      error instanceof Error && ['empty','oversize','error-page','upstream'].includes(error.message)
        ? error.message : response ? 'body-read' : 'network';
    const delay = retryDelay(response?.headers.get('retry-after') ?? null);
    console.warn('feed refresh failed', {status: response?.status ?? 0, stale: !!copy, delay, reason});
    await storage.put('retryAt', Date.now() + delay).catch(() => console.warn('feed retry write failed'));
    return feedResponse(copy, copy ? 'stale' : 'miss', Math.ceil(delay / 1000));
  } finally {
    clearTimeout(timer);
  }
  try {
    await storage.put('lastGood', next);
    console.info('feed snapshot saved', {bytes: next.body.byteLength});
  } catch {
    console.warn('feed snapshot write failed');
  }
  return feedResponse(next, 'refreshed');
}

async function handlePublicLink(request: Request, env: Env) {
  const url = new URL(request.url);
  const segments = url.pathname.split('/');
  const slug = segments[2];
  const extraPath = segments.slice(3).join('/');
  if (!slug) {
    return new Response('Link not found', { status: 404 });
  }
  const method = request.method.toUpperCase();
  if (!PROXY_ALLOWED_METHODS.has(method)) {
    return new Response('Method not allowed', {
      status: 405,
      headers: { allow: Array.from(PROXY_ALLOWED_METHODS).join(',') },
    });
  }
  const link = await linkRequest<ShareLinkRecord | null>(env, 'get', { slug });
  // Older versions pruned link records while leaving the slug on the subscription.
  const subscription = link
    ? link.active && await subsRequest<SubscriptionRecord | null>(env, 'get', { id: link.subscriptionId })
    : await subsRequest<SubscriptionRecord | null>(env, 'getByShareSlug', { shareSlug: slug });
  if (!subscription || subscription.expiresAt <= Date.now()) {
    return new Response('Link not found or expired', {
      status: 404,
      headers: { 'cache-control': 'no-store' },
    });
  }
  if ((method === 'GET' || method === 'HEAD') && !extraPath && !url.search &&
      await feedDigest(slug) === FEED_KEY) {
    const key = await feedDigest(JSON.stringify([subscription.id, slug, subscription.linkUrl]));
    const feed = singletonStub(env.DO_LINKS, 'feed:' + key);
    try {
      const result = await feed.fetch('https://do.internal/feed', {
        method: 'POST', body: subscription.linkUrl,
      });
      if (subscription.expiresAt <= Date.now()) return new Response(null, {status: 404});
      if (method === 'HEAD') return new Response(null, {status: result.status, headers: result.headers});
      if (result.ok && /text\/html/i.test(result.headers.get('content-type') ?? '')) {
        const baseUrl = new URL(subscription.linkUrl);
        return createMirrorResponse(result, {slug, baseUrl, targetUrl: baseUrl});
      }
      return result;
    } catch {
      console.warn('feed storage unavailable');
      return feedResponse(undefined, 'miss');
    }
  }
  const baseUrl = new URL(subscription.linkUrl);
  const targetUrl = new URL(subscription.linkUrl);
  if (extraPath) {
    targetUrl.pathname = ensureAbsolutePath(extraPath);
  }
  if (url.search) {
    targetUrl.search = url.search;
  }
  let upstream: Response;
  try {
    upstream = await fetch(targetUrl.toString(), {
      method,
      headers: buildUpstreamHeaders(request, targetUrl, baseUrl, slug, method),
      redirect: 'manual',
      body: ['GET', 'HEAD'].includes(method) ? undefined : request.body,
    });
  } catch (error) {
    const message = `Unable to reach upstream: ${error instanceof Error ? error.message : 'Unknown error'}`;
    return new Response(message, {
      status: 502,
      headers: { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' },
    });
  }
  return createMirrorResponse(upstream, { slug, baseUrl, targetUrl });
}

interface MirrorContext {
  slug: string;
  baseUrl: URL;
  targetUrl: URL;
}

function ensureAbsolutePath(path: string): string {
  if (!path) return '/';
  return path.startsWith('/') ? path : `/${path}`;
}

const DEFAULT_ACCEPT_HEADER =
  'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8';

function buildUpstreamHeaders(request: Request, targetUrl: URL, baseUrl: URL, slug: string, method: string): Headers {
  const headers = new Headers();
  const forward = [
    'accept',
    'accept-language',
    'content-type',
    'cookie',
    'user-agent',
    'cache-control',
    'pragma',
    'upgrade-insecure-requests',
  ];
  request.headers.forEach((value, key) => {
    const lower = key.toLowerCase();
    if (forward.includes(lower)) {
      headers.set(key, value);
    }
  });
  const referer = mapUpstreamReferer(request.headers.get('referer'), slug, baseUrl);
  if (referer) {
    headers.set('referer', referer);
  } else if (!headers.has('referer')) {
    headers.set('referer', baseUrl.origin);
  }
  if (!['GET', 'HEAD'].includes(request.method.toUpperCase())) {
    headers.set('origin', baseUrl.origin);
  }
  const ua = request.headers.get('user-agent');
  if (!ua || ua.includes('curl') || ua.includes('Cloudflare-Workers')) {
    headers.set('user-agent', MIRROR_USER_AGENT);
  }
  if (!headers.has('user-agent')) {
    headers.set('user-agent', MIRROR_USER_AGENT);
  }
  headers.set('accept', headers.get('accept') ?? DEFAULT_ACCEPT_HEADER);
  headers.set('accept-language', headers.get('accept-language') ?? 'en-US,en;q=0.9');
  const isNavigation = method === 'GET' || method === 'HEAD';
  if (isNavigation) {
    headers.set('upgrade-insecure-requests', '1');
    headers.set('cache-control', 'max-age=0');
    headers.set('pragma', 'no-cache');
    headers.set('sec-fetch-site', 'none');
    headers.set('sec-fetch-mode', 'navigate');
    headers.set('sec-fetch-dest', 'document');
  } else {
    headers.delete('upgrade-insecure-requests');
    headers.set('sec-fetch-site', 'same-origin');
    headers.set('sec-fetch-mode', 'cors');
    headers.set('sec-fetch-dest', 'empty');
  }
  headers.delete('accept-encoding');
  return headers;
}

function mapUpstreamReferer(referer: string | null, slug: string, baseUrl: URL): string | undefined {
  if (!referer) return undefined;
  try {
    const parsed = new URL(referer);
    const parts = parsed.pathname.split('/');
    if (parts[1] !== 's' || parts[2] !== slug) {
      return undefined;
    }
    const extra = parts.slice(3).join('/');
    const upstream = new URL(baseUrl.toString());
    if (extra) {
      upstream.pathname = ensureAbsolutePath(extra);
    }
    upstream.search = parsed.search;
    return upstream.toString();
  } catch {
    return undefined;
  }
}

function createMirrorResponse(response: Response, context: MirrorContext): Response {
  const headers = filterUpstreamHeaders(response.headers, context);
  const contentType = headers.get('content-type') ?? '';
  if (contentType.includes('text/html') && response.body) {
    headers.delete('content-length');
    const injector = new MirrorScriptInjector(context.slug);
    const rewriter = new HTMLRewriter()
      .on('a[href]', new MirrorAttributeRewriter(context, [{ name: 'href' }]))
      .on('link[href]', new MirrorAttributeRewriter(context, [{ name: 'href' }]))
      .on('img[src]', new MirrorAttributeRewriter(context, [{ name: 'src' }]))
      .on('img[srcset]', new MirrorAttributeRewriter(context, [{ name: 'srcset', isSrcset: true }]))
      .on('script[src]', new MirrorAttributeRewriter(context, [{ name: 'src' }]))
      .on('form[action]', new MirrorAttributeRewriter(context, [{ name: 'action' }]))
      .on('iframe[src]', new MirrorAttributeRewriter(context, [{ name: 'src' }]))
      .on('video', new MirrorAttributeRewriter(context, [{ name: 'src' }, { name: 'poster' }]))
      .on('audio[src]', new MirrorAttributeRewriter(context, [{ name: 'src' }]))
      .on('source', new MirrorAttributeRewriter(context, [{ name: 'src' }, { name: 'srcset', isSrcset: true }]))
      .on('use[href]', new MirrorAttributeRewriter(context, [{ name: 'href' }]))
      .on('head', injector)
      .on('body', injector);
    return rewriter.transform(new Response(response.body, { status: response.status, headers }));
  }
  return new Response(response.body, { status: response.status, headers });
}

function filterUpstreamHeaders(source: Headers, context: MirrorContext): Headers {
  const headers = new Headers();
  source.forEach((value, key) => {
    const lower = key.toLowerCase();
    if (HOP_BY_HOP_HEADERS.has(lower) || lower === 'content-length') {
      return;
    }
    if (lower === 'location') {
      headers.set('location', rewriteLocation(value, context));
      return;
    }
    if (lower === 'set-cookie') {
      const cookie = rewriteSetCookie(value, context.slug);
      if (cookie) {
        headers.append('set-cookie', cookie);
      }
      return;
    }
    headers.append(key, value);
  });
  headers.set('cache-control', 'no-store');
  return headers;
}

function rewriteLocation(value: string, context: MirrorContext): string {
  try {
    const next = new URL(value, context.targetUrl);
    if (next.host === context.baseUrl.host) {
      return buildProxyPath(context.slug, next.pathname, next.search);
    }
    return next.toString();
  } catch {
    return value;
  }
}

function rewriteSetCookie(value: string, slug: string): string | null {
  if (!value) return null;
  let next = value.replace(/;\s*Domain=[^;]+/gi, '');
  if (/;\s*Path=/i.test(next)) {
    next = next.replace(/;\s*Path=([^;]+)/i, (_, pathValue) => `; Path=${buildCookiePath(slug, pathValue ?? '/')}`);
  } else {
    next = `${next}; Path=/s/${slug}`;
  }
  return next;
}

function buildCookiePath(slug: string, original: string): string {
  const cleaned = original?.trim() || '/';
  if (!cleaned || cleaned === '/') {
    return `/s/${slug}`;
  }
  const normalized = cleaned.startsWith('/') ? cleaned : `/${cleaned}`;
  return `/s/${slug}${normalized}`;
}

function buildProxyPath(slug: string, pathname: string, search: string): string {
  const normalized = pathname.startsWith('/') ? pathname : `/${pathname}`;
  return `/s/${slug}${normalized}${search ?? ''}`;
}

type MirrorAttributeConfig = { name: string; isSrcset?: boolean };

class MirrorAttributeRewriter {
  private context: MirrorContext;
  private attributes: MirrorAttributeConfig[];

  constructor(context: MirrorContext, attributes: MirrorAttributeConfig[]) {
    this.context = context;
    this.attributes = attributes;
  }

  element(element: Element) {
    for (const attr of this.attributes) {
      const value = element.getAttribute(attr.name);
      if (!value) continue;
      if (attr.isSrcset) {
        const rewritten = rewriteSrcset(value, this.context);
        if (rewritten !== value) {
          element.setAttribute(attr.name, rewritten);
        }
        continue;
      }
      const next = rewriteProxiedValue(value, this.context);
      if (next && next !== value) {
        element.setAttribute(attr.name, next);
      }
    }
  }
}

class MirrorScriptInjector {
  private slug: string;
  private injected = false;

  constructor(slug: string) {
    this.slug = slug;
  }

  element(element: Element) {
    if (this.injected) return;
    element.prepend(buildMirrorBootstrap(this.slug), { html: true });
    this.injected = true;
  }
}

function rewriteSrcset(value: string, context: MirrorContext): string {
  return value
    .split(',')
    .map((entry) => {
      const trimmed = entry.trim();
      if (!trimmed) return trimmed;
      const parts = trimmed.split(/\s+/);
      const urlPart = parts.shift();
      if (!urlPart) return trimmed;
      const rewritten = rewriteProxiedValue(urlPart, context);
      if (!rewritten) {
        return trimmed;
      }
      return [rewritten, ...parts].join(' ');
    })
    .join(', ');
}

function rewriteProxiedValue(value: string, context: MirrorContext): string | null {
  const trimmed = value.trim();
  if (!trimmed || trimmed.startsWith('data:') || trimmed.startsWith('javascript:') || trimmed.startsWith('mailto:') || trimmed.startsWith('#')) {
    return null;
  }
  try {
    const resolved = new URL(trimmed, context.targetUrl);
    if (!['http:', 'https:'].includes(resolved.protocol)) {
      return trimmed;
    }
    if (resolved.host === context.baseUrl.host) {
      return buildProxyPath(context.slug, resolved.pathname, resolved.search);
    }
    return resolved.toString();
  } catch {
    if (trimmed.startsWith('//')) {
      try {
        const resolved = new URL(`${context.baseUrl.protocol}${trimmed}`);
        if (resolved.host === context.baseUrl.host) {
          return buildProxyPath(context.slug, resolved.pathname, resolved.search);
        }
        return resolved.toString();
      } catch {
        return null;
      }
    }
    return null;
  }
}

function buildMirrorBootstrap(slug: string): string {
  const prefix = `/s/${slug}`;
  const script = `
    <script>
      (() => {
        const prefix = ${JSON.stringify(prefix)};
        const toProxied = (value) => {
          if (!value) return null;
          try {
            const url = new URL(value, window.location.href);
            if (url.origin !== window.location.origin) {
              return null;
            }
            if (url.pathname.startsWith(prefix)) {
              return null;
            }
            url.pathname = prefix + (url.pathname.startsWith('/') ? url.pathname : '/' + url.pathname);
            return url.toString();
          } catch (err) {
            return null;
          }
        };
        const originalFetch = window.fetch;
        window.fetch = function(input, init) {
          if (typeof input === 'string') {
            const next = toProxied(input);
            if (next) {
              input = next;
            }
          }
          return originalFetch(input, init);
        };
        const open = XMLHttpRequest.prototype.open;
        XMLHttpRequest.prototype.open = function(method, url, ...rest) {
          const next = typeof url === 'string' ? toProxied(url) : null;
          return open.call(this, method, next ?? url, ...rest);
        };
      })();
    </script>`;
  return script;
}

async function handleDevEmails(env: Env) {
  const emails = await outboxRequest<OutboxMessage[]>(env, 'list');
  const rows = (emails as OutboxMessage[]).map(
    (email) => `<tr><td>${email.to}</td><td>${email.subject}</td><td>${email.status}</td><td>${
      email.error ?? ''
    }</td><td>${new Date(email.createdAt).toLocaleString('en-US')}</td></tr>`,
  );
  const html = `<!doctype html><html><head><meta charset="utf-8"/><title>Dev Outbox</title>
  <style>body{font-family:system-ui;padding:32px;background:#0f172a;color:#e2e8f0}table{width:100%;border-collapse:collapse;}th,td{padding:8px;border-bottom:1px solid rgba(226,232,240,0.2);}th{text-align:left;color:#38bdf8}</style>
  </head><body><h1>Outbox</h1><table><thead><tr><th>To</th><th>Subject</th><th>Status</th><th>Error</th><th>Created</th></tr></thead><tbody>${rows.join(
    '',
  )}</tbody></table></body></html>`;
  return new Response(html, { status: 200, headers: { 'content-type': 'text/html; charset=utf-8' } });
}

async function serveAssetOrSpa(request: Request, env: Env, ctx: ExecutionContext) {
  const assetResponse = await env.ASSETS.fetch(request);
  if (assetResponse.status !== 404) {
    return assetResponse;
  }
  const url = new URL(request.url);
  const fallbackHeaders = new Headers(request.headers);
  const fallback = new Request(`${url.origin}/index.html`, {
    method: 'GET',
    headers: fallbackHeaders,
  });
  return env.ASSETS.fetch(fallback);
}

function json(body: unknown, extraHeader?: Record<string, string> | string, status = 200) {
  const headers = { 'content-type': 'application/json', ...corsHeaders() } as Record<string, string>;
  if (typeof extraHeader === 'string') {
    headers['set-cookie'] = extraHeader;
  } else if (extraHeader) {
    Object.assign(headers, extraHeader);
  }
  return new Response(JSON.stringify(body ?? {}), { status, headers });
}

type DoMessage<T = unknown> = {
  action: string;
  data?: T;
};

async function getAdminStatus(env: Env): Promise<AdminStatus> {
  return adminRequest<AdminStatus>(env, 'status');
}

function singletonStub(namespace: DurableObjectNamespace, name: string) {
  const id = namespace.idFromName(name);
  return namespace.get(id);
}

async function adminRequest<T>(env: Env, action: string, data?: unknown) {
  const stub = singletonStub(env.DO_ADMIN, 'admin');
  return doRequest<T>(stub, action, data);
}

async function credsRequest<T>(env: Env, action: string, data?: unknown) {
  const stub = singletonStub(env.DO_CREDS, 'credentials');
  return doRequest<T>(stub, action, data);
}

async function challengeRequest<T>(env: Env, action: string, data?: unknown) {
  const stub = singletonStub(env.DO_CHALLENGES, 'challenges');
  return doRequest<T>(stub, action, data);
}

async function sessionRequest<T>(env: Env, action: string, data?: unknown) {
  const stub = singletonStub(env.DO_SESSIONS, 'sessions');
  return doRequest<T>(stub, action, data);
}

async function subsRequest<T>(env: Env, action: string, data?: unknown) {
  const stub = singletonStub(env.DO_SUBS, 'subscriptions');
  return doRequest<T>(stub, action, data);
}

async function linkRequest<T>(env: Env, action: string, data?: unknown) {
  const stub = singletonStub(env.DO_LINKS, 'links');
  return doRequest<T>(stub, action, data);
}

async function outboxRequest<T>(env: Env, action: string, data?: unknown) {
  const stub = singletonStub(env.DO_OUTBOX, 'outbox');
  return doRequest<T>(stub, action, data);
}

async function doRequest<T>(stub: DurableObjectStub, action: string, data?: unknown): Promise<T> {
  const response = await stub.fetch('https://do.internal', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ action, data }),
  });
  if (!response.ok) {
    throw new Error(await response.text());
  }
  if (response.headers.get('content-type')?.includes('application/json')) {
    return response.json<T>();
  }
  return undefined as T;
}

class BaseStore<T> {
  protected state: DurableObjectState;
  protected storageKey = 'state';
  protected data!: T;
  protected ready: Promise<void>;

  constructor(state: DurableObjectState, seed: T) {
    this.state = state;
    this.ready = this.state.blockConcurrencyWhile(async () => {
      const stored = await this.state.storage.get<T>(this.storageKey);
      this.data = stored ?? seed;
      if (!stored) {
        await this.state.storage.put(this.storageKey, this.data);
      }
    });
  }

  protected async persist() {
    await this.state.storage.put(this.storageKey, this.data);
  }
}

interface AdminState {
  registered: boolean;
  email?: string;
  createdAt?: number;
}

export class AdminStore extends BaseStore<AdminState> implements DurableObject {
  constructor(state: DurableObjectState) {
    super(state, { registered: false });
  }

  async fetch(request: Request): Promise<Response> {
    await this.ready;
    const { action, data } = (await request.json()) as DoMessage<{ email?: string }>;
    const payload = data ?? {};
    if (action === 'status') {
      return Response.json(this.data);
    }
    if (action === 'initialize') {
      if (this.data.registered) {
        return new Response('Already initialized', { status: 400 });
      }
      this.data = { registered: true, email: payload.email, createdAt: Date.now() };
      await this.persist();
      return Response.json(this.data);
    }
    if (action === 'reset') {
      this.data = { registered: false };
      await this.persist();
      return Response.json(this.data);
    }
    return new Response('Unknown action', { status: 400 });
  }
}

interface CredentialState {
  items: Record<string, StoredCredential>;
}

export class CredentialStore extends BaseStore<CredentialState> implements DurableObject {
  constructor(state: DurableObjectState) {
    super(state, { items: {} });
  }

  async fetch(request: Request) {
    await this.ready;
    const { action, data } = (await request.json()) as DoMessage<{
      credential?: StoredCredential;
      id?: string;
      counter?: number;
    }>;
    const payload = data ?? {};
    if (action === 'list') {
      return Response.json(Object.values(this.data.items));
    }
    if (action === 'put') {
      const credential = payload.credential;
      if (!credential) {
        return new Response('Missing credential', { status: 400 });
      }
      this.data.items[credential.id] = credential;
      await this.persist();
      return Response.json(credential);
    }
    if (action === 'updateCounter') {
      const { id, counter } = payload;
      if (!id || typeof counter !== 'number') {
        return new Response('Invalid counter update', { status: 400 });
      }
      const existing = this.data.items[id];
      if (existing) {
        existing.counter = counter;
        await this.persist();
        return Response.json(existing);
      }
      return new Response('Unknown credential', { status: 404 });
    }
    if (action === 'reset') {
      this.data = { items: {} };
      await this.persist();
      return Response.json({ ok: true });
    }
    return new Response('Unknown action', { status: 400 });
  }
}

interface ChallengeRecord {
  challenge: string;
  purpose: 'register' | 'login';
  context?: unknown;
  expiresAt: number;
}

interface ChallengeState {
  records: Record<string, ChallengeRecord>;
}

export class ChallengeStore extends BaseStore<ChallengeState> implements DurableObject {
  constructor(state: DurableObjectState) {
    super(state, { records: {} });
  }

  async fetch(request: Request) {
    await this.ready;
    await this.cleanup();
    type ChallengePayload = {
      challenge?: string;
      purpose?: ChallengeRecord['purpose'];
      context?: unknown;
      ttlSeconds?: number;
    };
    const { action, data } = (await request.json()) as DoMessage<ChallengePayload>;
    const payload: ChallengePayload = data ?? {};
    if (action === 'create') {
      if (!payload.challenge || !payload.purpose) {
        return new Response('Invalid challenge payload', { status: 400 });
      }
      const record: ChallengeRecord = {
        challenge: payload.challenge,
        purpose: payload.purpose,
        context: payload.context,
        expiresAt: Date.now() + (payload.ttlSeconds ?? CHALLENGE_TTL_SECONDS) * 1000,
      };
      this.data.records[record.challenge] = record;
      await this.persist();
      return Response.json(record);
    }
    if (action === 'consume') {
      const { challenge, purpose } = payload;
      if (!challenge || !purpose) {
        return new Response('Invalid challenge', { status: 400 });
      }
      const record = this.data.records[challenge];
      if (!record || record.purpose !== purpose || record.expiresAt < Date.now()) {
        return new Response('Invalid challenge', { status: 400 });
      }
      delete this.data.records[challenge];
      await this.persist();
      return Response.json(record);
    }
    if (action === 'reset') {
      this.data = { records: {} };
      await this.persist();
      return Response.json({ ok: true });
    }
    return new Response('Unknown action', { status: 400 });
  }

  private async cleanup() {
    const now = Date.now();
    let removed = false;
    Object.keys(this.data.records).forEach((key) => {
      if (this.data.records[key]?.expiresAt < now) {
        delete this.data.records[key];
        removed = true;
      }
    });
    if (removed) {
      await this.persist();
    }
  }
}

interface SessionState {
  sessions: Record<string, SessionRecord>;
}

export class SessionStore extends BaseStore<SessionState> implements DurableObject {
  constructor(state: DurableObjectState) {
    super(state, { sessions: {} });
  }

  async fetch(request: Request) {
    await this.ready;
    type SessionPayload = {
      subject?: string;
      ttlSeconds?: number;
      token?: string;
    };
    const { action, data } = (await request.json()) as DoMessage<SessionPayload>;
    const payload: SessionPayload = data ?? {};
    if (action === 'create') {
      const token = crypto.randomUUID().replace(/-/g, '');
      const session: SessionRecord = {
        token,
        subject: payload.subject ?? 'admin',
        createdAt: Date.now(),
        expiresAt: Date.now() + (payload.ttlSeconds ?? SESSION_TTL_SECONDS) * 1000,
      };
      this.data.sessions[token] = session;
      await this.persist();
      return Response.json(session);
    }
    if (action === 'validate') {
      const token = payload.token;
      if (!token) {
        return Response.json({ valid: false });
      }
      const session = this.data.sessions[token];
      if (!session || session.expiresAt < Date.now()) {
        if (session) {
          delete this.data.sessions[token];
          await this.persist();
        }
        return Response.json({ valid: false });
      }
      return Response.json({ valid: true, session });
    }
    if (action === 'delete') {
      if (payload.token) {
        delete this.data.sessions[payload.token];
        await this.persist();
      }
      return Response.json({ ok: true });
    }
    if (action === 'reset') {
      this.data = { sessions: {} };
      await this.persist();
      return Response.json({ ok: true });
    }
    return new Response('Unknown action', { status: 400 });
  }
}

interface SubscriptionState {
  items: Record<string, SubscriptionRecord>;
}

type SubscriptionPatch = Partial<Omit<SubscriptionRecord, 'intervalDays' | 'invokeAt'>> & {
  intervalDays?: number | null;
  invokeAt?: number | null;
};

export class SubscriptionStore extends BaseStore<SubscriptionState> implements DurableObject {
  constructor(state: DurableObjectState) {
    super(state, { items: {} });
  }

  async fetch(request: Request) {
    await this.ready;
    const { action, data } = (await request.json()) as DoMessage<
      Partial<SubscriptionInput> & {
        id?: string;
        now?: number;
        patch?: SubscriptionPatch;
        shareSlug?: string;
        linkUrl?: string;
      }
    >;
    const payload = data ?? {};
    if (action === 'list') {
      return Response.json(Object.values(this.data.items));
    }
    if (action === 'create') {
      const id = crypto.randomUUID();
      const expiresAt = payload.expiresAt ?? payload.invokeAt ?? Date.now();
      const record: SubscriptionRecord = {
        id,
        name: payload.name ?? '',
        linkUrl: payload.linkUrl ?? '',
        intervalDays: payload.intervalDays,
        invokeAt: payload.invokeAt,
        createdAt: Date.now(),
        expiresAt,
        status: expiresAt > Date.now() ? 'active' : 'expired',
        shareSlug: undefined,
      };
      this.data.items[id] = record;
      await this.persist();
      return Response.json(record);
    }
    if (action === 'update') {
      const id = payload.id;
      const patch = payload.patch;
      if (!id || !patch) {
        return new Response('Invalid update payload', { status: 400 });
      }
      const existing = this.data.items[id];
      if (!existing) {
        return new Response('Subscription not found', { status: 404 });
      }
      const { intervalDays = existing.intervalDays, invokeAt = existing.invokeAt, ...changes } = patch;
      const next: SubscriptionRecord = {
        ...existing,
        ...changes,
        intervalDays: intervalDays ?? undefined,
        invokeAt: invokeAt ?? undefined,
        id: existing.id,
        createdAt: existing.createdAt,
      };
      if (patch.expiresAt !== undefined) {
        next.status = next.expiresAt > Date.now() ? 'active' : 'expired';
      }
      this.data.items[id] = next;
      await this.persist();
      return Response.json(next);
    }
    if (action === 'bulkLink') {
      const linkUrl = payload.linkUrl;
      if (!linkUrl) {
        return new Response('linkUrl is required', { status: 400 });
      }
      const items = Object.values(this.data.items);
      items.forEach((item) => {
        item.linkUrl = linkUrl;
      });
      await this.persist();
      return Response.json({ updated: items.length });
    }
    if (action === 'delete') {
      if (payload.id) {
        delete this.data.items[payload.id];
        await this.persist();
      }
      return Response.json({ ok: true });
    }
    if (action === 'get') {
      return Response.json((payload.id ? this.data.items[payload.id] : null) ?? null);
    }
    if (action === 'getByShareSlug') {
      const subscription = payload.shareSlug
        ? Object.values(this.data.items).find((item) => item.shareSlug === payload.shareSlug)
        : null;
      return Response.json(subscription ?? null);
    }
    if (action === 'expire') {
      const now = payload.now ?? Date.now();
      let changed = false;
      Object.values(this.data.items).forEach((item) => {
        if (item.status === 'active' && item.expiresAt <= now) {
          item.status = 'expired';
          changed = true;
        }
      });
      if (changed) await this.persist();
      return Response.json({ ok: true });
    }
    if (action === 'reset') {
      this.data = { items: {} };
      await this.persist();
      return Response.json({ ok: true });
    }
    return new Response('Unknown action', { status: 400 });
  }
}

interface LinkState {
  items: Record<string, ShareLinkRecord>;
  bySubscription: Record<string, string>;
}

export class LinkStore extends BaseStore<LinkState> implements DurableObject {
  private refresh?: Promise<Response>;

  constructor(state: DurableObjectState) {
    super(state, { items: {}, bySubscription: {} });
  }

  async fetch(request: Request) {
    await this.ready;
    if (new URL(request.url).pathname === '/feed') {
      const url = await request.text();
      this.refresh ??= loadFeed(this.state.storage, url).finally(() => { this.refresh = undefined; });
      return (await this.refresh).clone();
    }
    if (!this.data.bySubscription) {
      this.data.bySubscription = {};
      await this.persist();
    }
    const { action, data } = (await request.json()) as DoMessage<{
      subscriptionId?: string;
      slug?: string;
    }>;
    const payload = data ?? {};
    if (action === 'create') {
      if (!payload.subscriptionId) {
        return new Response('subscriptionId is required', { status: 400 });
      }
      const existingSlug = this.data.bySubscription[payload.subscriptionId];
      const slugToReuse = payload.slug ?? existingSlug;
      const existing = slugToReuse ? this.data.items[slugToReuse] : undefined;
      if (existing?.active && existing.subscriptionId === payload.subscriptionId) {
        return Response.json(existing);
      }
      let slug = slugToReuse && !existing ? slugToReuse : crypto.randomUUID().split('-')[0];
      while (Object.hasOwn(this.data.items, slug)) {
        slug = crypto.randomUUID().split('-')[0];
      }
      const record: ShareLinkRecord = {
        slug,
        subscriptionId: payload.subscriptionId,
        createdAt: Date.now(),
        active: true,
      };
      this.data.items[slug] = record;
      this.data.bySubscription[payload.subscriptionId] = slug;
      await this.persist();
      return Response.json(record);
    }
    if (action === 'get') {
      const record = payload.slug && Object.hasOwn(this.data.items, payload.slug)
        ? this.data.items[payload.slug]
        : undefined;
      if (record) {
        record.lastAccessedAt = Date.now();
        await this.persist();
      }
      return Response.json(record ?? null);
    }
    if (action === 'reset') {
      this.data = { items: {}, bySubscription: {} };
      await this.persist();
      return Response.json({ ok: true });
    }
    return new Response('Unknown action', { status: 400 });
  }
}

interface OutboxState {
  items: Record<string, OutboxMessage>;
}

export class OutboxStore extends BaseStore<OutboxState> implements DurableObject {
  constructor(state: DurableObjectState) {
    super(state, { items: {} });
  }

  async fetch(request: Request) {
    await this.ready;
    const { action, data } = (await request.json()) as DoMessage<{
      message?: OutboxMessage;
      id?: string;
      error?: string;
    }>;
    const payload = data ?? {};
    if (action === 'enqueue') {
      const message = payload.message;
      if (!message) {
        return new Response('Missing message', { status: 400 });
      }
      message.status = message.status ?? 'pending';
      message.createdAt = message.createdAt ?? Date.now();
      this.data.items[message.id] = message;
      await this.persist();
      return Response.json(message);
    }
    if (action === 'list') {
      return Response.json(Object.values(this.data.items));
    }
    if (action === 'pending') {
      return Response.json(Object.values(this.data.items).filter((msg) => msg.status === 'pending'));
    }
    if (action === 'markSent') {
      const item = payload.id ? this.data.items[payload.id] : undefined;
      if (item) {
        item.status = 'sent';
        item.lastTriedAt = Date.now();
        await this.persist();
      }
      return Response.json(item ?? null);
    }
    if (action === 'recordError') {
      const item = payload.id ? this.data.items[payload.id] : undefined;
      if (item) {
        item.error = payload.error;
        item.lastTriedAt = Date.now();
        await this.persist();
      }
      return Response.json(item ?? null);
    }
    if (action === 'reset') {
      this.data = { items: {} };
      await this.persist();
      return Response.json({ ok: true });
    }
    return new Response('Unknown action', { status: 400 });
  }
}
