/** Cloud Mail 独立服务接口候选。仅返回生命周期回执和受限邮件元数据。 */
import emailUtils from './utils/email-utils.js';
import { extractVerificationCode } from './gateway-verification-code.mjs';

export const PREFIX = '/api/gateway-resource/v1';
const PROVIDER = 'provider:cloud-mail';
const MAX_BODY = 8192;
const ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const DOMAIN = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
const DIGEST = /^[a-f0-9]{64}$/;
const BINDING = ['allocation_id', 'grant_id', 'principal_id', 'project_id', 'grant_revision'];
const CREATE = ['provider_id', 'operation_id', ...BINDING, 'mailbox_domain', 'mailbox_mode',
  'lease_mode', 'expires_at', 'natural_key', 'request_digest'];
const TERMINATE = ['provider_id', 'operation_id', ...BINDING, 'mailbox_ref', 'action', 'request_digest'];
const METADATA = [...BINDING, 'mailbox_ref', 'after', 'before', 'limit', 'cursor', 'sender_domains'];
const VERIFICATION_CODE = ['provider_id', ...BINDING, 'mailbox_ref', 'after', 'request_digest'];

class SafeError extends Error {
  constructor(code, status = 400) { super(code); this.code = code; this.status = status; }
}
function requireValue(value, code = 'invalid_request', status = 400) {
  if (!value) throw new SafeError(code, status);
}
const positive = value => Number.isSafeInteger(value) && value > 0;
const validId = value => typeof value === 'string' && value.trim() === value && ID.test(value);
const validDomain = value => typeof value === 'string' && value.trim() === value && DOMAIN.test(value);
const validRef = value => validId(value) && value.startsWith('cloud-mail:') && value.length > 11;
const now = () => Math.floor(Date.now() / 1000);

function exact(row, fields) {
  requireValue(row && !Array.isArray(row) && typeof row === 'object'
    && Object.keys(row).length === fields.length && fields.every(key => Object.hasOwn(row, key)));
}
function binding(row) {
  requireValue(BINDING.slice(0, 4).every(key => validId(row[key])) && positive(row.grant_revision));
}
function operation(row) {
  requireValue(row.provider_id === PROVIDER && validId(row.operation_id)
    && typeof row.request_digest === 'string' && row.request_digest.length === 64 && DIGEST.test(row.request_digest));
}
function canonical(value) {
  if (Array.isArray(value)) return '[' + value.map(canonical).join(',') + ']';
  if (value !== null && typeof value === 'object') {
    return '{' + Object.keys(value).sort().map(key => JSON.stringify(key) + ':' + canonical(value[key])).join(',') + '}';
  }
  return JSON.stringify(value);
}
async function sha256(value) {
  const result = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(value));
  return [...new Uint8Array(result)].map(byte => byte.toString(16).padStart(2, '0')).join('');
}
async function verifyDigest(row) {
  requireValue(await sha256(canonical({ ...row, request_digest: null })) === row.request_digest, 'invalid_digest');
}

// JSON.parse 会吞掉重复属性；先逐 token 检查，再按固定字段合同验证。
function strictJSON(text) {
  let offset = 0;
  const space = () => { while (/[\t\n\r ]/.test(text[offset] ?? '') && offset < text.length) offset++; };
  function string() {
    const start = offset++;
    while (offset < text.length) {
      const ch = text[offset++];
      if (ch === '"') return JSON.parse(text.slice(start, offset));
      if (ch === '\\') offset++;
    }
    throw new Error('invalid');
  }
  function value(depth = 0) {
    if (depth > 4) throw new Error('invalid');
    space();
    if (text[offset] === '"') return string();
    if (text[offset] === '{') {
      offset++; space();
      const row = Object.create(null);
      if (text[offset] === '}') { offset++; return row; }
      while (true) {
        space(); if (text[offset] !== '"') throw new Error('invalid');
        const key = string(); space();
        if (Object.hasOwn(row, key) || text[offset++] !== ':') throw new Error('invalid');
        row[key] = value(depth + 1); space();
        const end = text[offset++];
        if (end === '}') return row;
        if (end !== ',') throw new Error('invalid');
      }
    }
    if (text[offset] === '[') {
      offset++; space();
      const list = [];
      if (text[offset] === ']') { offset++; return list; }
      while (true) {
        list.push(value(depth + 1)); space();
        const end = text[offset++];
        if (end === ']') return list;
        if (end !== ',') throw new Error('invalid');
      }
    }
    const match = /^(?:null|true|false|-?(?:0|[1-9][0-9]*))/.exec(text.slice(offset));
    if (!match) throw new Error('invalid');
    offset += match[0].length;
    const result = JSON.parse(match[0]);
    if (typeof result === 'number' && !Number.isSafeInteger(result)) throw new Error('invalid');
    return result;
  }
  try {
    const result = value(); space();
    if (offset !== text.length) throw new Error('invalid');
    return result;
  } catch { throw new SafeError('invalid_json'); }
}
async function readBody(req) {
  requireValue(/^application\/json(?:\s*;\s*charset=utf-8)?$/i.test(req.headers.get('content-type') ?? ''));
  const declared = req.headers.get('content-length');
  requireValue(declared === null || (/^[0-9]+$/.test(declared) && Number(declared) <= MAX_BODY), 'body_too_large', 413);
  requireValue(!req.headers.has('content-encoding'));
  const reader = req.body?.getReader();
  requireValue(reader);
  const chunks = []; let length = 0;
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      length += value.byteLength;
      requireValue(length <= MAX_BODY, 'body_too_large', 413);
      chunks.push(value);
    }
    const bytes = new Uint8Array(length); let position = 0;
    for (const chunk of chunks) { bytes.set(chunk, position); position += chunk.byteLength; }
    let text;
    try { text = new TextDecoder('utf-8', { fatal: true }).decode(bytes); }
    catch { throw new SafeError('invalid_json'); }
    return strictJSON(text);
  } finally { await reader.cancel().catch(() => {}); reader.releaseLock(); }
}
function response(row, status = 200) {
  return new Response(JSON.stringify(row), { status, headers: {
    'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
  } });
}
async function authenticate(req, env) {
  const token = env.GATEWAY_RESOURCE_TOKEN;
  requireValue(typeof token === 'string' && token.length >= 32 && token.length <= 4096
    && /^[\x21-\x7e]+$/.test(token), 'not_configured', 503);
  const supplied = req.headers.get('authorization') ?? '';
  requireValue(supplied.length <= 4103, 'unauthorized', 401);
  const a = await sha256('Bearer ' + token), b = await sha256(supplied);
  let difference = 0;
  for (let i = 0; i < a.length; i++) difference |= a.charCodeAt(i) ^ b.charCodeAt(i);
  requireValue(difference === 0, 'unauthorized', 401);
}
function settings(env) {
  const owner = Number(env.GATEWAY_RESOURCE_OWNER_ID);
  requireValue(positive(owner), 'not_configured', 503);
  let approved;
  try { approved = JSON.parse(env.GATEWAY_RESOURCE_DOMAINS); } catch { /* 固定错误 */ }
  requireValue(Array.isArray(approved) && approved.length > 0 && approved.length <= 16
    && approved.every(validDomain) && new Set(approved).size === approved.length, 'not_configured', 503);
  let configured = env.domain;
  if (typeof configured === 'string') {
    try { configured = JSON.parse(configured); } catch { /* 固定错误 */ }
  }
  requireValue(Array.isArray(configured) && configured.every(validDomain), 'not_configured', 503);
  return { owner, domains: approved.filter(domain => configured.includes(domain)) };
}
const statement = (env, sql, ...args) => env.db.prepare(sql).bind(...args);
const SELECT_ALLOCATION = `SELECT g.*, a.email AS account_email, a.user_id AS account_owner,
  a.is_del AS account_deleted, u.is_del AS owner_deleted, u.status AS owner_status,
  r.role_id, r.avail_domain, r.ban_email FROM gateway_mailbox_allocation g
  LEFT JOIN account a ON a.account_id = g.account_id LEFT JOIN user u ON u.user_id = g.owner_id
  LEFT JOIN role r ON r.role_id = u.type`;
async function allocation(env, ref) {
  return statement(env, SELECT_ALLOCATION + ' WHERE g.mailbox_ref = ?', ref).first();
}
function domainAllowed(rule, domain) {
  if (typeof rule !== 'string') return false;
  const items = rule.toLowerCase().split(',').filter(Boolean);
  return items.length === 0 || items.includes(domain);
}
function effective(row, env, timestamp = now()) {
  if (row.state !== 'active') return row.state;
  const config = settings(env), domain = row.email.split('@')[1];
  if (row.expires_at !== null && row.expires_at <= timestamp) return 'revoked';
  return row.owner_id === config.owner && config.domains.includes(domain)
    && row.account_email?.toLowerCase() === row.email.toLowerCase() && row.account_owner === row.owner_id
    && row.account_deleted === 0 && row.owner_deleted === 0 && row.owner_status === 0
    && positive(row.role_id) && domainAllowed(row.avail_domain, domain) ? 'active' : 'revoked';
}
function matchBinding(row, request) {
  return BINDING.every(key => row[key] === request[key]);
}
function receipt(request, row, state = null) {
  return { ok: true, provider_id: PROVIDER, operation_id: request.operation_id,
    request_digest: request.request_digest, outcome: row ? 'confirmed' : 'not_found',
    mailbox_ref: row?.mailbox_ref ?? null, resource_state: state };
}
async function lookup(env, request) {
  const prior = await statement(env, 'SELECT request_digest, allocation_id FROM gateway_mailbox_operation WHERE operation_id = ?',
    request.operation_id).first();
  if (!prior) return null;
  requireValue(prior.request_digest === request.request_digest, 'operation_conflict', 409);
  const row = await statement(env, SELECT_ALLOCATION + ' WHERE g.allocation_id = ?', prior.allocation_id).first();
  requireValue(row, 'upstream_unavailable', 503);
  return receipt(request, row, effective(row, env));
}
async function requireAccountIndex(env) {
  const listing = await env.db.prepare("PRAGMA index_list('account')").all();
  const index = listing.results?.find(item => item.name === 'idx_account_email_nocase');
  requireValue(index?.unique === 1 && index.partial === 0, 'not_configured', 503);
  const details = await env.db.prepare("PRAGMA index_xinfo('idx_account_email_nocase')").all();
  const columns = details.results?.filter(item => item.key === 1);
  requireValue(columns?.length === 1 && columns[0].name === 'email'
    && columns[0].coll === 'NOCASE', 'not_configured', 503);
}

async function createMailbox(env, request) {
  exact(request, CREATE); operation(request); binding(request);
  requireValue(validDomain(request.mailbox_domain) && request.mailbox_mode === 'temporary_inbox'
    && validId(request.natural_key) && request.natural_key.length <= 117);
  requireValue((request.lease_mode === 'continuous' && request.expires_at === null)
    || (request.lease_mode === 'temporary' && positive(request.expires_at)));
  await verifyDigest(request);
  const prior = await lookup(env, request);
  if (prior) return prior;
  await requireAccountIndex(env);
  const timestamp = now(), config = settings(env);
  requireValue(config.domains.includes(request.mailbox_domain), 'domain_not_allowed', 403);
  requireValue(request.expires_at === null || (request.expires_at > timestamp
    && request.expires_at <= timestamp + 30 * 86400));
  const owner = await statement(env, `SELECT u.user_id, r.avail_domain FROM user u JOIN role r ON r.role_id = u.type
    WHERE u.user_id = ? AND u.status = 0 AND u.is_del = 0`, config.owner).first();
  requireValue(owner && domainAllowed(owner.avail_domain, request.mailbox_domain), 'owner_unavailable', 409);
  const address = 'gw-' + (await sha256(PROVIDER + ':' + request.allocation_id + ':' + request.natural_key)).slice(0, 40)
    + '@' + request.mailbox_domain;
  const ref = 'cloud-mail:' + request.natural_key;
  try {
    await env.db.batch([
      statement(env, `INSERT INTO account (email, name, user_id, all_receive, is_del)
        VALUES (?, '', ?, 0, 0)`, address, config.owner),
      statement(env, `INSERT INTO gateway_mailbox_allocation
        (allocation_id, mailbox_ref, natural_key, email, account_id, owner_id, grant_id, principal_id,
          project_id, grant_revision, lease_mode, expires_at, state, created_at)
        VALUES (?, ?, ?, ?, (SELECT a.account_id FROM account a JOIN user u ON u.user_id = a.user_id
          JOIN role r ON r.role_id = u.type WHERE a.email = ? COLLATE NOCASE
          AND a.user_id = ? AND u.status = 0 AND u.is_del = 0 AND a.is_del = 0
          AND (r.avail_domain = '' OR instr(',' || lower(r.avail_domain) || ',', ',' || ? || ',') > 0)),
          ?, ?, ?, ?, ?, ?, ?, 'active', ?)`, request.allocation_id, ref, request.natural_key, address, address,
      config.owner, request.mailbox_domain, config.owner, request.grant_id, request.principal_id, request.project_id, request.grant_revision,
      request.lease_mode, request.expires_at, timestamp),
      statement(env, `INSERT INTO gateway_mailbox_operation
        (operation_id, request_digest, action, allocation_id, created_at) VALUES (?, ?, 'create', ?, ?)`,
      request.operation_id, request.request_digest, request.allocation_id, timestamp),
    ]);
  } catch {
    const completed = await lookup(env, request);
    if (completed) return completed;
    const collision = await statement(env, 'SELECT allocation_id FROM gateway_mailbox_allocation WHERE allocation_id = ? OR mailbox_ref = ? OR email = ? COLLATE NOCASE',
      request.allocation_id, ref, address).first();
    requireValue(!collision, 'allocation_conflict', 409);
    const existing = await statement(env, 'SELECT account_id FROM account WHERE email = ? COLLATE NOCASE', address).first();
    requireValue(!existing, 'allocation_conflict', 409);
    throw new SafeError('upstream_unavailable', 503);
  }
  return lookup(env, request);
}
async function terminateMailbox(env, request) {
  exact(request, TERMINATE); operation(request); binding(request);
  requireValue(validRef(request.mailbox_ref) && ['revoke', 'release'].includes(request.action));
  await verifyDigest(request);
  const prior = await lookup(env, request);
  if (prior) return prior;
  const row = await allocation(env, request.mailbox_ref);
  requireValue(row, 'resource_not_found', 404);
  requireValue(matchBinding(row, request), 'allocation_binding_mismatch', 403);
  await env.db.batch([
    statement(env, `UPDATE gateway_mailbox_allocation
      SET state = CASE WHEN state = 'released' OR ? = 'release' THEN 'released' ELSE 'revoked' END,
          closed_at = COALESCE(closed_at, ?) WHERE allocation_id = ? AND mailbox_ref = ?`,
    request.action, now(), request.allocation_id, request.mailbox_ref),
    statement(env, `INSERT INTO gateway_mailbox_operation
      (operation_id, request_digest, action, allocation_id, created_at) VALUES (?, ?, ?, ?, ?)`,
    request.operation_id, request.request_digest, request.action, request.allocation_id, now()),
  ]).catch(async () => {
    const completed = await lookup(env, request);
    if (!completed) throw new SafeError('upstream_unavailable', 503);
  });
  return lookup(env, request);
}

async function metadata(env, request) {
  exact(request, METADATA); binding(request);
  requireValue(validRef(request.mailbox_ref) && positive(request.limit) && request.limit <= 20
    && (request.cursor === null || (typeof request.cursor === 'string' && /^[1-9][0-9]{0,15}$/.test(request.cursor)
      && request.cursor.trim() === request.cursor && positive(Number(request.cursor)))));
  requireValue((request.after === null || positive(request.after))
    && (request.before === null || (positive(request.before) && request.before <= now())));
  requireValue(request.after === null || request.before === null || (request.after <= request.before
    && request.before - request.after <= 30 * 86400));
  requireValue(Array.isArray(request.sender_domains) && request.sender_domains.length <= 20
    && request.sender_domains.every(validDomain)
    && request.sender_domains.every((item, i, list) => i === 0 || item > list[i - 1]));
  const row = await allocation(env, request.mailbox_ref);
  requireValue(row, 'resource_not_found', 404);
  requireValue(matchBinding(row, request), 'allocation_binding_mismatch', 403);
  requireValue(effective(row, env) === 'active', 'allocation_inactive', 409);
  const values = [row.account_id, row.owner_id, row.email, request.after ?? 0, request.before ?? now(),
    Number(request.cursor ?? Number.MAX_SAFE_INTEGER), row.allocation_id];
  let filter = '';
  if (request.sender_domains.length) {
    filter = ` AND lower(substr(e.send_email, instr(e.send_email, '@') + 1)) IN (${request.sender_domains.map(() => '?').join(',')})`;
    values.push(...request.sender_domains);
  }
  values.push(request.limit + 1);
  // 授权检查与查询之间若发生终止，单条 SQL 仍会过滤新查询结果。
  const result = await statement(env, `SELECT e.email_id, e.send_email, unixepoch(e.create_time) AS received_at
    FROM email e WHERE e.account_id = ? AND e.user_id = ? AND e.to_email = ? COLLATE NOCASE
      AND e.type = 0 AND e.status IN (0, 7) AND e.is_del = 0
      AND unixepoch(e.create_time) >= ? AND unixepoch(e.create_time) <= ? AND e.email_id < ?
      AND EXISTS (SELECT 1 FROM gateway_mailbox_allocation g
        JOIN account a ON a.account_id = g.account_id JOIN user u ON u.user_id = g.owner_id
        JOIN role r ON r.role_id = u.type WHERE g.allocation_id = ? AND g.state = 'active'
          AND (g.expires_at IS NULL OR g.expires_at > unixepoch()) AND a.is_del = 0
          AND a.email = g.email COLLATE NOCASE AND a.user_id = g.owner_id AND u.is_del = 0 AND u.status = 0)
      ${filter} ORDER BY e.email_id DESC LIMIT ?`, ...values).all();
  const rows = result.results;
  requireValue(Array.isArray(rows), 'upstream_unavailable', 503);
  const messages = rows.slice(0, request.limit).map(item => {
    requireValue(positive(item.email_id) && positive(item.received_at) && typeof item.send_email === 'string'
      && item.send_email.length > 0 && item.send_email.length <= 320
      && !/[\x00-\x1f\x7f]/.test(item.send_email), 'upstream_unavailable', 503);
    return { message_id: 'message:' + item.email_id, sender: item.send_email, received_at: item.received_at };
  });
  return { ok: true, messages, next_cursor: rows.length > request.limit ? String(rows[request.limit - 1].email_id) : null };
}

async function verificationCode(env, request) {
  requireValue(request && !Array.isArray(request) && typeof request === 'object'
    && Object.keys(request).length === VERIFICATION_CODE.length
    && VERIFICATION_CODE.every(key => Object.hasOwn(request, key)),
  'invalid_verification_shape');
  requireValue(request.provider_id === PROVIDER
    && BINDING.slice(0, 4).every(key => validId(request[key]))
    && positive(request.grant_revision), 'invalid_verification_binding');
  requireValue(validRef(request.mailbox_ref), 'invalid_verification_lookup');
  requireValue(positive(request.after) && request.after <= now()
    && now() - request.after <= 3600, 'invalid_verification_window');
  await verifyDigest(request);
  const row = await allocation(env, request.mailbox_ref);
  requireValue(row, 'resource_not_found', 404);
  requireValue(matchBinding(row, request), 'allocation_binding_mismatch', 403);
  requireValue(effective(row, env) === 'active', 'allocation_inactive', 409);
  const result = await statement(env, `SELECT e.email_id, e.send_email,
      unixepoch(e.create_time) AS received_at, substr(COALESCE(e.subject, ''), 1, 1000) AS subject,
      substr(COALESCE(e.text, ''), 1, 32768) AS text,
      substr(COALESCE(e.content, ''), 1, 32768) AS content
    FROM email e WHERE e.account_id = ? AND e.user_id = ? AND e.to_email = ? COLLATE NOCASE
      AND e.type = 0 AND e.status IN (0, 7) AND e.is_del = 0
      AND unixepoch(e.create_time) >= ?
      AND EXISTS (SELECT 1 FROM gateway_mailbox_allocation g
        JOIN account a ON a.account_id = g.account_id JOIN user u ON u.user_id = g.owner_id
        JOIN role r ON r.role_id = u.type WHERE g.allocation_id = ? AND g.state = 'active'
          AND (g.expires_at IS NULL OR g.expires_at > unixepoch()) AND a.is_del = 0
          AND a.email = g.email COLLATE NOCASE AND a.user_id = g.owner_id
          AND u.is_del = 0 AND u.status = 0)
    ORDER BY e.email_id DESC LIMIT 10`,
  row.account_id, row.owner_id, row.email, request.after, row.allocation_id).all();
  const rows = result.results;
  requireValue(Array.isArray(rows), 'upstream_unavailable', 503);
  for (const item of rows) {
    requireValue(positive(item.email_id) && positive(item.received_at)
      && typeof item.send_email === 'string' && item.send_email.length > 0
      && item.send_email.length <= 320 && !/[\x00-\x1f\x7f]/.test(item.send_email)
      && typeof item.subject === 'string' && item.subject.length <= 1000
      && typeof item.text === 'string' && item.text.length <= 32768
      && typeof item.content === 'string' && item.content.length <= 32768,
    'invalid_verification_message', 503);
    const code = extractVerificationCode(
      item.subject,
      item.text,
      emailUtils.htmlToText(item.content),
    );
    if (!code) continue;
    return {
      ok: true,
      verification_code: {
        code,
        message_id: 'message:' + item.email_id,
        sender: item.send_email,
        received_at: item.received_at,
      },
    };
  }
  return { ok: true, verification_code: null };
}

export async function gatewayReceiveDecision(env, to, from) {
  try {
    requireValue(typeof to === 'string' && to.length <= 320);
    const row = await statement(env, SELECT_ALLOCATION + ' WHERE g.email = ? COLLATE NOCASE', to).first();
    if (!row) return { allowed: true, managed: false };
    if (effective(row, env) !== 'active') return { allowed: false, managed: true };
    requireValue(typeof row.ban_email === 'string');
    const bans = row.ban_email.toLowerCase().split(',').filter(Boolean);
    const sender = typeof from === 'string' ? from.toLowerCase() : '';
    const domain = sender.slice(sender.lastIndexOf('@') + 1);
    return { allowed: !bans.includes('*') && (bans.length === 0 || (sender.includes('@')
      && !bans.includes(sender) && !bans.includes(domain))), managed: true };
  } catch { return { allowed: false, managed: null }; }
}

export async function handleGatewayResource(req, env) {
  try {
    await authenticate(req, env);
    const url = new URL(req.url);
    requireValue(req.method === 'POST', 'method_not_allowed', 405);
    requireValue(!url.search && !url.hash && url.pathname.startsWith(PREFIX + '/'), 'unsupported_action', 404);
    const action = url.pathname.slice(PREFIX.length);
    requireValue(['/mailboxes', '/operations/lookup', '/mailboxes/inspect', '/mailboxes/metadata',
      '/mailboxes/verification-code',
      '/mailboxes/terminate'].includes(action), 'unsupported_action', 404);
    requireValue(env.db?.prepare && env.db?.batch, 'not_configured', 503);
    const schema = await statement(env, 'SELECT version FROM gateway_resource_schema').first();
    requireValue(schema?.version === 1, 'not_configured', 503);
    const row = await readBody(req);
    if (action === '/mailboxes') return response(await createMailbox(env, row));
    if (action === '/mailboxes/terminate') return response(await terminateMailbox(env, row));
    if (action === '/mailboxes/metadata') return response(await metadata(env, row));
    if (action === '/mailboxes/verification-code') return response(await verificationCode(env, row));
    if (action === '/operations/lookup') {
      exact(row, ['provider_id', 'operation_id', 'request_digest']); operation(row);
      return response(await lookup(env, row) ?? receipt(row, null));
    }
    exact(row, ['provider_id', 'mailbox_ref']);
    requireValue(row.provider_id === PROVIDER && validRef(row.mailbox_ref));
    const resource = await allocation(env, row.mailbox_ref);
    requireValue(resource, 'resource_not_found', 404);
    return response({ ok: true, provider_id: PROVIDER, mailbox_ref: row.mailbox_ref,
      state: effective(resource, env), observed_at: now() });
  } catch (error) {
    return response({ ok: false, error: error instanceof SafeError ? error.code : 'upstream_unavailable' },
      error instanceof SafeError ? error.status : 503);
  }
}
