// SSHSIG protocol v1: https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.sshsig
const enc = new TextEncoder();
const utf8 = s => enc.encode(s);
function join(...parts) {
  const result = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let offset = 0;
  for (const p of parts) { result.set(p, offset); offset += p.length; }
  return result;
}
function u32(n) { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, n); return b; }
function str(value) { const v = typeof value === 'string' ? utf8(value) : value; return join(u32(v.length), v); }
function b64(bytes) { return btoa(String.fromCharCode(...bytes)); }
function fromB64url(s) { return Uint8Array.from(atob(s.replaceAll('-', '+').replaceAll('_', '/')), c => c.charCodeAt(0)); }
function hex(bytes) { return Array.from(bytes, v => v.toString(16).padStart(2, '0')).join(''); }
function equal(a, b) { if (a.length !== b.length) return false; let diff = 0; for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i); return diff === 0; }
function response(body, status = 200, type = 'text/plain; charset=utf-8') { return new Response(body, {status, headers: {'content-type': type, 'cache-control': 'no-store', 'x-content-type-options': 'nosniff'}}); }
export function publicKey(jwk) {
  if (jwk.kty !== 'OKP' || jwk.crv !== 'Ed25519' || typeof jwk.x !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(jwk.x)) throw new Error('invalid key');
  const x = fromB64url(jwk.x);
  if (x.length !== 32) throw new Error('invalid key');
  return join(str('ssh-ed25519'), str(x));
}
export async function signDigest(digest, jwk) {
  if (!(digest instanceof Uint8Array) || digest.length !== 64) throw new Error('expected SHA-512 digest');
  const pub = publicKey(jwk);
  const key = await crypto.subtle.importKey('jwk', jwk, {name: 'Ed25519'}, false, ['sign']);
  // The server controls the namespace and hash algorithm; never signs arbitrary raw bytes.
  const data = join(utf8('SSHSIG'), str('git'), str(''), str('sha512'), str(digest));
  const signature = new Uint8Array(await crypto.subtle.sign('Ed25519', key, data));
  // Fail closed for mismatched JWK public component.
  const verifyKey = await crypto.subtle.importKey('raw', fromB64url(jwk.x), 'Ed25519', false, ['verify']);
  if (!await crypto.subtle.verify('Ed25519', verifyKey, signature, data)) throw new Error('key mismatch');
  const envelope = join(utf8('SSHSIG'), u32(1), str(pub), str('git'), str(''), str('sha512'), str(join(str('ssh-ed25519'), str(signature))));
  return '-----BEGIN SSH SIGNATURE-----\n' + b64(envelope).match(/.{1,70}/g).join('\n') + '\n-----END SSH SIGNATURE-----\n';
}
async function authenticate(request, env) {
  const match = /^Bearer ([0-9a-f]{64})$/.exec(request.headers.get('authorization') || '');
  if (!match) return null;
  const hash = hex(new Uint8Array(await crypto.subtle.digest('SHA-256', utf8(match[1]))));
  const tokens = JSON.parse(env.AUTH_TOKENS_JSON);
  if (!tokens || typeof tokens !== 'object' || Array.isArray(tokens)) throw new Error('invalid token configuration');
  let authorized = null;
  for (const [id, expected] of Object.entries(tokens)) {
    if (!/^[a-zA-Z0-9_-]{1,64}$/.test(id) || typeof expected !== 'string' || !/^[0-9a-f]{64}$/.test(expected)) throw new Error('invalid token configuration');
    if (equal(hash, expected)) authorized = id;
  }
  return authorized;
}
async function readDigest(request) {
  if (!request.body) return null;
  const reader = request.body.getReader(); const digest = new Uint8Array(64); let n = 0;
  try {
    for (;;) { const {value, done} = await reader.read(); if (done) return n === 64 ? digest : null;
      if (n + value.length > 64) { await reader.cancel(); return null; } digest.set(value, n); n += value.length; }
  } finally { reader.releaseLock(); }
}
export default {async fetch(request, env) {
  try {
    if (new URL(request.url).pathname !== '/v1/sign') return response('Not found', 404);
    if (request.method !== 'POST') return response('Method not allowed', 405);
    const id = await authenticate(request, env);
    if (!id) return response('Unauthorized', 401);
    if (!(await env.SIGN_RATE_LIMIT.limit({key: id})).success) return response('Rate limited', 429);
    if (request.headers.get('content-type') !== 'application/octet-stream') return response('Unsupported media type', 415);
    const digest = await readDigest(request);
    if (!digest) return response('Expected 64 raw digest bytes', 400);
    const signature = await signDigest(digest, JSON.parse(env.SIGNING_KEY_JWK));
    // No commit, digest, key, token, or request headers in application logs.
    console.log(JSON.stringify({event: 'signed', caller: id}));
    return response(signature);
  } catch { return response('Signing unavailable', 503); }
}};
