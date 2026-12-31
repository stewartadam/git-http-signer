// Explicitly local: no private values on stdout, no files created in source tree by default.
import {generateKeyPairSync, randomBytes, createHash} from 'node:crypto';
import {mkdirSync, writeFileSync} from 'node:fs';
import {resolve, join} from 'node:path';
const [dir, id = 'cloud'] = process.argv.slice(2);
if (!dir || !/^[\w-]{1,64}$/.test(id)) throw new Error('Usage: node scripts/generate-material.mjs /absolute/new/private-directory [caller-id]');
const destination = resolve(dir);
mkdirSync(destination, {mode: 0o700});
const {privateKey, publicKey} = generateKeyPairSync('ed25519');
const jwk = privateKey.export({format: 'jwk'});
const x = Buffer.from(publicKey.export({format: 'jwk'}).x, 'base64url');
const str = b => { const v = Buffer.from(b); const len = Buffer.alloc(4); len.writeUInt32BE(v.length); return Buffer.concat([len, v]); };
const blob = Buffer.concat([str('ssh-ed25519'), str(x)]);
const token = randomBytes(32).toString('hex');
const hash = createHash('sha256').update(token).digest('hex');
function write(name, value) { writeFileSync(join(destination,name), value, {mode: 0o600, flag: 'wx'}); }
write('signing-key.jwk', JSON.stringify(jwk));
write('signing-key.pub', 'ssh-ed25519 ' + blob.toString('base64') + '\n');
write('client.token', token);
write('auth-tokens.json', JSON.stringify({[id]:hash}));
console.log('Material generated in new private directory; only signing-key.pub is public.');
