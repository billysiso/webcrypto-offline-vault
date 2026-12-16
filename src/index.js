const ITERATIONS = 600_000;
const SALT_BYTES = 16;
const IV_BYTES = 12;
const encoder = new TextEncoder();
const decoder = new TextDecoder();

function webcrypto() {
  const c = globalThis.crypto;
  if (!c?.subtle || !c?.getRandomValues) throw new Error('Web Crypto API is required');
  return c;
}

function bytesToBase64(bytes) {
  if (typeof Buffer !== 'undefined') return Buffer.from(bytes).toString('base64');
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
}
function base64ToBytes(value) {
  if (typeof Buffer !== 'undefined') return new Uint8Array(Buffer.from(value, 'base64'));
  return Uint8Array.from(atob(value), c => c.charCodeAt(0));
}

function canonicalize(value) {
  if (value === null || typeof value === 'string' || typeof value === 'boolean') return JSON.stringify(value);
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new TypeError('Non-finite numbers are not canonical JSON');
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return `[${value.map(v => canonicalize(v)).join(',')}]`;
  if (typeof value === 'object') {
    const proto = Object.getPrototypeOf(value);
    if (proto !== Object.prototype && proto !== null) throw new TypeError('Only plain JSON objects are supported');
    const keys = Object.keys(value).sort();
    return `{${keys.map(k => `${JSON.stringify(k)}:${canonicalize(value[k])}`).join(',')}}`;
  }
  throw new TypeError('Unsupported value for canonical JSON');
}

async function deriveKey(password, salt) {
  if (typeof password !== 'string' || password.length < 1) throw new TypeError('A non-empty password is required');
  const c = webcrypto();
  const material = await c.subtle.importKey('raw', encoder.encode(password), 'PBKDF2', false, ['deriveKey']);
  return c.subtle.deriveKey(
    { name: 'PBKDF2', hash: 'SHA-256', salt, iterations: ITERATIONS },
    material, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']
  );
}

export async function encrypt(value, password) {
  const c = webcrypto();
  const salt = c.getRandomValues(new Uint8Array(SALT_BYTES));
  const iv = c.getRandomValues(new Uint8Array(IV_BYTES));
  const key = await deriveKey(password, salt);
  const plaintext = encoder.encode(canonicalize(value));
  const ciphertext = await c.subtle.encrypt({ name: 'AES-GCM', iv, tagLength: 128 }, key, plaintext);
  return {
    format: 'webcrypto-offline-vault/v1',
    kdf: { name: 'PBKDF2', hash: 'SHA-256', iterations: ITERATIONS, salt: bytesToBase64(salt) },
    cipher: { name: 'AES-256-GCM', iv: bytesToBase64(iv), ciphertext: bytesToBase64(new Uint8Array(ciphertext)) }
  };
}

export async function decrypt(backup, password) {
  if (backup?.format !== 'webcrypto-offline-vault/v1' ||
      backup?.kdf?.iterations !== ITERATIONS ||
      backup?.kdf?.hash !== 'SHA-256' ||
      backup?.cipher?.name !== 'AES-256-GCM') throw new TypeError('Unsupported backup format or parameters');
  const salt = base64ToBytes(backup.kdf.salt);
  const iv = base64ToBytes(backup.cipher.iv);
  if (salt.length !== SALT_BYTES || iv.length !== IV_BYTES) throw new TypeError('Invalid salt or nonce length');
  const key = await deriveKey(password, salt);
  const plaintext = await webcrypto().subtle.decrypt(
    { name: 'AES-GCM', iv, tagLength: 128 }, key, base64ToBytes(backup.cipher.ciphertext)
  );
  return JSON.parse(decoder.decode(plaintext));
}

export async function backupDigest(value) {
  const digest = await webcrypto().subtle.digest('SHA-256', encoder.encode(canonicalize(value)));
  return bytesToBase64(new Uint8Array(digest));
}

export async function verifyBackupDigest(value, expectedDigest) {
  if (typeof expectedDigest !== 'string') return false;
  const actual = await backupDigest(value);
  const a = encoder.encode(actual);
  const b = encoder.encode(expectedDigest);
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

export const PARAMETERS = Object.freeze({ pbkdf2Iterations: ITERATIONS, aesKeyBits: 256, gcmNonceBytes: IV_BYTES });
