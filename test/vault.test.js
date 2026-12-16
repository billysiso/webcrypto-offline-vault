import test from 'node:test';
import assert from 'node:assert/strict';
import { encrypt, decrypt, backupDigest, verifyBackupDigest, PARAMETERS } from '../src/index.js';

test('uses required cryptographic parameters', () => {
  assert.deepEqual(PARAMETERS, { pbkdf2Iterations: 600000, aesKeyBits: 256, gcmNonceBytes: 12 });
});

test('round-trips JSON data and creates distinct randomized backups', async () => {
  const input = { z: 2, nested: ['offline', true], a: 'vault' };
  const one = await encrypt(input, 'test password');
  const two = await encrypt(input, 'test password');
  assert.deepEqual(await decrypt(one, 'test password'), input);
  assert.notEqual(one.cipher.iv, two.cipher.iv);
  assert.notEqual(one.kdf.salt, two.kdf.salt);
});

test('rejects wrong passwords and modified ciphertext', async () => {
  const backup = await encrypt({ secret: 'test-only' }, 'right password');
  await assert.rejects(() => decrypt(backup, 'wrong password'));
  const changed = structuredClone(backup);
  changed.cipher.ciphertext = changed.cipher.ciphertext.slice(0, -4) + 'AAAA';
  await assert.rejects(() => decrypt(changed, 'right password'));
});

test('canonical backup digest is key-order independent and detects changes', async () => {
  const a = { b: 2, a: 1 };
  const b = { a: 1, b: 2 };
  const digest = await backupDigest(a);
  assert.equal(digest, await backupDigest(b));
  assert.equal(await verifyBackupDigest(b, digest), true);
  assert.equal(await verifyBackupDigest({ a: 9, b: 2 }, digest), false);
});

test('rejects unsupported canonical values', async () => {
  await assert.rejects(() => backupDigest({ value: undefined }));
  const circular = {}; circular.self = circular;
  await assert.rejects(() => backupDigest(circular));
});
