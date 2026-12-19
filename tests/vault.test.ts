import test from 'node:test';
import assert from 'node:assert/strict';
import {
  extractBase32Secret,
  generateTotp,
  generatePassword,
  encryptFullBackup,
  decryptFullBackup,
} from '../src/index';

test('generates password matching requested length and character sets', () => {
  const pwd = generatePassword({
    length: 20,
    uppercase: true,
    lowercase: true,
    numbers: true,
    symbols: false,
  });
  assert.equal(pwd.length, 20);
  assert.doesNotMatch(pwd, /[!@#$%^&*_+\-=]/);
});

test('extracts Base32 secret from otpauth URI and generates 6-digit TOTP', async () => {
  const secret = extractBase32Secret('otpauth://totp/Tengyun:demo?secret=JBSWY3DPEHPK3PXP&issuer=Tengyun');
  assert.equal(secret, 'JBSWY3DPEHPK3PXP');
  const res = await generateTotp(secret, 1_700_000_000_000);
  assert.match(res.code, /^\d{6}$/);
});

test('encrypts and decrypts backup envelope with passphrase', async () => {
  const payload = JSON.stringify({ vault: 'demo', count: 2 });
  const envelopeJson = await encryptFullBackup(payload, 'StrongPass!123');
  const envelope = JSON.parse(envelopeJson);
  assert.equal(envelope.cipher, 'AES-256-GCM');
  const opened = await decryptFullBackup(envelopeJson, 'StrongPass!123');
  assert.equal(opened, payload);
});
