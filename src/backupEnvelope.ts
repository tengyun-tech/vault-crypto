export interface EncryptedBackupEnvelope {
  format: 'zhijimate-encrypted-backup-v1';
  app: string;
  cipher: 'AES-256-GCM';
  kdf: 'PBKDF2-SHA256';
  iterations: number;
  salt: string;
  iv: string;
  ciphertext: string;
  exportedAt: string;
}

const PBKDF2_ITERATIONS = 210_000;
export const MAX_BACKUP_FILE_BYTES = 64 * 1024 * 1024;

export function assertBackupFileSize(bytes: number): void {
  if (!Number.isSafeInteger(bytes) || bytes <= 0 || bytes > MAX_BACKUP_FILE_BYTES) {
    throw new Error('备份文件为空或超过 64 MiB 大小限制');
  }
}

export function checkBackupTextSize(text: string): void {
  assertBackupFileSize(text.length);
  // For strings from inputs other than File, account for multi-byte characters.
  assertBackupFileSize(new Blob([text]).size);
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = '';
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(binary);
}

function base64ToBytes(b64: string): Uint8Array {
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

async function deriveBackupAesKey(
  passphrase: string,
  salt: Uint8Array,
  iterations: number
): Promise<CryptoKey> {
  if (typeof crypto === 'undefined' || !crypto.subtle) {
    throw new Error('当前环境不支持 Web Crypto AES-256-GCM 加密');
  }
  const enc = new TextEncoder();
  const baseKey = await crypto.subtle.importKey(
    'raw',
    enc.encode(passphrase),
    { name: 'PBKDF2' },
    false,
    ['deriveKey']
  );
  return crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: salt as BufferSource,
      iterations,
      hash: 'SHA-256',
    },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

/**
 * Encrypt full backup JSON string into a `.zhijimate-backup` AES-256-GCM envelope.
 */
export async function encryptFullBackup(
  payloadJson: string,
  passphrase: string
): Promise<string> {
  const trimmed = passphrase.trim();
  if (trimmed.length < 4) {
    throw new Error('请设置至少 4 位加密备份口令');
  }

  // Always produce a file that this application can import.
  if (payloadJson.length > MAX_BACKUP_FILE_BYTES || Math.ceil((new Blob([payloadJson]).size + 16) / 3) * 4 + 512 > MAX_BACKUP_FILE_BYTES) {
    throw new Error('加密备份将超过 64 MiB，无法创建');
  }
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveBackupAesKey(trimmed, salt, PBKDF2_ITERATIONS);

  const plainBytes = new TextEncoder().encode(payloadJson);
  const cipherBuffer = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: iv as BufferSource },
    key,
    plainBytes
  );

  const envelope: EncryptedBackupEnvelope = {
    format: 'zhijimate-encrypted-backup-v1',
    app: '知己 · ZhijiMate',
    cipher: 'AES-256-GCM',
    kdf: 'PBKDF2-SHA256',
    iterations: PBKDF2_ITERATIONS,
    salt: bytesToBase64(salt),
    iv: bytesToBase64(iv),
    ciphertext: bytesToBase64(new Uint8Array(cipherBuffer)),
    exportedAt: new Date().toISOString(),
  };

  const encoded = JSON.stringify(envelope, null, 2);
  checkBackupTextSize(encoded);
  return encoded;
}

export function isEncryptedBackupEnvelope(rawText: string): boolean {
  checkBackupTextSize(rawText);
  try {
    const parsed = JSON.parse(rawText);
    return typeof parsed?.format === 'string' && parsed.format.startsWith('zhijimate-encrypted-backup-');
  } catch {
    return false;
  }
}

/**
 * Decrypt a `.zhijimate-backup` AES-256-GCM envelope back into raw backup JSON string.
 */
export async function decryptFullBackup(
  rawText: string,
  passphrase: string
): Promise<string> {
  checkBackupTextSize(rawText);
  let envelope: EncryptedBackupEnvelope;
  try {
    envelope = JSON.parse(rawText);
  } catch {
    throw new Error('加密备份文件损坏或不是有效的 JSON 封装');
  }
  if (envelope?.format !== 'zhijimate-encrypted-backup-v1') {
    throw new Error('不支持的加密备份版本格式');
  }

  // Version 1 has one KDF profile, so reject unsupported parameters before deriving a key.
  if (envelope.cipher !== 'AES-256-GCM' || envelope.kdf !== 'PBKDF2-SHA256' ||
      envelope.iterations !== PBKDF2_ITERATIONS ||
      typeof envelope.salt !== 'string' || !/^[A-Za-z0-9+/]{22}==$/.test(envelope.salt) ||
      typeof envelope.iv !== 'string' || !/^[A-Za-z0-9+/]{16}$/.test(envelope.iv) ||
      typeof envelope.ciphertext !== 'string' || envelope.ciphertext.length < 24 ||
      envelope.ciphertext.length % 4 !== 0 || /[^A-Za-z0-9+/=]/.test(envelope.ciphertext)) {
    throw new Error('备份加密参数或密文字段无效');
  }
  const firstPad = envelope.ciphertext.indexOf('=');
  if (firstPad >= 0 && !['=', '=='].includes(envelope.ciphertext.slice(firstPad))) throw new Error('备份密文编码无效');
  const salt = base64ToBytes(envelope.salt);
  const iv = base64ToBytes(envelope.iv);
  const cipherBytes = base64ToBytes(envelope.ciphertext);
  if (cipherBytes.byteLength < 16) throw new Error('备份密文长度无效');
  const key = await deriveBackupAesKey(passphrase.trim(), salt, PBKDF2_ITERATIONS);

  try {
    const plainBuffer = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: iv as BufferSource },
      key,
      cipherBytes as BufferSource
    );
    return new TextDecoder().decode(plainBuffer);
  } catch {
    throw new Error('备份解密口令错误，或备份文件已被篡改/损坏');
  }
}
