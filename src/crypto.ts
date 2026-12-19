/**
 * Local Encryption Layer using Web Crypto API (AES-GCM 256-bit + PBKDF2-SHA256)
 *
 * Security design:
 * - Never uses a hardcoded passphrase in source code for new secrets.
 * - Generates a cryptographically random 256-bit per-device vault key, stored in OS Keychain
 *   in Tauri (or browser storage in web preview mode).
 * - Each `encryptSecret` call generates a unique 16-byte random salt and 12-byte random IV.
 * - `hashPin` uses a per-hash random 16-byte salt + PBKDF2-SHA256 (120,000 iterations).
 * - Backward-compatible decryption/verification for legacy `aesgcm:`, `obf:`, and `sha256:` entries.
 */

const LEGACY_SALT_STR = 'zhijimate-e2e-vault-v1-salt';
const LEGACY_KEY_PASSPHRASE = 'zhijimate-local-device-key-2026';
const DEVICE_KEY_STORAGE = 'zhijimate_vault_device_key_v1';
const DEVICE_KEY_KEYCHAIN_ACCOUNT = 'zhijimate_vault_device_key_v1';
const BROWSER_STATE_DB = 'zhijimate_local_db_v2';
const BROWSER_STATE_STORE = 'kv_state';
const BROWSER_STATE_KEY = 'root_state';
const PBKDF2_ITERATIONS = 120_000;

let cachedDeviceKey: string | null = null;

function isTauriInvokeAvailable(): boolean {
  return typeof window !== 'undefined' && typeof (window as any).__TAURI_INTERNALS__?.invoke === 'function';
}

function toBase64(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.byteLength; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function fromBase64(b64: string): Uint8Array {
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function randomBytes(length: number): Uint8Array {
  const arr = new Uint8Array(length);
  if (typeof crypto === 'undefined' || !crypto.getRandomValues) throw new Error('当前环境不支持安全随机数');
  crypto.getRandomValues(arr);
  return arr;
}

function timingSafeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

/**
 * Hydrate the per-device vault key from OS Keychain in Tauri runtime.
 * Should be called on app startup before decrypting secrets.
 */
export async function hydrateDeviceVaultKey(): Promise<void> {
  if (!isTauriInvokeAvailable()) return;
  const invoke = (window as any).__TAURI_INTERNALS__.invoke;
  const fromKeychain = (await invoke('get_keychain_secret', {
    account: DEVICE_KEY_KEYCHAIN_ACCOUNT,
  })) as string | null;
  if (fromKeychain) {
    cachedDeviceKey = fromKeychain;
    localStorage.removeItem(DEVICE_KEY_STORAGE);
    return;
  }
  const fromLocal = localStorage.getItem(DEVICE_KEY_STORAGE);
  if (fromLocal) {
    await invoke('save_keychain_secret', {
      account: DEVICE_KEY_KEYCHAIN_ACCOUNT,
      secret: fromLocal,
    });
    cachedDeviceKey = fromLocal;
    localStorage.removeItem(DEVICE_KEY_STORAGE);
  }
}

let deviceKeyCreation: Promise<string> | undefined;

function getOrCreateDeviceVaultKey(): Promise<string> {
  if (!deviceKeyCreation) deviceKeyCreation = loadOrGenerateDeviceVaultKey().finally(() => { deviceKeyCreation = undefined; });
  return deviceKeyCreation;
}

async function loadOrGenerateDeviceVaultKey(): Promise<string> {
  if (cachedDeviceKey) return cachedDeviceKey;

  if (isTauriInvokeAvailable()) {
    const invoke = (window as any).__TAURI_INTERNALS__.invoke;
    const existing = (await invoke('get_keychain_secret', {
      account: DEVICE_KEY_KEYCHAIN_ACCOUNT,
    })) as string | null;
    if (existing) {
      cachedDeviceKey = existing;
      return existing;
    }
    const stored = localStorage.getItem(DEVICE_KEY_STORAGE);
    if (stored) {
      await invoke('save_keychain_secret', { account: DEVICE_KEY_KEYCHAIN_ACCOUNT, secret: stored });
      cachedDeviceKey = stored;
      localStorage.removeItem(DEVICE_KEY_STORAGE);
      return stored;
    }
    const generated = toBase64(randomBytes(32));
    await invoke('save_keychain_secret', { account: DEVICE_KEY_KEYCHAIN_ACCOUNT, secret: generated });
    cachedDeviceKey = generated;
    return generated;
  }

  const stored = localStorage.getItem(DEVICE_KEY_STORAGE);
  if (stored) {
    cachedDeviceKey = stored;
    return stored;
  }
  if (await hasEncryptedPasswordRecords()) {
    throw new Error('本地加密密码存在但设备密钥已丢失，拒绝创建新密钥以避免数据损坏');
  }
  const generated = toBase64(randomBytes(32));
  localStorage.setItem(DEVICE_KEY_STORAGE, generated);
  cachedDeviceKey = generated;
  return generated;
}

async function hasEncryptedPasswordRecords(): Promise<boolean> {
  const hasEncryptedPasswords = (state: any) =>
    Array.isArray(state?.passwords) && state.passwords.some((item: any) => String(item?.encryptedSecret || '').startsWith('aesgcm2:'));
  for (const key of ['zhijimate_ai_state_v1', 'zhijimate_ai_state_v2_fallback']) {
    const raw = localStorage.getItem(key);
    if (raw && hasEncryptedPasswords(JSON.parse(raw))) return true;
  }
  if (typeof indexedDB === 'undefined') return false;
  const db = await new Promise<IDBDatabase>((resolve, reject) => {
    const request = indexedDB.open(BROWSER_STATE_DB, 1);
    request.onupgradeneeded = () => {
      if (!request.result.objectStoreNames.contains(BROWSER_STATE_STORE)) {
        request.result.createObjectStore(BROWSER_STATE_STORE);
      }
    };
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error || new Error('读取浏览器本地数据库失败'));
  });
  try {
    if (!db.objectStoreNames.contains(BROWSER_STATE_STORE)) return false;
    const state = await new Promise<unknown>((resolve, reject) => {
      const request = db.transaction(BROWSER_STATE_STORE, 'readonly').objectStore(BROWSER_STATE_STORE).get(BROWSER_STATE_KEY);
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error || new Error('检查本地加密密码失败'));
    });
    return hasEncryptedPasswords(state);
  } finally {
    db.close();
  }
}

async function getExistingDeviceVaultKey(): Promise<string | null> {
  if (cachedDeviceKey) return cachedDeviceKey;
  if (isTauriInvokeAvailable()) {
    const invoke = (window as any).__TAURI_INTERNALS__.invoke;
    const existing = (await invoke('get_keychain_secret', {
      account: DEVICE_KEY_KEYCHAIN_ACCOUNT,
    })) as string | null;
    if (existing) {
      cachedDeviceKey = existing;
      return existing;
    }
    const legacy = localStorage.getItem(DEVICE_KEY_STORAGE);
    if (!legacy) return null;
    await invoke('save_keychain_secret', { account: DEVICE_KEY_KEYCHAIN_ACCOUNT, secret: legacy });
    cachedDeviceKey = legacy;
    localStorage.removeItem(DEVICE_KEY_STORAGE);
    return legacy;
  }
  const stored = localStorage.getItem(DEVICE_KEY_STORAGE);
  if (stored) cachedDeviceKey = stored;
  return stored;
}

async function deriveAesGcmKey(passphrase: string, salt: Uint8Array, iterations = PBKDF2_ITERATIONS): Promise<CryptoKey> {
  const enc = new TextEncoder();
  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    enc.encode(passphrase),
    { name: 'PBKDF2' },
    false,
    ['deriveKey']
  );
  return crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: salt.buffer as ArrayBuffer,
      iterations,
      hash: 'SHA-256',
    },
    keyMaterial,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

export async function encryptSecret(plainText: string): Promise<string> {
  if (typeof crypto === 'undefined' || !crypto.subtle) throw new Error('当前环境不支持安全加密，无法保存密码');
  const deviceKey = await getOrCreateDeviceVaultKey();
  const salt = randomBytes(16);
  const iv = randomBytes(12);
  const key = await deriveAesGcmKey(deviceKey, salt, PBKDF2_ITERATIONS);
  const cipherBuffer = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: iv.buffer as ArrayBuffer },
    key,
    new TextEncoder().encode(plainText)
  );
  return `aesgcm2:${toBase64(salt)}:${toBase64(iv)}:${toBase64(new Uint8Array(cipherBuffer))}`;
}

export function parseDeviceSecret(encrypted: string) {
  const [prefix, saltB64, ivB64, cipherB64, extra] = encrypted.split(':');
  if (prefix !== 'aesgcm2' || !saltB64 || !ivB64 || !cipherB64 || extra !== undefined) throw new Error('[解密失败]');
  const salt = fromBase64(saltB64);
  const iv = fromBase64(ivB64);
  const cipherBytes = fromBase64(cipherB64);
  if (salt.length !== 16 || iv.length !== 12 || cipherBytes.length < 16) throw new Error('[解密失败]');
  return { salt, iv, cipherBytes };
}

export async function decryptSecretStrict(encrypted: string): Promise<string> {
  if (!encrypted) return '';

  if (encrypted.startsWith('aesgcm2:')) {
    if (typeof crypto !== 'undefined' && crypto.subtle) {
      const deviceKey = await getExistingDeviceVaultKey();
      if (!deviceKey) throw new Error('[本地设备密钥缺失，无法解密]');
      try {
        const { salt, iv, cipherBytes } = parseDeviceSecret(encrypted);
        const key = await deriveAesGcmKey(deviceKey, salt, PBKDF2_ITERATIONS);
        const plainBuffer = await crypto.subtle.decrypt(
          { name: 'AES-GCM', iv: iv.buffer as ArrayBuffer },
          key,
          cipherBytes.buffer as ArrayBuffer
        );
        return new TextDecoder().decode(plainBuffer);
      } catch {
        throw new Error('[解密失败]');
      }
    }
    throw new Error('[当前环境不支持 AES-GCM 解密]');
  }

  // Legacy v1 format (fixed salt & passphrase) — preserved for seamless migration
  if (encrypted.startsWith('aesgcm:')) {
    if (typeof crypto !== 'undefined' && crypto.subtle) {
      try {
        const combined = fromBase64(encrypted.slice(7));
        const iv = combined.slice(0, 12);
        const cipherBytes = combined.slice(12);
        const key = await deriveAesGcmKey(
          LEGACY_KEY_PASSPHRASE,
          new TextEncoder().encode(LEGACY_SALT_STR),
          100_000
        );
        const plainBuffer = await crypto.subtle.decrypt(
          { name: 'AES-GCM', iv: iv.buffer as ArrayBuffer },
          key,
          cipherBytes.buffer as ArrayBuffer
        );
        return new TextDecoder().decode(plainBuffer);
      } catch {
        throw new Error('[解密失败]');
      }
    }
    throw new Error('[当前环境不支持 AES-GCM 解密]');
  }

  if (encrypted.startsWith('obf:')) {
    try {
      const xored = fromBase64(encrypted.slice(4));
      const utf8 = xored.map((b, i) => b ^ (0x5a + (i % 17)));
      return new TextDecoder().decode(utf8);
    } catch {
      throw new Error('[解密失败]');
    }
  }

  // Plain fallback for legacy/demo
  return encrypted;
}

/** User-visible read. Export, recovery and synchronization must use decryptSecretStrict. */
export async function decryptSecret(encrypted: string): Promise<string> {
  try {
    return await decryptSecretStrict(encrypted);
  } catch (error) {
    return error instanceof Error ? error.message : '[解密失败]';
  }
}

async function derivePinPbkdf2(pin: string, salt: Uint8Array, iterations: number): Promise<string> {
  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(pin),
    { name: 'PBKDF2' },
    false,
    ['deriveBits']
  );
  const bits = await crypto.subtle.deriveBits(
    {
      name: 'PBKDF2',
      salt: salt.buffer as ArrayBuffer,
      iterations,
      hash: 'SHA-256',
    },
    keyMaterial,
    256
  );
  return toBase64(new Uint8Array(bits));
}

export async function hashPin(pin: string): Promise<string> {
  if (typeof crypto === 'undefined' || !crypto.subtle) throw new Error('当前环境不支持安全主密码校验');
  const salt = randomBytes(16);
  const hashB64 = await derivePinPbkdf2(pin, salt, PBKDF2_ITERATIONS);
  return `pbkdf2:${PBKDF2_ITERATIONS}:${toBase64(salt)}:${hashB64}`;
}

export async function verifyPin(inputPin: string, storedHash: string): Promise<boolean> {
  if (storedHash.startsWith('pbkdf2:')) {
    if (storedHash.length > 100) return false;
    if (typeof crypto === 'undefined' || !crypto.subtle) return false;
    try {
      const fields = storedHash.split(':');
      const [, iterStr, saltB64, expectedB64] = fields;
      if (
        fields.length !== 4 || iterStr !== String(PBKDF2_ITERATIONS) ||
        !/^[A-Za-z0-9+/]{22}==$/.test(saltB64) ||
        !/^[A-Za-z0-9+/]{43}=$/.test(expectedB64)
      ) return false;
      const iterations = PBKDF2_ITERATIONS;
      const actualB64 = await derivePinPbkdf2(inputPin, fromBase64(saltB64), iterations);
      return timingSafeEqual(actualB64, expectedB64);
    } catch {
      return false;
    }
  }
  if (storedHash.startsWith('sha256:')) {
    if (typeof crypto === 'undefined' || !crypto.subtle) return false;
    const data = new TextEncoder().encode(`zhijimate-pin:${inputPin}`);
    const hashBuffer = await crypto.subtle.digest('SHA-256', data);
    const legacy = `sha256:${toBase64(new Uint8Array(hashBuffer))}`;
    return timingSafeEqual(legacy, storedHash);
  }
  if (storedHash.startsWith('plain:')) {
    return timingSafeEqual(`plain:${btoa(inputPin)}`, storedHash);
  }
  return timingSafeEqual(inputPin, storedHash);
}
