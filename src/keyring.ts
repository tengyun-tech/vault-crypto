/**
 * Local-Only Keyring & Zero-Server-Key Cryptography Layer
 *
 * Security Guarantees:
 * 1. User workspace keys (PersonalVaultKey / TeamVaultKey) are generated and stored ONLY locally.
 * 2. They are NEVER uploaded to PostgreSQL.
 * 3. Record-level AES-256-GCM encryption binds AAD (workspaceId:recordId:recordType).
 * 4. Offline USB / QR / Hotspot password transfer bundles use one-time passphrase PBKDF2 + AES-256-GCM
 *    with SHA-256 fingerprint verification.
 */

const KEYRING_STORAGE_KEY = 'zhijimate_local_keyring_v2';
const KEYRING_KEYCHAIN_ACCOUNT = 'zhijimate_workspace_keyring_v2';
const USER_IDENTITY_STORAGE_KEY = 'zhijimate_user_identity_key_v1';
const USER_IDENTITY_KEYCHAIN_ACCOUNT = 'zhijimate_user_identity_key_v1';

// In-memory cache so Tauri runtime never has to leave raw AES-256 keys in localStorage.
let memoryKeyringCache: Record<string, LocalWorkspaceKey> | null = null;
let memoryIdentityKeyCache: Record<string, UserIdentityKeyPair> | null = null;

function isTauriRuntime(): boolean {
  return typeof window !== 'undefined' && typeof (window as any).__TAURI_INTERNALS__?.invoke === 'function';
}

export interface LocalWorkspaceKey {
  workspaceId: string;
  keyVersion: number;
  /** Raw 32-byte AES-256 key encoded in Base64 (persisted strictly locally; OS Keychain in Tauri) */
  rawKeyB64: string;
  /** Previous key versions kept locally for decrypting historical records during rotation window */
  previousKeys?: Record<number, string>;
  /** Retired during a cloud rotation, pending a successful agenda scan by this account. */
  pendingTitleKeys?: Record<number, { scope: string; key: string }>;
  /** The normal sync cursor and agenda advance independently. */
  pendingRecordKeys?: Record<number, { scope: string; key: string }>;
  /** This device is still awaiting the atomic member-removal acknowledgement. */
  rotationPending?: boolean;
  /** Stored with the staged key in one local write, before sending the removal. */
  pendingRemoval?: {
    scope: string;
    operationId: string;
    memberId: string;
    previous: LocalWorkspaceKey;
  };
  fingerprint: string;
  createdAt: number;
}

export interface UserIdentityKeyPair {
  userId: string;
  publicKeyJwk: JsonWebKey;
  privateKeyJwk: JsonWebKey;
  createdAt: number;
}

export interface WorkspaceKeyEnvelope {
  format: 'zhijimate-ws-key-envelope-v1';
  ephemeralPublicKeyJwk: JsonWebKey;
  iv: string;
  ciphertext: string;
}

export interface EncryptedRecordEnvelope {
  iv: string;
  ciphertext: string;
  keyVersion: number;
}

export interface ProximityTransferBundle {
  format: 'zhijimate-proximity-bundle-v1';
  kind: 'passwords' | 'workspace-key';
  workspaceId: string;
  workspaceName: string;
  createdAt: number;
  expiresAt: number;
  salt: string;
  iv: string;
  ciphertext: string;
  fingerprint: string;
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

export function randomBytes(length: number): Uint8Array {
  const arr = new Uint8Array(length);
  crypto.getRandomValues(arr);
  return arr;
}

function requireSubtleCrypto(): SubtleCrypto {
  if (!globalThis.crypto?.subtle) throw new Error('当前环境不支持 Web Crypto 安全加密，请使用桌面应用或 HTTPS 页面');
  return globalThis.crypto.subtle;
}

export async function sha256Hex(data: Uint8Array | string): Promise<string> {
  const bytes = typeof data === 'string' ? new TextEncoder().encode(data) : data;
  const buf = await requireSubtleCrypto().digest('SHA-256', bytes as BufferSource);
  return Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, '0')).join('');
}

export async function computeKeyFingerprint(rawKeyB64: string): Promise<string> {
  const hex = await sha256Hex(rawKeyB64);
  return hex.slice(0, 12).toUpperCase().match(/.{1,4}/g)?.join('-') ?? hex.slice(0, 12);
}

function loadKeyringMap(): Record<string, LocalWorkspaceKey> {
  if (isTauriRuntime()) {
    if (memoryKeyringCache) return memoryKeyringCache;
    throw new Error('本地密钥环尚未从系统钥匙串加载');
  }
  const raw = localStorage.getItem(KEYRING_STORAGE_KEY);
  const parsed = raw ? JSON.parse(raw) : {};
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error('本地工作空间密钥数据无效');
  memoryKeyringCache = parsed;
  return parsed;
}

async function saveKeyringMap(map: Record<string, LocalWorkspaceKey>): Promise<void> {
  // In Tauri 2 native runtime, persist workspace keys strictly in OS Keychain (macOS Keychain / Windows Credential Manager)
  // and remove any legacy copy from localStorage.
  if (isTauriRuntime()) {
    const invoke = (window as any).__TAURI_INTERNALS__.invoke;
    await invoke('save_keychain_secret', {
      account: KEYRING_KEYCHAIN_ACCOUNT,
      secret: JSON.stringify(map),
    });
    localStorage.removeItem(KEYRING_STORAGE_KEY);
    memoryKeyringCache = map;
    return;
  }
  localStorage.setItem(KEYRING_STORAGE_KEY, JSON.stringify(map));
  memoryKeyringCache = map;
}

export async function hydrateKeyringFromNativeKeychain(): Promise<void> {
  if (!isTauriRuntime()) return;
  const invoke = (window as any).__TAURI_INTERNALS__.invoke;
  const raw = (await invoke('get_keychain_secret', {
    account: KEYRING_KEYCHAIN_ACCOUNT,
  })) as string | null;
  if (raw) {
    memoryKeyringCache = JSON.parse(raw);
    localStorage.removeItem(KEYRING_STORAGE_KEY);
  } else {
    const legacy = localStorage.getItem(KEYRING_STORAGE_KEY);
    if (legacy) {
      const parsed = JSON.parse(legacy) as Record<string, LocalWorkspaceKey>;
      await invoke('save_keychain_secret', { account: KEYRING_KEYCHAIN_ACCOUNT, secret: legacy });
      memoryKeyringCache = parsed;
      localStorage.removeItem(KEYRING_STORAGE_KEY);
    } else {
      memoryKeyringCache = {};
    }
  }

  const rawId = (await invoke('get_keychain_secret', {
    account: USER_IDENTITY_KEYCHAIN_ACCOUNT,
  })) as string | null;
  if (rawId) {
    memoryIdentityKeyCache = JSON.parse(rawId);
    localStorage.removeItem(USER_IDENTITY_STORAGE_KEY);
  } else {
    const legacyIdentity = localStorage.getItem(USER_IDENTITY_STORAGE_KEY);
    if (legacyIdentity) {
      const parsed = JSON.parse(legacyIdentity) as Record<string, UserIdentityKeyPair>;
      await invoke('save_keychain_secret', { account: USER_IDENTITY_KEYCHAIN_ACCOUNT, secret: legacyIdentity });
      memoryIdentityKeyCache = parsed;
      localStorage.removeItem(USER_IDENTITY_STORAGE_KEY);
    } else {
      memoryIdentityKeyCache = {};
    }
  }
}

// A map is stored as one value. Serialize the entire read/modify/write operation,
// including fingerprint generation and native IPC. Browser Web Locks also protect other tabs.
let keyringWrites: Promise<void> = Promise.resolve();
function withKeyringWrite<T>(action: () => Promise<T>): Promise<T> {
  const run = keyringWrites.then(() =>
    !isTauriRuntime() && globalThis.navigator?.locks
      ? navigator.locks.request(KEYRING_STORAGE_KEY, action)
      : action()
  );
  keyringWrites = run.then(() => undefined, () => undefined);
  return run;
}

export function findWorkspaceKey(workspaceId: string): LocalWorkspaceKey | null {
  const map = loadKeyringMap();
  return Object.prototype.hasOwnProperty.call(map, workspaceId) ? map[workspaceId] : null;
}

export function pendingWorkspaceRemovals(scope: string) {
  return Object.values(loadKeyringMap()).filter(key =>
    scope && key.rotationPending && key.pendingRemoval?.scope === scope);
}

function confirmedKey(key: LocalWorkspaceKey) {
  if (key.rotationPending) {
    throw new Error(key.pendingRemoval
      ? '团队密钥轮换尚未确认，请使用原账号同步后重试'
      : '团队密钥轮换尚未确认，请重新导入已确认的团队密钥');
  }
  return key;
}

export function requireWorkspaceKey(workspaceId: string): LocalWorkspaceKey {
  const key = findWorkspaceKey(workspaceId);
  if (!key) throw new Error('当前设备缺少空间密钥，请先从已有设备导入');
  return confirmedKey(key);
}

const pendingCreates = new Map<string, Promise<LocalWorkspaceKey>>();

export function getOrCreateWorkspaceKey(workspaceId: string): Promise<LocalWorkspaceKey> {
  const pending = pendingCreates.get(workspaceId);
  if (pending) return pending;
  const created = withKeyringWrite(async () => {
    const map = { ...loadKeyringMap() };
    if (Object.prototype.hasOwnProperty.call(map, workspaceId)) return confirmedKey(map[workspaceId]);

    const rawKeyB64 = toBase64(randomBytes(32));
    const fingerprint = await computeKeyFingerprint(rawKeyB64);
    const entry: LocalWorkspaceKey = {
      workspaceId,
      keyVersion: 1,
      rawKeyB64,
      fingerprint,
      createdAt: Date.now(),
    };
    map[workspaceId] = entry;
    await saveKeyringMap(map);
    return entry;
  });
  pendingCreates.set(workspaceId, created);
  const settled = () => {
    if (pendingCreates.get(workspaceId) === created) pendingCreates.delete(workspaceId);
  };
  void created.then(settled, settled);
  return created;
}

const MAX_PREVIOUS_KEY_VERSIONS = 3;

function prunePreviousKeys(
  previousKeys: Record<number, string>,
  maxKeep = MAX_PREVIOUS_KEY_VERSIONS
): Record<number, string> {
  const versions = Object.keys(previousKeys)
    .map(Number)
    .filter((v) => Number.isFinite(v) && v > 0)
    .sort((a, b) => b - a)
    .slice(0, maxKeep);
  const pruned: Record<number, string> = {};
  for (const v of versions) {
    pruned[v] = previousKeys[v];
  }
  return pruned;
}

// The meeting agenda is separate from the normal sync cursor. Do not discard
// the last usable key during an offline import or a failed title migration.
function keyHistory(prev: LocalWorkspaceKey | undefined, keyVersion: number, scope?: string, trackRecords = false) {
  const candidates = { ...prev?.previousKeys };
  if (prev && prev.keyVersion !== keyVersion) candidates[prev.keyVersion] = prev.rawKeyB64;
  delete candidates[keyVersion];
  const previousKeys = prunePreviousKeys(candidates);
  const pending = { ...prev?.pendingTitleKeys };
  const records = { ...prev?.pendingRecordKeys };
  delete pending[keyVersion];
  delete records[keyVersion];
  if (scope) for (const v of Object.keys(candidates).map(Number)) {
    if (previousKeys[v]) continue;
    pending[v] = { scope, key: candidates[v] };
    if (trackRecords) records[v] = pending[v];
  }
  return {
    previousKeys,
    ...(Object.keys(pending).length && { pendingTitleKeys: pending }),
    ...(Object.keys(records).length && { pendingRecordKeys: records }),
  };
}

type MigrationField = 'pendingTitleKeys' | 'pendingRecordKeys';

// Snapshot before fetching encrypted data. Never let an older response retire keys
// added in another tab, by an import, or by a different signed-in account.
function pendingMigrations(scope: string, field: MigrationField) {
  const pending = new Map<string, { version: number; fingerprint: string; retire: Set<number> }>();
  if (!scope) return pending;
  let keys: Record<string, LocalWorkspaceKey>;
  try { keys = loadKeyringMap(); }
  catch { return pending; } // The agenda remains usable while the local keyring is unavailable.
  for (const key of Object.values(keys)) {
    if (key.rotationPending || !key[field]) continue;
    const retire = new Set(Object.entries(key[field])
      .filter(([, item]) => item.scope === scope).map(([v]) => Number(v)));
    if (retire.size) pending.set(key.workspaceId, { version: key.keyVersion, fingerprint: key.fingerprint, retire });
  }
  return pending;
}

type Migrations = ReturnType<typeof pendingMigrations>;
export const pendingTitleMigrations = (scope: string) => pendingMigrations(scope, 'pendingTitleKeys');
export const pendingRecordMigrations = (scope: string) => pendingMigrations(scope, 'pendingRecordKeys');
export const completeTitleMigrations = (scope: string, completed: Migrations) =>
  completeMigrations(scope, completed, 'pendingTitleKeys');
export const completeRecordMigrations = (scope: string, completed: Migrations) =>
  completeMigrations(scope, completed, 'pendingRecordKeys');

async function completeMigrations(scope: string, completed: Migrations, field: MigrationField) {
  if (!scope || !completed.size) return;
  await withKeyringWrite(async () => {
    const map = { ...loadKeyringMap() };
    let changed = false;
    for (const [id, seen] of completed) {
      const key = map[id];
      if (!key?.[field] || key.rotationPending || key.keyVersion !== seen.version ||
          key.fingerprint !== seen.fingerprint) continue;
      const pending = { ...key[field] };
      for (const v of seen.retire) {
        if (pending[v]?.scope !== scope) continue;
        delete pending[v];
        changed = true;
      }
      map[id] = { ...key, [field]: Object.keys(pending).length ? pending : undefined };
    }
    if (changed) await saveKeyringMap(map);
  });
}

export async function finishWorkspaceRotation(previous: LocalWorkspaceKey, staged: LocalWorkspaceKey, confirmedVersion?: number) {
  await withKeyringWrite(async () => {
    const map = { ...loadKeyringMap() };
    const current = map[previous.workspaceId];
    if (confirmedVersion !== undefined && confirmedVersion !== staged.keyVersion) throw new Error('密钥轮换版本不匹配');
    // Another window may already have reconciled this exact receipt.
    const settled = confirmedVersion ? staged : previous;
    if (current && !current.rotationPending && current.keyVersion === settled.keyVersion && current.rawKeyB64 === settled.rawKeyB64) return;
    if (!current?.rotationPending || current.keyVersion !== staged.keyVersion || current.rawKeyB64 !== staged.rawKeyB64 ||
        current.pendingRemoval?.operationId !== staged.pendingRemoval?.operationId) {
      throw new Error('当前设备的团队密钥已变更，请重新同步');
    }
    map[previous.workspaceId] = confirmedVersion
      ? { ...current, rotationPending: undefined, pendingRemoval: undefined }
      : previous;
    await saveKeyringMap(map);
  });
}

export async function rotateWorkspaceKey(workspaceId: string, scope?: string, expected?: LocalWorkspaceKey, memberId?: string): Promise<LocalWorkspaceKey> {
  pendingCreates.delete(workspaceId);
  return withKeyringWrite(async () => {
    const map = { ...loadKeyringMap() };
    const prev = map[workspaceId];
    if (!prev) throw new Error('当前设备缺少空间密钥，请先从已有设备导入');
    confirmedKey(prev);
    if (memberId && (!expected || !scope)) throw new Error('请先登录原同步账号');
    if (expected && (prev.keyVersion !== expected.keyVersion || prev.rawKeyB64 !== expected.rawKeyB64)) {
      throw new Error('团队密钥已变更，请重新同步');
    }
    const prevVersion = prev.keyVersion;
    const rawKeyB64 = toBase64(randomBytes(32));
    const fingerprint = await computeKeyFingerprint(rawKeyB64);
    const entry: LocalWorkspaceKey = {
      workspaceId,
      keyVersion: prevVersion + 1,
      rawKeyB64,
      ...keyHistory(prev, prevVersion + 1, scope, !!memberId),
      ...(expected && { rotationPending: true }),
      ...(memberId && scope && { pendingRemoval: { operationId: crypto.randomUUID(), scope, memberId, previous: prev } }),
      fingerprint,
      createdAt: Date.now(),
    };
    map[workspaceId] = entry;
    await saveKeyringMap(map);
    return entry;
  });
}

export async function importWorkspaceKey(
  workspaceId: string,
  rawKeyB64: string,
  keyVersion: number,
  scope?: string
): Promise<LocalWorkspaceKey> {
  pendingCreates.delete(workspaceId);
  return withKeyringWrite(async () => {
    const map = { ...loadKeyringMap() };
    const prev = map[workspaceId];
    if (prev?.pendingRemoval) confirmedKey(prev);
    const fingerprint = await computeKeyFingerprint(rawKeyB64);
    const entry: LocalWorkspaceKey = {
      workspaceId,
      keyVersion,
      rawKeyB64,
      ...keyHistory(prev, keyVersion, scope),
      fingerprint,
      createdAt: Date.now(),
    };
    map[workspaceId] = entry;
    await saveKeyringMap(map);
    return entry;
  });
}

/** The historical and current default IDs are shared by all accounts on a device.
 * Clear both in one keyring write when the user explicitly discards the local profile. */
export function forgetDefaultWorkspaceKeys(): Promise<void> {
  const ids = ['ws_personal', 'ws-personal'];
  for (const id of ids) pendingCreates.delete(id);
  return withKeyringWrite(async () => {
    const map = { ...loadKeyringMap() };
    if (!ids.some(id => Object.prototype.hasOwnProperty.call(map, id))) return;
    for (const id of ids) delete map[id];
    await saveKeyringMap(map);
  });
}

/** Remove a deleted workspace's keys from the local keyring so entries do not accumulate over time. */
export async function removeWorkspaceKey(workspaceId: string): Promise<void> {
  pendingCreates.delete(workspaceId);
  return withKeyringWrite(async () => {
    const map = { ...loadKeyringMap() };
    if (!(workspaceId in map)) return;
    delete map[workspaceId];
    await saveKeyringMap(map);
  });
}

async function importAesKey(rawKeyB64: string): Promise<CryptoKey> {
  const raw = fromBase64(rawKeyB64);
  return crypto.subtle.importKey('raw', raw.buffer as ArrayBuffer, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
}

/**
 * Encrypt a business record (task / note / message) with AES-256-GCM + AAD for blind cloud sync.
 */
export async function encryptRecordForSync(
  workspaceId: string,
  recordId: string,
  recordType: 'task' | 'note' | 'message' | 'topic' | 'password' | 'meeting',
  payload: unknown,
  options: { allowCreate: boolean } = { allowCreate: false }
): Promise<EncryptedRecordEnvelope> {
  if (typeof crypto === 'undefined' || !crypto.subtle) throw new Error('当前环境不支持安全加密，无法同步记录');
  const wsKey = options.allowCreate ? await getOrCreateWorkspaceKey(workspaceId) : requireWorkspaceKey(workspaceId);
  const plaintext = new TextEncoder().encode(JSON.stringify(payload));
  const iv = randomBytes(12);
  const aad = new TextEncoder().encode(`${workspaceId}:${recordId}:${recordType}`);

  const aesKey = await importAesKey(wsKey.rawKeyB64);
  const cipherBuf = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: iv.buffer as ArrayBuffer, additionalData: aad.buffer as ArrayBuffer },
    aesKey,
    plaintext.buffer as ArrayBuffer
  );
  return {
    iv: toBase64(iv),
    ciphertext: toBase64(new Uint8Array(cipherBuf)),
    keyVersion: wsKey.keyVersion,
  };
}

export async function decryptRecordFromSync<T = unknown>(
  workspaceId: string,
  recordId: string,
  recordType: 'task' | 'note' | 'message' | 'topic' | 'password' | 'meeting',
  envelope: EncryptedRecordEnvelope,
  scope?: string
): Promise<T | null> {
  const map = loadKeyringMap();
  // The candidate version belongs to no confirmed writer yet. Use the
  // complete previous history until the operation receipt has been verified.
  const wsKey = map[workspaceId]?.pendingRemoval?.previous ?? map[workspaceId];
  if (!wsKey) return null;

  const history = recordType === 'meeting' ? wsKey.pendingTitleKeys : wsKey.pendingRecordKeys;
  const pending = scope && history?.[envelope.keyVersion];
  const keyB64 =
    envelope.keyVersion === wsKey.keyVersion
      ? wsKey.rawKeyB64
      : wsKey.previousKeys?.[envelope.keyVersion] ??
      (pending && pending.scope === scope ? pending.key : wsKey.rawKeyB64);

  const iv = fromBase64(envelope.iv);
  const cipherBytes = fromBase64(envelope.ciphertext);
  const aad = new TextEncoder().encode(`${workspaceId}:${recordId}:${recordType}`);

  if (typeof crypto !== 'undefined' && crypto.subtle) {
    try {
      const aesKey = await importAesKey(keyB64);
      const plainBuf = await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: iv.buffer as ArrayBuffer, additionalData: aad.buffer as ArrayBuffer },
        aesKey,
        cipherBytes.buffer as ArrayBuffer
      );
      return JSON.parse(new TextDecoder().decode(plainBuf)) as T;
    } catch {
      return null;
    }
  }

  return null;
}

async function derivePassphraseKey(passphrase: string, salt: Uint8Array): Promise<CryptoKey> {
  const enc = new TextEncoder();
  const material = await crypto.subtle.importKey(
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
      iterations: 120000,
      hash: 'SHA-256',
    },
    material,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

/**
 * Create an encrypted offline/proximity transfer bundle (for USB file, Hotspot P2P, BLE, or QR).
 * Protected by a one-time 6-digit PIN or custom passphrase with 10-minute expiration.
 */
export async function createProximityBundle(
  kind: 'passwords' | 'workspace-key',
  workspaceId: string,
  workspaceName: string,
  payload: unknown,
  oneTimePassphrase: string
): Promise<ProximityTransferBundle> {
  const subtle = requireSubtleCrypto();
  if (oneTimePassphrase.trim().length < 4) throw new Error('配对口令至少需要 4 位');
  const salt = randomBytes(16);
  const iv = randomBytes(12);
  const key = await derivePassphraseKey(oneTimePassphrase, salt);
  const plainBytes = new TextEncoder().encode(JSON.stringify(payload));
  const buf = await subtle.encrypt({ name: 'AES-GCM', iv: iv as BufferSource }, key, plainBytes);
  const ciphertextB64 = toBase64(new Uint8Array(buf));

  const fingerprint = (await sha256Hex(ciphertextB64)).slice(0, 8).toUpperCase();
  const now = Date.now();
  return {
    format: 'zhijimate-proximity-bundle-v1',
    kind,
    workspaceId,
    workspaceName,
    createdAt: now,
    expiresAt: now + 10 * 60 * 1000, // 10 minutes
    salt: toBase64(salt),
    iv: toBase64(iv),
    ciphertext: ciphertextB64,
    fingerprint,
  };
}

export async function decryptProximityBundle<T = unknown>(
  bundle: ProximityTransferBundle,
  oneTimePassphrase: string
): Promise<T> {
  const subtle = requireSubtleCrypto();
  if (bundle?.format !== 'zhijimate-proximity-bundle-v1') {
    throw new Error('无效的离线交换包格式');
  }
  if (!Number.isSafeInteger(bundle.expiresAt) || Date.now() > bundle.expiresAt) {
    throw new Error('该交换包已超过 10 分钟有效期，请重新生成');
  }

  const expectedFp = (await sha256Hex(bundle.ciphertext)).slice(0, 8).toUpperCase();
  if (expectedFp !== bundle.fingerprint) {
    throw new Error('指纹校验失败，文件可能已被篡改');
  }

  const salt = fromBase64(bundle.salt);
  const iv = fromBase64(bundle.iv);
  const cipherBytes = fromBase64(bundle.ciphertext);

  try {
    const key = await derivePassphraseKey(oneTimePassphrase, salt);
    const plainBuf = await subtle.decrypt(
      { name: 'AES-GCM', iv: iv as BufferSource }, key, cipherBytes as BufferSource
    );
    return JSON.parse(new TextDecoder().decode(plainBuf)) as T;
  } catch {
    throw new Error('一次性配对口令错误或加密数据损坏');
  }
}

/**
 * Ephemeral ECDH (P-256) key exchange helpers for online zero-storage key relay.
 * Server only relays public keys and encrypted VaultKey in RAM, never stores anything.
 */
export async function generateEphemeralKeyPair(): Promise<{
  publicKeyJwk: JsonWebKey;
  privateKey: CryptoKey;
}> {
  const pair = await crypto.subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' },
    true,
    ['deriveBits']
  );
  const publicKeyJwk = await crypto.subtle.exportKey('jwk', pair.publicKey);
  return { publicKeyJwk, privateKey: pair.privateKey };
}

export async function deriveEphemeralSharedSession(
  myPrivateKey: CryptoKey,
  peerPublicKeyJwk: JsonWebKey
): Promise<{ aesKey: CryptoKey; sasCode: string }> {
  const peerPub = await crypto.subtle.importKey(
    'jwk',
    peerPublicKeyJwk,
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    []
  );
  const sharedBits = await crypto.subtle.deriveBits(
    { name: 'ECDH', public: peerPub },
    myPrivateKey,
    256
  );
  const sharedBytes = new Uint8Array(sharedBits);
  const hashHex = await sha256Hex(sharedBytes);
  // 6-digit Short Authentication String (SAS) for mutual human verification
  const sasNum = parseInt(hashHex.slice(0, 8), 16) % 1000000;
  const sasCode = String(sasNum).padStart(6, '0');

  const aesKey = await crypto.subtle.importKey(
    'raw',
    sharedBits,
    { name: 'AES-GCM' },
    false,
    ['encrypt', 'decrypt']
  );
  return { aesKey, sasCode };
}

export async function encryptWithEphemeralKey(
  aesKey: CryptoKey,
  payload: unknown
): Promise<{ iv: string; ciphertext: string }> {
  const iv = randomBytes(12);
  const plain = new TextEncoder().encode(JSON.stringify(payload));
  const buf = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: iv.buffer as ArrayBuffer },
    aesKey,
    plain.buffer as ArrayBuffer
  );
  return { iv: toBase64(iv), ciphertext: toBase64(new Uint8Array(buf)) };
}

export async function decryptWithEphemeralKey<T = unknown>(
  aesKey: CryptoKey,
  ivB64: string,
  ciphertextB64: string
): Promise<T> {
  const iv = fromBase64(ivB64);
  const cipher = fromBase64(ciphertextB64);
  const plainBuf = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: iv.buffer as ArrayBuffer },
    aesKey,
    cipher.buffer as ArrayBuffer
  );
  return JSON.parse(new TextDecoder().decode(plainBuf)) as T;
}

export function generateSixDigitPin(): string {
  const arr = new Uint32Array(1);
  crypto.getRandomValues(arr);
  return String(arr[0] % 1000000).padStart(6, '0');
}

function loadIdentityKeyMap(): Record<string, UserIdentityKeyPair> {
  if (memoryIdentityKeyCache) return memoryIdentityKeyCache;
  if (isTauriRuntime()) throw new Error('本地身份密钥尚未从系统钥匙串加载');
  const raw = localStorage.getItem(USER_IDENTITY_STORAGE_KEY);
  const parsed = raw ? JSON.parse(raw) : {};
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error('本地身份密钥数据无效');
  memoryIdentityKeyCache = parsed;
  return parsed;
}

async function saveIdentityKeyMap(map: Record<string, UserIdentityKeyPair>): Promise<void> {
  if (isTauriRuntime()) {
    const invoke = (window as any).__TAURI_INTERNALS__.invoke;
    await invoke('save_keychain_secret', {
      account: USER_IDENTITY_KEYCHAIN_ACCOUNT,
      secret: JSON.stringify(map),
    });
    localStorage.removeItem(USER_IDENTITY_STORAGE_KEY);
    memoryIdentityKeyCache = map;
    return;
  }
  localStorage.setItem(USER_IDENTITY_STORAGE_KEY, JSON.stringify(map));
  memoryIdentityKeyCache = map;
}

/**
 * Get or generate a persistent ECDH P-256 identity keypair for a userId.
 * Public key is uploaded to the server so inviters can seal workspace keys end-to-end;
 * private key stays strictly on the device.
 */
export async function getOrCreateUserIdentityKey(userId: string): Promise<UserIdentityKeyPair> {
  const map = { ...loadIdentityKeyMap() };
  if (map[userId]?.publicKeyJwk && map[userId]?.privateKeyJwk) {
    return map[userId];
  }

  const pair = await crypto.subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' },
    true,
    ['deriveBits']
  );
  const publicKeyJwk = await crypto.subtle.exportKey('jwk', pair.publicKey);
  const privateKeyJwk = await crypto.subtle.exportKey('jwk', pair.privateKey);
  const entry: UserIdentityKeyPair = {
    userId,
    publicKeyJwk,
    privateKeyJwk,
    createdAt: Date.now(),
  };
  map[userId] = entry;
  await saveIdentityKeyMap(map);
  return entry;
}

/**
 * End-to-end seal a workspace symmetric key for an invitee using their ECDH P-256 public key.
 */
export async function sealWorkspaceKeyForRecipient(
  recipientPublicKeyJwk: JsonWebKey,
  wsKey: LocalWorkspaceKey
): Promise<string> {
  confirmedKey(wsKey);
  const ephemeral = await generateEphemeralKeyPair();
  const { aesKey } = await deriveEphemeralSharedSession(ephemeral.privateKey, recipientPublicKeyJwk);
  const enc = await encryptWithEphemeralKey(aesKey, {
    workspaceId: wsKey.workspaceId,
    rawKeyB64: wsKey.rawKeyB64,
    keyVersion: wsKey.keyVersion,
  });
  const envelope: WorkspaceKeyEnvelope = {
    format: 'zhijimate-ws-key-envelope-v1',
    ephemeralPublicKeyJwk: ephemeral.publicKeyJwk,
    iv: enc.iv,
    ciphertext: enc.ciphertext,
  };
  return JSON.stringify(envelope);
}

/**
 * Unseal an invitation's workspace key envelope using the local user's private identity key
 * and import the decrypted workspace key directly into the local keyring.
 */
export async function openWorkspaceKeyEnvelope(
  envelopeRaw: string,
  userId: string,
  scope?: string
): Promise<LocalWorkspaceKey> {
  const envelope = JSON.parse(envelopeRaw) as WorkspaceKeyEnvelope;
  if (envelope?.format !== 'zhijimate-ws-key-envelope-v1') {
    throw new Error('不支持的空间密钥信封格式');
  }
  const identity = await getOrCreateUserIdentityKey(userId);
  const privateKey = await crypto.subtle.importKey(
    'jwk',
    identity.privateKeyJwk,
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    ['deriveBits']
  );
  const { aesKey } = await deriveEphemeralSharedSession(
    privateKey,
    envelope.ephemeralPublicKeyJwk
  );
  const payload = await decryptWithEphemeralKey<{
    workspaceId: string;
    rawKeyB64: string;
    keyVersion: number;
  }>(aesKey, envelope.iv, envelope.ciphertext);

  return importWorkspaceKey(payload.workspaceId, payload.rawKeyB64, payload.keyVersion, scope);
}
