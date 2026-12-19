/**
 * Pure Web Crypto RFC 6238 TOTP (Time-based One-Time Password) generator.
 * Zero external dependencies. Supports raw Base32 secrets or `otpauth://totp/...` URIs.
 */

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function extractBase32Secret(input: string): string {
  const trimmed = (input || '').trim();
  if (!trimmed) return '';

  // Support pasting full otpauth://totp/... URI from QR code scanners
  if (trimmed.toLowerCase().startsWith('otpauth://')) {
    try {
      const url = new URL(trimmed);
      const secret = url.searchParams.get('secret');
      if (secret) {
        return secret.toUpperCase().replace(/[^A-Z2-7]/g, '');
      }
    } catch {
      // fall through
    }
  }

  return trimmed.toUpperCase().replace(/[^A-Z2-7]/g, '');
}

function decodeBase32(base32: string): Uint8Array {
  const clean = extractBase32Secret(base32);
  if (clean.length < 8) {
    throw new Error('无效的 Base32 密钥');
  }

  let bits = 0;
  let value = 0;
  const output: number[] = [];

  for (let i = 0; i < clean.length; i++) {
    const idx = BASE32_ALPHABET.indexOf(clean[i]);
    if (idx === -1) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      output.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }

  return new Uint8Array(output);
}

export interface TotpResult {
  code: string;
  formatted: string;
  remainingSec: number;
  periodSec: number;
}

export async function generateTotp(
  rawSecretOrUri: string,
  nowMs = Date.now(),
  periodSec = 30,
  digits = 6
): Promise<TotpResult | null> {
  if (typeof crypto === 'undefined' || !crypto.subtle) return null;
  const clean = extractBase32Secret(rawSecretOrUri);
  if (clean.length < 8) return null;

  try {
    const keyBytes = decodeBase32(clean);
    const epochSec = Math.floor(nowMs / 1000);
    const counter = Math.floor(epochSec / periodSec);
    const remainingSec = periodSec - (epochSec % periodSec);

    // 8-byte big-endian counter buffer
    const counterBuf = new ArrayBuffer(8);
    const view = new DataView(counterBuf);
    const high = Math.floor(counter / 0x100000000);
    const low = counter >>> 0;
    view.setUint32(0, high, false);
    view.setUint32(4, low, false);

    const hmacKey = await crypto.subtle.importKey(
      'raw',
      keyBytes as BufferSource,
      { name: 'HMAC', hash: 'SHA-1' },
      false,
      ['sign']
    );

    const sig = new Uint8Array(await crypto.subtle.sign('HMAC', hmacKey, counterBuf));
    const offset = sig[sig.length - 1] & 0x0f;
    const binary =
      ((sig[offset] & 0x7f) << 24) |
      ((sig[offset + 1] & 0xff) << 16) |
      ((sig[offset + 2] & 0xff) << 8) |
      (sig[offset + 3] & 0xff);

    const mod = 10 ** digits;
    const code = String(binary % mod).padStart(digits, '0');
    const formatted = digits === 6 ? `${code.slice(0, 3)} ${code.slice(3)}` : code;

    return {
      code,
      formatted,
      remainingSec,
      periodSec,
    };
  } catch {
    return null;
  }
}
