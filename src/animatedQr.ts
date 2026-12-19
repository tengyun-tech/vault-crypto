/**
 * Compact Gzip + Animated Multi-Part QR Codec for Air-Gapped Transfer
 *
 * - Compresses JSON payloads with native browser CompressionStream('gzip') when available
 *   (cuts size by ~50-65%, doubling single-QR capacity).
 * - Automatically splits large payloads into ~420-char crisp QR frames:
 *   `SMQR|<fingerprint>|<index>/<total>|<chunkData>`
 * - Receiver can scan frames in ANY order; once all 1..total frames arrive,
 *   reassembles and decompresses back to the exact original JSON.
 */

const SINGLE_QR_MAX_CHARS = 520;
const CHUNK_SIZE = 420;

export function utf8ToBase64(text: string): string {
  const bytes = new TextEncoder().encode(text);
  return bytesToBase64(bytes);
}

export function base64ToUtf8(b64: string): string {
  const bytes = base64ToBytes(b64);
  return new TextDecoder().decode(bytes);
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

async function gzipCompress(bytes: Uint8Array): Promise<Uint8Array> {
  const cs = new CompressionStream('gzip');
  const writer = cs.writable.getWriter();
  writer.write(bytes as BufferSource);
  writer.close();
  const ab = await new Response(cs.readable).arrayBuffer();
  return new Uint8Array(ab);
}

async function gzipDecompress(bytes: Uint8Array): Promise<Uint8Array> {
  const ds = new DecompressionStream('gzip');
  const writer = ds.writable.getWriter();
  writer.write(bytes as BufferSource);
  writer.close();
  const ab = await new Response(ds.readable).arrayBuffer();
  return new Uint8Array(ab);
}

/**
 * Compress JSON text into a compact ASCII string (`SMZ1:<b64>` or `SMR1:<b64>`).
 */
export async function encodeCompactPayload(jsonText: string): Promise<string> {
  const rawBytes = new TextEncoder().encode(jsonText);
  if (typeof CompressionStream !== 'undefined') {
    try {
      const gz = await gzipCompress(rawBytes);
      // Only use gzip if it actually shrinks the payload
      if (gz.length < rawBytes.length) {
        return `SMZ1:${bytesToBase64(gz)}`;
      }
    } catch {
      // Fallback to raw base64 below
    }
  }
  return `SMR1:${bytesToBase64(rawBytes)}`;
}

/**
 * Decode a compact payload (`SMZ1:...`, `SMR1:...`, or legacy plain UTF-8 Base64) back to JSON text.
 */
export async function decodeCompactPayload(encoded: string): Promise<string> {
  const trimmed = encoded.trim();
  if (trimmed.startsWith('SMZ1:')) {
    if (typeof DecompressionStream === 'undefined') {
      throw new Error('当前环境不支持 Gzip 解压，请升级浏览器或使用 U 盘文件导入');
    }
    const gzBytes = base64ToBytes(trimmed.slice(5));
    const plainBytes = await gzipDecompress(gzBytes);
    return new TextDecoder().decode(plainBytes);
  }
  if (trimmed.startsWith('SMR1:')) {
    return base64ToUtf8(trimmed.slice(5));
  }
  // Backward compatibility with legacy plain UTF-8 base64
  return base64ToUtf8(trimmed);
}

/**
 * Split an encoded compact payload into 1 or more QR-friendly frame strings.
 */
export function buildQrFrames(encodedPayload: string, fingerprint: string): string[] {
  if (encodedPayload.length <= SINGLE_QR_MAX_CHARS) {
    return [encodedPayload];
  }
  const cleanFp = (fingerprint || 'ZHIJIMATE').replace(/[^A-Za-z0-9]/g, '').slice(0, 8) || 'ZHIJIMATE';
  const parts: string[] = [];
  for (let i = 0; i < encodedPayload.length; i += CHUNK_SIZE) {
    parts.push(encodedPayload.slice(i, i + CHUNK_SIZE));
  }
  const total = parts.length;
  return parts.map((part, idx) => `SMQR|${cleanFp}|${idx + 1}/${total}|${part}`);
}

export type ParsedQrFrame =
  | {
      kind: 'chunk';
      fingerprint: string;
      index: number; // 1-based
      total: number;
      data: string;
    }
  | {
      kind: 'single';
      data: string;
    };

export function parseQrFrame(rawText: string): ParsedQrFrame {
  const trimmed = rawText.trim();
  const match = trimmed.match(/^SMQR\|([A-Za-z0-9]+)\|(\d+)\/(\d+)\|([\s\S]*)$/);
  if (match) {
    const index = parseInt(match[2], 10);
    const total = parseInt(match[3], 10);
    if (index >= 1 && total >= 2 && index <= total) {
      return {
        kind: 'chunk',
        fingerprint: match[1],
        index,
        total,
        data: match[4],
      };
    }
  }
  return { kind: 'single', data: trimmed };
}
