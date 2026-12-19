/**
 * Secure Clipboard helper for sensitive credentials.
 * Copies a secret and schedules automatic clipboard clearing after 30 seconds
 * (only clearing if the user hasn't copied something else in the meantime).
 */

let clearTimer: ReturnType<typeof setTimeout> | null = null;
let lastCopiedSecret: string | null = null;

async function writeClipboardRaw(text: string, isAllowed?: () => boolean): Promise<void> {
  if (isAllowed && !isAllowed()) throw new Error('复制授权已失效');
  try {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      await navigator.clipboard.writeText(text);
      return;
    }
  } catch {
    // Fallback below
  }

  if (isAllowed && !isAllowed()) throw new Error('复制授权已失效');
  const ta = document.createElement('textarea');
  ta.value = text;
  ta.style.position = 'fixed';
  ta.style.opacity = '0';
  document.body.appendChild(ta);
  try {
    ta.select();
    if (!document.execCommand('copy')) throw new Error('无法写入剪贴板');
  } finally {
    ta.remove();
  }
}

export async function copySecretWithAutoClear(
  secret: string,
  onAutoCleared?: () => void,
  ttlMs = 30_000,
  isAllowed?: () => boolean,
): Promise<void> {
  await writeClipboardRaw(secret, isAllowed);
  lastCopiedSecret = secret;

  if (clearTimer) {
    clearTimeout(clearTimer);
  }

  clearTimer = setTimeout(async () => {
    const target = lastCopiedSecret;
    clearTimer = null;
    if (!target) return;

    try {
      // If browser permits reading clipboard, only wipe if it still holds the copied secret
      if (navigator.clipboard && typeof navigator.clipboard.readText === 'function') {
        try {
          const current = await navigator.clipboard.readText();
          if (current !== target) {
            lastCopiedSecret = null;
            return;
          }
        } catch {
          // readText permission not granted; proceed to clear best-effort
        }
      }
      await writeClipboardRaw('');
      lastCopiedSecret = null;
      onAutoCleared?.();
    } catch {
      lastCopiedSecret = null;
    }
  }, ttlMs);
}
