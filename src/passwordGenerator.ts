export interface PasswordOptions {
  length: number;
  uppercase: boolean;
  lowercase: boolean;
  numbers: boolean;
  symbols: boolean;
}

const UPPER = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
const LOWER = 'abcdefghijkmnopqrstuvwxyz';
const NUMS = '23456789';
const SYMS = '!@#$%^&*_+-=';

function randomIndex(bound: number): number {
  if (!globalThis.crypto?.getRandomValues) throw new Error('当前环境不支持安全随机数，无法生成密码');
  const limit = 0x100000000 - (0x100000000 % bound);
  const sample = new Uint32Array(1);
  do {
    crypto.getRandomValues(sample);
  } while (sample[0] >= limit);
  return sample[0] % bound;
}

export function generatePassword(opts: PasswordOptions = {
  length: 16,
  uppercase: true,
  lowercase: true,
  numbers: true,
  symbols: true,
}): string {
  const groups = [opts.uppercase && UPPER, opts.lowercase && LOWER, opts.numbers && NUMS, opts.symbols && SYMS]
    .filter((group): group is string => typeof group === 'string');
  if (groups.length === 0) throw new Error('请至少选择一种字符类别');
  if (!Number.isSafeInteger(opts.length) || opts.length < groups.length || opts.length > 1024) {
    throw new Error('密码长度须为整数，至少等于所选字符类别数，且不超过 1024');
  }
  const pool = groups.join('');
  const chars = groups.map((group) => group[randomIndex(group.length)]);
  while (chars.length < opts.length) chars.push(pool[randomIndex(pool.length)]);
  for (let i = chars.length - 1; i > 0; i--) {
    const j = randomIndex(i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.join('');
}

export function evaluateStrength(pwd: string): { label: string; score: number; color: string } {
  let score = 0;
  if (pwd.length >= 8) score += 1;
  if (pwd.length >= 12) score += 1;
  if (/[A-Z]/.test(pwd) && /[a-z]/.test(pwd)) score += 1;
  if (/\d/.test(pwd)) score += 1;
  if (/[^A-Za-z0-9]/.test(pwd)) score += 1;

  if (score <= 2) return { label: '弱', score: 1, color: 'bg-rose-400' };
  if (score <= 3) return { label: '中', score: 2, color: 'bg-amber-400' };
  return { label: '强', score: 3, color: 'bg-emerald-500' };
}
