import { isIP } from 'node:net';

// Trust only explicitly configured proxy addresses or CIDRs, never hop counts.
export function trustedProxy(value = '') {
  if (typeof value !== 'string') throw new Error('Invalid QRV_TRUST_PROXY');
  if (!value.trim()) return false;
  const entries = value.split(',').map(v => v.trim());
  for (const entry of entries) {
    const parts = entry.split('/');
    const family = isIP(parts[0]);
    if (!family || parts.length > 2 || (parts.length === 2 &&
      (!/^[1-9]\d*$/.test(parts[1]) || Number(parts[1]) > (family === 4 ? 32 : 128)))) {
      throw new Error('QRV_TRUST_PROXY must contain explicit IP addresses or nonzero CIDRs');
    }
  }
  return entries;
}
