// KeyGraph（灵钥）· 纯原生 RFC 6238 TOTP 动态口令生成器（兼容 Google Authenticator / GitHub / Cloudflare）
const crypto = require('crypto');

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

function base32Decode(input) {
  const clean = String(input || '').toUpperCase().replace(/[^A-Z2-7]/g, '');
  let bits = '';
  for (let i = 0; i < clean.length; i++) {
    const val = BASE32_ALPHABET.indexOf(clean[i]);
    if (val === -1) continue;
    bits += val.toString(2).padStart(5, '0');
  }
  const bytes = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) {
    bytes.push(parseInt(bits.slice(i, i + 8), 2));
  }
  return Buffer.from(bytes);
}

function generateTOTP(secretBase32, nowMs) {
  const key = base32Decode(secretBase32);
  if (!key.length) return null;
  const epochSec = Math.floor((nowMs || Date.now()) / 1000);
  const step = 30;
  const counter = Math.floor(epochSec / step);
  const remainingSec = step - (epochSec % step);

  const buf = Buffer.alloc(8);
  buf.writeUInt32BE(Math.floor(counter / 0x100000000), 0);
  buf.writeUInt32BE(counter >>> 0, 4);

  const hmac = crypto.createHmac('sha1', key).update(buf).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const binCode =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);
  const code = String(binCode % 1000000).padStart(6, '0');
  return { code, remainingSec, period: step };
}

module.exports = { generateTOTP, base32Decode };
