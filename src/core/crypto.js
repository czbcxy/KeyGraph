// KeyGraph（灵钥）· 零知识双层密码学内核（Zero-Knowledge Dual-Layer Crypto）
// - 主密码 + 本地 128-bit Secret Key 经 scrypt 派生 KEK
// - KEK 分别封装 GraphKey（图谱元数据层，解锁后可供 AI 只读）与 SecretKey（机密载荷层，永不暴露给 LLM）
// - 全部采用 AES-256-GCM 认证加密（防篡改、防明文泄露）
const crypto = require('crypto');

const SCRYPT_OPTS = { N: 16384, r: 8, p: 1, maxmem: 64 * 1024 * 1024 };

function generateSecretKey() {
  // 生成人类可读的 128-bit 紧急恢复密钥，形如 KG-XXXX-XXXX-XXXX-XXXX
  const raw = crypto.randomBytes(16).toString('hex').toUpperCase();
  return `KG-${raw.slice(0, 4)}-${raw.slice(4, 8)}-${raw.slice(8, 12)}-${raw.slice(12, 16)}-${raw.slice(16, 20)}-${raw.slice(20, 24)}`;
}

function deriveKEK(masterPassword, secretKey, saltHex) {
  const salt = Buffer.from(saltHex, 'hex');
  const combined = `${masterPassword}::${String(secretKey || '').trim().toUpperCase()}`;
  return crypto.scryptSync(combined, salt, 32, SCRYPT_OPTS);
}

function encryptAESGCM(keyBuf, plaintextObj) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', keyBuf, iv);
  const data = Buffer.from(JSON.stringify(plaintextObj), 'utf8');
  const enc = Buffer.concat([cipher.update(data), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    iv: iv.toString('base64'),
    tag: tag.toString('base64'),
    ct: enc.toString('base64'),
  };
}

function decryptAESGCM(keyBuf, blob) {
  if (!blob || !blob.iv || !blob.tag || !blob.ct) return null;
  const iv = Buffer.from(blob.iv, 'base64');
  const tag = Buffer.from(blob.tag, 'base64');
  const ct = Buffer.from(blob.ct, 'base64');
  const decipher = crypto.createDecipheriv('aes-256-gcm', keyBuf, iv);
  decipher.setAuthTag(tag);
  const dec = Buffer.concat([decipher.update(ct), decipher.final()]);
  return JSON.parse(dec.toString('utf8'));
}

function wrapKeysEnvelope(masterPassword, secretKey, graphKey, secretPayloadKey) {
  const saltHex = crypto.randomBytes(16).toString('hex');
  const kek = deriveKEK(masterPassword, secretKey, saltHex);
  return {
    version: 1,
    kdf: 'scrypt',
    salt: saltHex,
    wrappedGraphKey: encryptAESGCM(kek, { k: graphKey.toString('base64') }),
    wrappedSecretKey: encryptAESGCM(kek, { k: secretPayloadKey.toString('base64') }),
  };
}

function createKeyEnvelope(masterPassword, secretKey) {
  const graphKey = crypto.randomBytes(32);
  const secretPayloadKey = crypto.randomBytes(32);
  return {
    envelope: wrapKeysEnvelope(masterPassword, secretKey, graphKey, secretPayloadKey),
    keys: { graphKey, secretKey: secretPayloadKey },
  };
}

function unlockKeyEnvelope(envelope, masterPassword, secretKey) {
  const kek = deriveKEK(masterPassword, secretKey, envelope.salt);
  const gObj = decryptAESGCM(kek, envelope.wrappedGraphKey);
  const sObj = decryptAESGCM(kek, envelope.wrappedSecretKey);
  return {
    graphKey: Buffer.from(gObj.k, 'base64'),
    secretKey: Buffer.from(sObj.k, 'base64'),
  };
}

// 计算密码指纹（仅用于本地检测“密码复用”，不暴露明文）
function passwordFingerprint(graphKey, plainPassword) {
  if (!plainPassword) return '';
  return crypto.createHmac('sha256', graphKey).update(String(plainPassword)).digest('hex').slice(0, 16);
}

module.exports = {
  generateSecretKey,
  encryptAESGCM,
  decryptAESGCM,
  createKeyEnvelope,
  wrapKeysEnvelope,
  unlockKeyEnvelope,
  passwordFingerprint,
};
