// KeyGraph（灵钥）· macOS 系统钥匙串（Keychain）安全托管 + 纯指纹（Touch ID）验证与错次熔断清除
// 安全状态机：
// 1. 首次使用总密码登录后，主动验证一次真实指纹（enroll）才将凭据加密写入 macOS 钥匙串；若跳过则坚持使用总密码。
// 2. 已加入指纹后，每次打开默认唤起纯指纹验证（.deviceOwnerAuthenticationWithBiometrics）。
// 3. 若指纹多次验证不对（macOS Touch ID 连续 3 次不匹配返回 auth_failed，或触发 biometry_lockout / 累计失败达上限），立即从钥匙串彻底删除指纹凭据，强制回退输入总密码！
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { execFileSync, execFile } = require('child_process');

const KEYCHAIN_SERVICE = 'com.keygraph.vault.autounlock';
const bioFailCounter = new Map();

function accountKeyForVault(vaultPath) {
  const norm = path.resolve(String(vaultPath || 'default'));
  return 'vault_' + crypto.createHash('sha256').update(norm).digest('hex').slice(0, 16);
}

function saveKeychainCredentials(vaultPath, { masterPassword, secretKey }) {
  if (process.platform !== 'darwin' || !masterPassword || !secretKey) return false;
  try {
    const acct = accountKeyForVault(vaultPath);
    const payload = Buffer.from(JSON.stringify({ masterPassword, secretKey }), 'utf8').toString('base64');
    execFileSync('/usr/bin/security', [
      'add-generic-password',
      '-U',
      '-s', KEYCHAIN_SERVICE,
      '-a', acct,
      '-w', payload,
    ], { stdio: 'ignore' });
    bioFailCounter.delete(acct);
    return true;
  } catch (e) {
    return false;
  }
}

function loadKeychainCredentials(vaultPath) {
  if (process.platform !== 'darwin') return null;
  try {
    const acct = accountKeyForVault(vaultPath);
    const out = execFileSync('/usr/bin/security', [
      'find-generic-password',
      '-s', KEYCHAIN_SERVICE,
      '-a', acct,
      '-w',
    ], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim();
    if (!out) return null;
    const parsed = JSON.parse(Buffer.from(out, 'base64').toString('utf8'));
    if (parsed && parsed.masterPassword && parsed.secretKey) return parsed;
    return null;
  } catch (e) {
    return null;
  }
}

function hasKeychainCredentials(vaultPath) {
  return !!loadKeychainCredentials(vaultPath);
}

function deleteKeychainCredentials(vaultPath) {
  if (process.platform !== 'darwin') return false;
  const acct = accountKeyForVault(vaultPath);
  bioFailCounter.delete(acct);
  try {
    execFileSync('/usr/bin/security', [
      'delete-generic-password',
      '-s', KEYCHAIN_SERVICE,
      '-a', acct,
    ], { stdio: 'ignore' });
    return true;
  } catch (e) {
    return false;
  }
}

function recordBioFailure(vaultPath, weight = 1) {
  const acct = accountKeyForVault(vaultPath);
  const next = (bioFailCounter.get(acct) || 0) + weight;
  bioFailCounter.set(acct, next);
  return next;
}

function resetBioFailures(vaultPath) {
  bioFailCounter.delete(accountKeyForVault(vaultPath));
}

function findBiometricHelper() {
  const candidates = [
    process.env.KEYGRAPH_BIOMETRIC_BIN || '',
    path.join(path.dirname(process.execPath), 'biometric-auth'),
    path.join(__dirname, '..', '..', '..', '..', 'MacOS', 'biometric-auth'),
    path.join(__dirname, '..', '..', 'build', 'biometric-auth'),
  ].filter(Boolean);
  for (const c of candidates) {
    try {
      if (fs.existsSync(c)) return c;
    } catch (e) {}
  }
  return null;
}

function promptMacBiometric(reason, mode = 'unlock') {
  return new Promise((resolve) => {
    // 仅在自动化单元测试模式下允许模拟 Touch ID 返回结果
    if (process.env.KEYGRAPH_TEST_MODE === '1' && process.env.KEYGRAPH_MOCK_BIO) {
      const mock = process.env.KEYGRAPH_MOCK_BIO;
      if (mock === 'ok') return resolve({ ok: true, reason: 'ok', code: 0 });
      return resolve({ ok: false, reason: mock, code: -1, message: 'mock_' + mock });
    }
    if (process.platform !== 'darwin') {
      return resolve({ ok: false, reason: 'unavailable', code: -6, message: '仅 macOS 支持 Touch ID' });
    }
    const bin = findBiometricHelper();
    if (!bin) {
      return resolve({ ok: false, reason: 'unavailable', code: -6, message: '未找到本地 Touch ID 校验组件' });
    }
    execFile(bin, [reason || '请验证 Touch ID 指纹', mode], { timeout: 60000 }, (err, stdout) => {
      const text = String(stdout || '').trim();
      if (text) {
        try {
          const lastLine = text.split('\n').pop();
          const parsed = JSON.parse(lastLine);
          if (typeof parsed.ok === 'boolean') return resolve(parsed);
        } catch (e) {}
      }
      if (!err) return resolve({ ok: true, reason: 'ok', code: 0 });
      return resolve({ ok: false, reason: 'cancelled', code: -2, message: '指纹验证未完成' });
    });
  });
}

module.exports = {
  saveKeychainCredentials,
  loadKeychainCredentials,
  hasKeychainCredentials,
  deleteKeychainCredentials,
  recordBioFailure,
  resetBioFailures,
  promptMacBiometric,
};
