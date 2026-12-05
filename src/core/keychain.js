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

function winDpapiPath(vaultPath) {
  const dir = path.dirname(path.resolve(String(vaultPath || 'default')));
  return path.join(dir, `keygraph-win-bio-${accountKeyForVault(vaultPath)}.dpapi`);
}

function saveKeychainCredentials(vaultPath, { masterPassword, secretKey }) {
  if (!masterPassword || secretKey === undefined) return false;
  const payloadJson = JSON.stringify({ masterPassword, secretKey: String(secretKey || '') });
  if (process.platform === 'win32') {
    try {
      const target = winDpapiPath(vaultPath);
      fs.mkdirSync(path.dirname(target), { recursive: true });
      const ps = [
        '[Console]::InputEncoding = [System.Text.Encoding]::UTF8',
        '$raw = [Console]::In.ReadToEnd()',
        'Add-Type -AssemblyName System.Security',
        '$bytes = [System.Text.Encoding]::UTF8.GetBytes($raw)',
        '$enc = [System.Security.Cryptography.ProtectedData]::Protect($bytes, $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)',
        '[Convert]::ToBase64String($enc)',
      ].join('; ');
      const b64 = execFileSync('powershell', ['-NoProfile', '-NonInteractive', '-Command', ps], {
        input: payloadJson,
        encoding: 'utf8',
        timeout: 8000,
      }).trim();
      if (!b64) return false;
      fs.writeFileSync(target, b64, 'utf8');
      bioFailCounter.delete(accountKeyForVault(vaultPath));
      return true;
    } catch (e) {
      return false;
    }
  }
  if (process.platform !== 'darwin') return false;
  try {
    const acct = accountKeyForVault(vaultPath);
    const payload = Buffer.from(payloadJson, 'utf8').toString('base64');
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
  if (process.platform === 'win32') {
    try {
      const target = winDpapiPath(vaultPath);
      if (!fs.existsSync(target)) return null;
      const b64 = fs.readFileSync(target, 'utf8').trim();
      if (!b64) return null;
      const ps = [
        '$b64 = [Console]::In.ReadToEnd().Trim()',
        'Add-Type -AssemblyName System.Security',
        '$bytes = [Convert]::FromBase64String($b64)',
        '$dec = [System.Security.Cryptography.ProtectedData]::Unprotect($bytes, $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)',
        '[System.Text.Encoding]::UTF8.GetString($dec)',
      ].join('; ');
      const raw = execFileSync('powershell', ['-NoProfile', '-NonInteractive', '-Command', ps], {
        input: b64,
        encoding: 'utf8',
        timeout: 8000,
      }).trim();
      const parsed = JSON.parse(raw);
      if (parsed && parsed.masterPassword && parsed.secretKey !== undefined) return parsed;
      return null;
    } catch (e) {
      return null;
    }
  }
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
    if (parsed && parsed.masterPassword && parsed.secretKey !== undefined) return parsed;
    return null;
  } catch (e) {
    return null;
  }
}

function hasKeychainCredentials(vaultPath) {
  return !!loadKeychainCredentials(vaultPath);
}

function deleteKeychainCredentials(vaultPath) {
  const acct = accountKeyForVault(vaultPath);
  bioFailCounter.delete(acct);
  if (process.platform === 'win32') {
    try {
      const target = winDpapiPath(vaultPath);
      if (fs.existsSync(target)) fs.unlinkSync(target);
      return true;
    } catch (e) {
      return false;
    }
  }
  if (process.platform !== 'darwin') return false;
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
    if (process.platform === 'win32') {
      const msg = String(reason || '请验证 Windows Hello 以解锁灵钥').replace(/'/g, "''");
      const ps = [
        'Add-Type -AssemblyName System.Runtime.WindowsRuntime',
        '$null = [Windows.Security.Credentials.UI.UserConsentVerifier,Windows.Security.Credentials.UI,ContentType=WindowsRuntime]',
        '$asTaskGeneric = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object { $_.Name -eq "AsTask" -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq "IAsyncOperation`1" })[0]',
        'Function Await($WinRtTask, $ResultType) { $netTask = $asTaskGeneric.MakeGenericMethod($ResultType).Invoke($null, @($WinRtTask)); $netTask.Wait(-1) | Out-Null; $netTask.Result }',
        '$avail = Await ([Windows.Security.Credentials.UI.UserConsentVerifier]::CheckAvailabilityAsync()) ([Windows.Security.Credentials.UI.UserConsentVerifierAvailability])',
        'if ($avail -ne "Available") { Write-Output ("UNAVAILABLE:" + $avail); exit 0 }',
        `$res = Await ([Windows.Security.Credentials.UI.UserConsentVerifier]::RequestVerificationAsync('${msg}')) ([Windows.Security.Credentials.UI.UserConsentVerificationResult])`,
        'Write-Output ("RESULT:" + $res)',
      ].join('; ');
      return execFile('powershell', ['-NoProfile', '-NonInteractive', '-Command', ps], { timeout: 60000 }, (err, stdout) => {
        const out = String(stdout || '').trim();
        if (out.includes('RESULT:Verified')) return resolve({ ok: true, reason: 'ok', code: 0 });
        if (out.includes('RESULT:Canceled')) return resolve({ ok: false, reason: 'cancelled', code: -2 });
        if (out.includes('UNAVAILABLE:')) return resolve({ ok: false, reason: 'unavailable', code: -6, message: out });
        return resolve({ ok: false, reason: 'auth_failed', code: -1, message: out || (err && err.message) || 'Windows Hello 验证未通过' });
      });
    }
    if (process.platform !== 'darwin') {
      return resolve({ ok: false, reason: 'unavailable', code: -6, message: '仅 macOS / Windows 支持生物识别' });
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
