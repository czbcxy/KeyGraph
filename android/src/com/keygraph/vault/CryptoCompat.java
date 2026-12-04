package com.keygraph.vault;

import android.util.Base64;
import org.json.JSONObject;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * 与 Node.js src/core/crypto.js 100% 字节级兼容的零知识密码学内核：
 * scrypt(N=16384, r=8, p=1) + AES-256-GCM
 */
public class CryptoCompat {
    private static final SecureRandom RNG = new SecureRandom();

    public static String generateSecretKey() {
        byte[] b = new byte[16];
        RNG.nextBytes(b);
        StringBuilder hex = new StringBuilder();
        for (byte x : b) hex.append(String.format("%02X", x));
        String s = hex.toString();
        return "KG-" + s.substring(0, 4) + "-" + s.substring(4, 8) + "-" + s.substring(8, 12)
                + "-" + s.substring(12, 16) + "-" + s.substring(16, 20) + "-" + s.substring(20, 24);
    }

    public static byte[] deriveKEK(String masterPassword, String secretKey, String saltHex) throws Exception {
        byte[] salt = hexToBytes(saltHex);
        String combined = masterPassword + "::" + (secretKey == null ? "" : secretKey.trim().toUpperCase());
        return scrypt(combined.getBytes(StandardCharsets.UTF_8), salt, 16384, 8, 1, 32);
    }

    public static JSONObject encryptAESGCM(byte[] key, JSONObject obj) throws Exception {
        byte[] iv = new byte[12];
        RNG.nextBytes(iv);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, iv));
        byte[] out = cipher.doFinal(obj.toString().getBytes(StandardCharsets.UTF_8));
        int ctLen = out.length - 16;
        byte[] ct = Arrays.copyOfRange(out, 0, ctLen);
        byte[] tag = Arrays.copyOfRange(out, ctLen, out.length);
        JSONObject res = new JSONObject();
        res.put("iv", Base64.encodeToString(iv, Base64.NO_WRAP));
        res.put("tag", Base64.encodeToString(tag, Base64.NO_WRAP));
        res.put("ct", Base64.encodeToString(ct, Base64.NO_WRAP));
        return res;
    }

    public static JSONObject decryptAESGCM(byte[] key, JSONObject blob) throws Exception {
        if (blob == null || !blob.has("iv") || !blob.has("tag") || !blob.has("ct")) return null;
        byte[] iv = Base64.decode(blob.getString("iv"), Base64.DEFAULT);
        byte[] tag = Base64.decode(blob.getString("tag"), Base64.DEFAULT);
        byte[] ct = Base64.decode(blob.getString("ct"), Base64.DEFAULT);
        byte[] combined = new byte[ct.length + tag.length];
        System.arraycopy(ct, 0, combined, 0, ct.length);
        System.arraycopy(tag, 0, combined, ct.length, tag.length);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, iv));
        byte[] dec = cipher.doFinal(combined);
        return new JSONObject(new String(dec, StandardCharsets.UTF_8));
    }

    public static byte[][] createEnvelope(String masterPassword, String secretKey, JSONObject envelopeOut) throws Exception {
        byte[] graphKey = new byte[32];
        byte[] secretPayloadKey = new byte[32];
        RNG.nextBytes(graphKey);
        RNG.nextBytes(secretPayloadKey);
        wrapKeys(masterPassword, secretKey, graphKey, secretPayloadKey, envelopeOut);
        return new byte[][]{graphKey, secretPayloadKey};
    }

    public static void wrapKeys(String masterPassword, String secretKey, byte[] graphKey, byte[] secretPayloadKey, JSONObject envelopeOut) throws Exception {
        byte[] salt = new byte[16];
        RNG.nextBytes(salt);
        String saltHex = bytesToHex(salt);
        byte[] kek = deriveKEK(masterPassword, secretKey, saltHex);

        JSONObject gWrap = new JSONObject();
        gWrap.put("k", Base64.encodeToString(graphKey, Base64.NO_WRAP));
        JSONObject sWrap = new JSONObject();
        sWrap.put("k", Base64.encodeToString(secretPayloadKey, Base64.NO_WRAP));

        envelopeOut.put("version", 1);
        envelopeOut.put("kdf", "scrypt");
        envelopeOut.put("salt", saltHex);
        envelopeOut.put("wrappedGraphKey", encryptAESGCM(kek, gWrap));
        envelopeOut.put("wrappedSecretKey", encryptAESGCM(kek, sWrap));
    }

    public static byte[][] unlockEnvelope(JSONObject envelope, String masterPassword, String secretKey) throws Exception {
        byte[] kek = deriveKEK(masterPassword, secretKey, envelope.getString("salt"));
        JSONObject gObj = decryptAESGCM(kek, envelope.getJSONObject("wrappedGraphKey"));
        JSONObject sObj = decryptAESGCM(kek, envelope.getJSONObject("wrappedSecretKey"));
        return new byte[][]{
                Base64.decode(gObj.getString("k"), Base64.DEFAULT),
                Base64.decode(sObj.getString("k"), Base64.DEFAULT)
        };
    }

    // ==================== Pure Java scrypt (RFC 7914) ====================
    private static byte[] scrypt(byte[] passwd, byte[] salt, int N, int r, int p, int dkLen) throws Exception {
        int blockSize = 128 * r;
        byte[] B = pbkdf2HmacSha256(passwd, salt, 1, p * blockSize);
        for (int i = 0; i < p; i++) {
            roMix(B, i * blockSize, r, N);
        }
        return pbkdf2HmacSha256(passwd, B, 1, dkLen);
    }

    private static byte[] pbkdf2HmacSha256(byte[] password, byte[] salt, int iterations, int dkLen) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(password, "HmacSHA256"));
        int hLen = 32;
        int l = (dkLen + hLen - 1) / hLen;
        byte[] out = new byte[dkLen];
        byte[] u = new byte[hLen];
        byte[] block = new byte[salt.length + 4];
        System.arraycopy(salt, 0, block, 0, salt.length);
        for (int i = 1; i <= l; i++) {
            block[salt.length] = (byte) (i >>> 24);
            block[salt.length + 1] = (byte) (i >>> 16);
            block[salt.length + 2] = (byte) (i >>> 8);
            block[salt.length + 3] = (byte) i;
            byte[] t = mac.doFinal(block);
            System.arraycopy(t, 0, u, 0, hLen);
            for (int c = 1; c < iterations; c++) {
                u = mac.doFinal(u);
                for (int k = 0; k < hLen; k++) t[k] ^= u[k];
            }
            int offset = (i - 1) * hLen;
            System.arraycopy(t, 0, out, offset, Math.min(hLen, dkLen - offset));
        }
        return out;
    }

    private static void roMix(byte[] B, int start, int r, int N) {
        int len = 32 * r;
        int[] X = new int[len];
        for (int i = 0; i < len; i++) {
            int off = start + i * 4;
            X[i] = (B[off] & 0xff) | ((B[off + 1] & 0xff) << 8)
                    | ((B[off + 2] & 0xff) << 16) | ((B[off + 3] & 0xff) << 24);
        }
        int[] V = new int[N * len];
        int[] Y = new int[len];
        for (int i = 0; i < N; i++) {
            System.arraycopy(X, 0, V, i * len, len);
            blockMix(X, Y, r);
        }
        for (int i = 0; i < N; i++) {
            int j = X[(2 * r - 1) * 16] & (N - 1);
            int vOff = j * len;
            for (int k = 0; k < len; k++) X[k] ^= V[vOff + k];
            blockMix(X, Y, r);
        }
        for (int i = 0; i < len; i++) {
            int off = start + i * 4;
            B[off] = (byte) X[i];
            B[off + 1] = (byte) (X[i] >>> 8);
            B[off + 2] = (byte) (X[i] >>> 16);
            B[off + 3] = (byte) (X[i] >>> 24);
        }
    }

    private static void blockMix(int[] B, int[] Y, int r) {
        int[] X = new int[16];
        System.arraycopy(B, (2 * r - 1) * 16, X, 0, 16);
        for (int i = 0; i < 2 * r; i++) {
            int bOff = i * 16;
            for (int k = 0; k < 16; k++) X[k] ^= B[bOff + k];
            salsa20_8(X);
            int yOff = (i / 2 + (i % 2 == 0 ? 0 : r)) * 16;
            System.arraycopy(X, 0, Y, yOff, 16);
        }
        System.arraycopy(Y, 0, B, 0, Y.length);
    }

    private static void salsa20_8(int[] B) {
        int[] x = Arrays.copyOf(B, 16);
        for (int i = 0; i < 8; i += 2) {
            x[4]  ^= rotl(x[0] + x[12], 7);  x[8]  ^= rotl(x[4] + x[0], 9);
            x[12] ^= rotl(x[8] + x[4], 13);  x[0]  ^= rotl(x[12] + x[8], 18);
            x[9]  ^= rotl(x[5] + x[1], 7);   x[13] ^= rotl(x[9] + x[5], 9);
            x[1]  ^= rotl(x[13] + x[9], 13); x[5]  ^= rotl(x[1] + x[13], 18);
            x[14] ^= rotl(x[10] + x[6], 7);  x[2]  ^= rotl(x[14] + x[10], 9);
            x[6]  ^= rotl(x[2] + x[14], 13); x[10] ^= rotl(x[6] + x[2], 18);
            x[3]  ^= rotl(x[15] + x[11], 7); x[7]  ^= rotl(x[3] + x[15], 9);
            x[11] ^= rotl(x[7] + x[3], 13);  x[15] ^= rotl(x[11] + x[7], 18);
            x[1]  ^= rotl(x[0] + x[3], 7);   x[2]  ^= rotl(x[1] + x[0], 9);
            x[3]  ^= rotl(x[2] + x[1], 13);  x[0]  ^= rotl(x[3] + x[2], 18);
            x[6]  ^= rotl(x[5] + x[4], 7);   x[7]  ^= rotl(x[6] + x[5], 9);
            x[4]  ^= rotl(x[7] + x[6], 13);  x[5]  ^= rotl(x[4] + x[7], 18);
            x[11] ^= rotl(x[10] + x[9], 7);  x[8]  ^= rotl(x[11] + x[10], 9);
            x[9]  ^= rotl(x[8] + x[11], 13); x[10] ^= rotl(x[9] + x[8], 18);
            x[12] ^= rotl(x[15] + x[14], 7); x[13] ^= rotl(x[12] + x[15], 9);
            x[14] ^= rotl(x[13] + x[12], 13);x[15] ^= rotl(x[14] + x[13], 18);
        }
        for (int i = 0; i < 16; i++) B[i] += x[i];
    }

    private static int rotl(int a, int b) { return (a << b) | (a >>> (32 - b)); }

    private static byte[] hexToBytes(String hex) {
        int len = hex.length();
        byte[] data = new byte[len / 2];
        for (int i = 0; i < len; i += 2) {
            data[i / 2] = (byte) ((Character.digit(hex.charAt(i), 16) << 4)
                    + Character.digit(hex.charAt(i + 1), 16));
        }
        return data;
    }

    private static String bytesToHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder();
        for (byte b : bytes) sb.append(String.format("%02x", b));
        return sb.toString();
    }
}
