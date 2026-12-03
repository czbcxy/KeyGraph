package com.keygraph.vault;

import android.content.Context;
import android.os.Build;
import org.json.JSONArray;
import org.json.JSONObject;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.*;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

/**
 * KeyGraph 安卓端本地零知识服务 & 零公网近场同步端
 */
public class LocalVaultServer {
    public static final int PORT = 4179;
    private final Context ctx;
    private final File vaultFile;
    private final File peersFile;
    private final File skFile;
    private final File prefsFile;
    private final File bioCredsFile;
    private final ExecutorService pool = Executors.newCachedThreadPool();
    private ServerSocket serverSocket;
    private volatile boolean running = false;

    private JSONObject rawVault = null;
    private byte[] graphKey = null;
    private byte[] secretKey = null;
    private volatile boolean autoLockAway = false;
    private volatile boolean biometricEnabled = false;
    private volatile String lastMacHost = "";
    private volatile int lastMacPort = 4178;
    private volatile int awayFailCount = 0;
    private volatile String currentPairCode = "";
    private final Set<String> trustedPeerTokens = Collections.synchronizedSet(new HashSet<>());
    private final Map<String, JSONObject> discoveredMacs = Collections.synchronizedMap(new LinkedHashMap<String, JSONObject>());
    private final Map<String, String> macPeerTokens = Collections.synchronizedMap(new HashMap<String, String>());
    private final String deviceId;

    public LocalVaultServer(Context ctx) {
        this.ctx = ctx.getApplicationContext();
        this.vaultFile = new File(ctx.getFilesDir(), "vault.kg.json");
        this.peersFile = new File(ctx.getFilesDir(), "nearby_peers.json");
        this.skFile = new File(ctx.getFilesDir(), "sk_hint.dat");
        this.prefsFile = new File(ctx.getFilesDir(), "mobile_prefs.json");
        this.bioCredsFile = new File(ctx.getFilesDir(), "bio_creds.json");
        this.deviceId = "android_" + Build.MODEL.replaceAll("[^a-zA-Z0-9]", "");
        loadTrustedTokens();
        loadPrefs();
    }

    public void setPairCode(String code) {
        this.currentPairCode = code == null ? "" : code.trim();
    }

    public String getDeviceId() {
        return deviceId;
    }

    public void addDiscoveredMac(String name, String host, int port) {
        if (!isPrivateLan(host) || "127.0.0.1".equals(host)) return;
        try {
            String key = host + ":" + port;
            JSONObject obj = new JSONObject();
            obj.put("name", name == null ? host : name);
            obj.put("host", host);
            obj.put("port", port);
            obj.put("paired", macPeerTokens.containsKey(key));
            discoveredMacs.put(key, obj);
        } catch (Exception ignored) {}
    }

    public void start() throws IOException {
        if (running) return;
        serverSocket = new ServerSocket(PORT);
        running = true;
        pool.submit(new AcceptTask(this));
        pool.submit(new AwayMonitorTask(this));
    }

    private static class AwayMonitorTask implements Runnable {
        private final LocalVaultServer srv;
        AwayMonitorTask(LocalVaultServer srv) { this.srv = srv; }
        @Override public void run() {
            while (srv.running) {
                try {
                    Thread.sleep(12000L);
                } catch (InterruptedException ignored) {
                    if (!srv.running) break;
                }
                if (!srv.running) break;
                if (srv.graphKey != null && srv.secretKey != null && srv.autoLockAway
                        && srv.lastMacHost != null && !srv.lastMacHost.isEmpty()) {
                    boolean alive = srv.pingMac(srv.lastMacHost, srv.lastMacPort);
                    if (alive) {
                        srv.awayFailCount = 0;
                    } else {
                        srv.awayFailCount++;
                        if (srv.awayFailCount >= 2) {
                            srv.graphKey = null;
                            srv.secretKey = null;
                            srv.awayFailCount = 0;
                        }
                    }
                } else {
                    srv.awayFailCount = 0;
                }
            }
        }
    }

    private boolean pingMac(String host, int port) {
        HttpURLConnection conn = null;
        try {
            URL url = new URL("http://" + host + ":" + port + "/api/nearby/ping");
            conn = (HttpURLConnection) url.openConnection();
            conn.setRequestMethod("GET");
            conn.setConnectTimeout(2000);
            conn.setReadTimeout(2000);
            return conn.getResponseCode() == 200;
        } catch (Exception e) {
            return false;
        } finally {
            if (conn != null) conn.disconnect();
        }
    }

    private void loadPrefs() {
        try {
            if (!prefsFile.exists()) return;
            JSONObject p = new JSONObject(readTextFile(prefsFile));
            autoLockAway = p.optBoolean("autoLockAway", false);
            biometricEnabled = p.optBoolean("biometricEnabled", false) && bioCredsFile.exists();
            lastMacHost = p.optString("lastMacHost", "");
            lastMacPort = p.optInt("lastMacPort", 4178);
        } catch (Exception ignored) {}
    }

    private void savePrefs() {
        try {
            JSONObject p = new JSONObject();
            p.put("autoLockAway", autoLockAway);
            p.put("biometricEnabled", biometricEnabled && bioCredsFile.exists());
            p.put("lastMacHost", lastMacHost == null ? "" : lastMacHost);
            p.put("lastMacPort", lastMacPort);
            writeTextFile(prefsFile, p.toString());
        } catch (Exception ignored) {}
    }

    private void saveSkHint(String sk) {
        try {
            if (sk != null && !sk.trim().isEmpty()) {
                writeTextFile(skFile, sk.trim());
            }
        } catch (Exception ignored) {}
    }

    private String loadSkHint() {
        try {
            if (skFile.exists()) return readTextFile(skFile).trim();
        } catch (Exception ignored) {}
        return "";
    }

    private static class AcceptTask implements Runnable {
        private final LocalVaultServer srv;
        AcceptTask(LocalVaultServer srv) { this.srv = srv; }
        @Override public void run() {
            while (srv.running) {
                try {
                    Socket sock = srv.serverSocket.accept();
                    srv.pool.submit(new ClientTask(srv, sock));
                } catch (IOException ignored) {
                    if (!srv.running) break;
                }
            }
        }
    }

    private static class ClientTask implements Runnable {
        private final LocalVaultServer srv;
        private final Socket sock;
        ClientTask(LocalVaultServer srv, Socket sock) { this.srv = srv; this.sock = sock; }
        @Override public void run() { srv.handleClient(sock); }
    }

    public void stop() {
        running = false;
        try { if (serverSocket != null) serverSocket.close(); } catch (IOException ignored) {}
        pool.shutdownNow();
    }

    private void loadTrustedTokens() {
        if (!peersFile.exists()) return;
        try {
            String txt = readTextFile(peersFile);
            JSONArray arr = new JSONArray(txt);
            for (int i = 0; i < arr.length(); i++) trustedPeerTokens.add(arr.getString(i));
        } catch (Exception ignored) {}
    }

    private void saveTrustedToken(String token) {
        trustedPeerTokens.add(token);
        try {
            JSONArray arr = new JSONArray(trustedPeerTokens);
            writeTextFile(peersFile, arr.toString());
        } catch (Exception ignored) {}
    }

    private synchronized void persistVault() throws IOException {
        if (rawVault == null) return;
        try { rawVault.put("updatedAt", System.currentTimeMillis()); } catch (Exception ignored) {}
        writeTextFile(vaultFile, rawVault.toString());
    }

    private void handleClient(Socket sock) {
        try (Socket s = sock) {
            s.setSoTimeout(10000);
            InputStream in = s.getInputStream();
            OutputStream out = s.getOutputStream();

            BufferedInputStream bin = new BufferedInputStream(in);
            String reqLine = readLine(bin);
            if (reqLine == null || reqLine.isEmpty()) return;
            String[] parts = reqLine.split(" ");
            if (parts.length < 2) return;
            String method = parts[0].toUpperCase();
            String rawPath = parts[1];
            int qIdx = rawPath.indexOf('?');
            String path = qIdx >= 0 ? rawPath.substring(0, qIdx) : rawPath;

            int contentLength = 0;
            String line;
            while ((line = readLine(bin)) != null && !line.isEmpty()) {
                int colon = line.indexOf(':');
                if (colon > 0 && line.substring(0, colon).trim().equalsIgnoreCase("content-length")) {
                    try { contentLength = Integer.parseInt(line.substring(colon + 1).trim()); } catch (Exception ignored) {}
                }
            }

            byte[] bodyBytes = new byte[Math.min(contentLength, 4 * 1024 * 1024)];
            int readTotal = 0;
            while (readTotal < bodyBytes.length) {
                int r = bin.read(bodyBytes, readTotal, bodyBytes.length - readTotal);
                if (r < 0) break;
                readTotal += r;
            }
            String bodyStr = new String(bodyBytes, 0, readTotal, StandardCharsets.UTF_8);

            if ("OPTIONS".equals(method)) {
                sendJson(out, 200, "{\"ok\":true}");
                return;
            }

            boolean isLoopback = s.getInetAddress().isLoopbackAddress();
            boolean isLan = isLoopback || isPrivateLan(s.getInetAddress().getHostAddress());
            if (!isLan) {
                sendJson(out, 403, "{\"error\":\"PUBLIC_NETWORK_BLOCKED\"}");
                return;
            }

            // 仅被动近场同步接口允许局域网设备访问；其余页面、主动同步与解密接口严格限制仅本机 WebView 回环访问！
            if ("/api/nearby/pair-ack".equals(path) || "/api/nearby/snapshot".equals(path) || "/api/nearby/apply".equals(path)) {
                handleNearby(path, bodyStr, out);
                return;
            }
            if (!isLoopback) {
                sendJson(out, 403, "{\"error\":\"LOCAL_ONLY\"}");
                return;
            }

            if ("GET".equals(method) && ("/".equals(path) || "/mobile".equals(path) || "/mobile.html".equals(path))) {
                String html = readAsset("mobile.html");
                sendHtml(out, 200, html);
                return;
            }

            handleLocalApi(method, path, bodyStr, out);
        } catch (Exception e) {
            try {
                JSONObject err = new JSONObject();
                err.put("error", e.getMessage() == null ? "SERVER_ERROR" : e.getMessage());
                sendJson(sock.getOutputStream(), 400, err.toString());
            } catch (Exception ignored) {}
        }
    }

    private void handleNearby(String path, String bodyStr, OutputStream out) throws Exception {
        JSONObject body = bodyStr.isEmpty() ? new JSONObject() : new JSONObject(bodyStr);
        if ("/api/nearby/pair-ack".equals(path)) {
            String code = body.optString("pairCode", "").trim();
            if (currentPairCode.isEmpty() || !currentPairCode.equals(code)) {
                sendJson(out, 403, "{\"ok\":false,\"error\":\"配对码不匹配，请核对手机端显示的 6 位数字\"}");
                return;
            }
            byte[] tokBytes = new byte[16];
            new SecureRandom().nextBytes(tokBytes);
            StringBuilder sb = new StringBuilder("tok_");
            for (byte b : tokBytes) sb.append(String.format("%02x", b));
            String token = sb.toString();
            saveTrustedToken(token);

            JSONObject res = new JSONObject();
            res.put("ok", true);
            res.put("deviceId", deviceId);
            res.put("name", Build.MODEL + " (Android)");
            res.put("platform", "Android");
            res.put("peerToken", token);
            sendJson(out, 200, res.toString());
            return;
        }

        String token = body.optString("peerToken", "");
        if (token.isEmpty() || !trustedPeerTokens.contains(token)) {
            sendJson(out, 401, "{\"error\":\"UNAUTHORIZED_PEER\"}");
            return;
        }

        if ("/api/nearby/snapshot".equals(path)) {
            JSONArray nodes = new JSONArray();
            JSONArray edges = new JSONArray();
            if (rawVault != null) {
                nodes = rawVault.optJSONArray("nodes");
                edges = rawVault.optJSONArray("edges");
            } else if (vaultFile.exists()) {
                JSONObject disk = new JSONObject(readTextFile(vaultFile));
                nodes = disk.optJSONArray("nodes");
                edges = disk.optJSONArray("edges");
            }
            JSONObject res = new JSONObject();
            res.put("deviceId", deviceId);
            res.put("name", Build.MODEL + " (Android)");
            res.put("platform", "Android");
            res.put("nodes", nodes == null ? new JSONArray() : nodes);
            res.put("edges", edges == null ? new JSONArray() : edges);
            sendJson(out, 200, res.toString());
            return;
        }

        if ("/api/nearby/apply".equals(path)) {
            if (rawVault == null) {
                if (vaultFile.exists()) {
                    rawVault = new JSONObject(readTextFile(vaultFile));
                } else {
                    rawVault = new JSONObject();
                    rawVault.put("schemaVersion", 1);
                    rawVault.put("createdAt", System.currentTimeMillis());
                }
            }
            if (body.has("envelope") && !rawVault.has("envelope")) {
                rawVault.put("envelope", body.getJSONObject("envelope"));
            }
            rawVault.put("nodes", body.optJSONArray("nodes") != null ? body.getJSONArray("nodes") : new JSONArray());
            rawVault.put("edges", body.optJSONArray("edges") != null ? body.getJSONArray("edges") : new JSONArray());
            persistVault();
            sendJson(out, 200, "{\"ok\":true}");
            return;
        }

        sendJson(out, 404, "{\"error\":\"NOT_FOUND\"}");
    }

    private void handleLocalApi(String method, String path, String bodyStr, OutputStream out) throws Exception {
        if ("GET".equals(method) && "/api/status".equals(path)) {
            JSONObject res = new JSONObject();
            res.put("exists", vaultFile.exists());
            res.put("unlocked", graphKey != null && secretKey != null && rawVault != null);
            res.put("hasSavedSk", skFile.exists());
            res.put("biometricEnabled", biometricEnabled && bioCredsFile.exists());
            res.put("autoLockAway", autoLockAway);
            res.put("lastMacHost", lastMacHost == null ? "" : lastMacHost);
            res.put("lanIp", getLocalLanIp());
            sendJson(out, 200, res.toString());
            return;
        }

        if ("GET".equals(method) && "/api/mobile/prefs".equals(path)) {
            JSONObject res = new JSONObject();
            res.put("ok", true);
            res.put("autoLockAway", autoLockAway);
            res.put("biometricEnabled", biometricEnabled && bioCredsFile.exists());
            res.put("lastMacHost", lastMacHost == null ? "" : lastMacHost);
            sendJson(out, 200, res.toString());
            return;
        }

        JSONObject body = bodyStr.isEmpty() ? new JSONObject() : new JSONObject(bodyStr);

        if ("POST".equals(method) && "/api/mobile/prefs".equals(path)) {
            if (body.has("autoLockAway")) {
                autoLockAway = body.optBoolean("autoLockAway", false);
                awayFailCount = 0;
            }
            if (body.has("biometricEnabled") && !body.optBoolean("biometricEnabled", false)) {
                biometricEnabled = false;
                if (bioCredsFile.exists()) bioCredsFile.delete();
            }
            savePrefs();
            JSONObject res = new JSONObject();
            res.put("ok", true);
            res.put("autoLockAway", autoLockAway);
            res.put("biometricEnabled", biometricEnabled && bioCredsFile.exists());
            sendJson(out, 200, res.toString());
            return;
        }

        if ("GET".equals(method) && "/api/nearby/discover-macs".equals(path)) {
            scanSubnetForMacs();
            JSONArray arr = new JSONArray();
            synchronized (discoveredMacs) {
                for (JSONObject m : discoveredMacs.values()) {
                    String key = m.optString("host") + ":" + m.optInt("port");
                    m.put("paired", macPeerTokens.containsKey(key));
                    arr.put(m);
                }
            }
            JSONObject res = new JSONObject();
            res.put("ok", true);
            res.put("macs", arr);
            sendJson(out, 200, res.toString());
            return;
        }

        if ("POST".equals(method) && "/api/nearby/sync-mac".equals(path)) {
            String host = body.optString("host", "").trim();
            int port = body.optInt("port", 4178);
            String pairCode = body.optString("pairCode", "").trim();
            if (!isPrivateLan(host)) {
                sendJson(out, 400, "{\"error\":\"仅允许内网/热点同步 Mac\"}");
                return;
            }
            String key = host + ":" + port;
            String tok = macPeerTokens.get(key);
            if (tok == null || tok.isEmpty()) {
                if (pairCode.isEmpty()) {
                    sendJson(out, 401, "{\"needPair\":true,\"error\":\"请输入 Mac 端显示的 6 位配对码\"}");
                    return;
                }
                JSONObject pairBody = new JSONObject();
                pairBody.put("pairCode", pairCode);
                JSONObject pairAck = postJson("http://" + host + ":" + port + "/api/nearby/pair-ack", pairBody);
                tok = pairAck.optString("peerToken", "");
                if (!pairAck.optBoolean("ok", false) || tok.isEmpty()) {
                    sendJson(out, 403, "{\"error\":\"" + pairAck.optString("error", "配对失败") + "\"}");
                    return;
                }
                macPeerTokens.put(key, tok);
            }

            JSONObject snapReq = new JSONObject();
            snapReq.put("peerToken", tok);
            JSONObject snap = postJson("http://" + host + ":" + port + "/api/nearby/snapshot", snapReq);
            if (rawVault == null) {
                if (vaultFile.exists()) {
                    rawVault = new JSONObject(readTextFile(vaultFile));
                } else {
                    rawVault = new JSONObject();
                    rawVault.put("schemaVersion", 1);
                    rawVault.put("createdAt", System.currentTimeMillis());
                }
            }
            if (snap.has("envelope") && !rawVault.has("envelope")) {
                rawVault.put("envelope", snap.getJSONObject("envelope"));
            }
            JSONArray mergedNodes = mergeLww(rawVault.optJSONArray("nodes"), snap.optJSONArray("nodes"));
            JSONArray mergedEdges = mergeLww(rawVault.optJSONArray("edges"), snap.optJSONArray("edges"));
            rawVault.put("nodes", mergedNodes);
            rawVault.put("edges", mergedEdges);
            persistVault();

            JSONObject applyReq = new JSONObject();
            applyReq.put("peerToken", tok);
            applyReq.put("nodes", mergedNodes);
            applyReq.put("edges", mergedEdges);
            postJson("http://" + host + ":" + port + "/api/nearby/apply", applyReq);

            lastMacHost = host;
            lastMacPort = port;
            awayFailCount = 0;
            savePrefs();

            JSONObject res = new JSONObject();
            res.put("ok", true);
            res.put("totalNodes", countAlive(mergedNodes));
            sendJson(out, 200, res.toString());
            return;
        }

        if ("POST".equals(method) && "/api/vault/init".equals(path)) {
            String mp = body.optString("masterPassword", "");
            if (mp.length() < 4) {
                sendJson(out, 400, "{\"error\":\"主密码至少需要 4 位字符\"}");
                return;
            }
            String sk = CryptoCompat.generateSecretKey();
            JSONObject env = new JSONObject();
            byte[][] keys = CryptoCompat.createEnvelope(mp, sk, env);
            graphKey = keys[0];
            secretKey = keys[1];
            rawVault = new JSONObject();
            rawVault.put("schemaVersion", 1);
            rawVault.put("createdAt", System.currentTimeMillis());
            rawVault.put("updatedAt", System.currentTimeMillis());
            rawVault.put("envelope", env);
            rawVault.put("nodes", new JSONArray());
            rawVault.put("edges", new JSONArray());
            persistVault();
            saveSkHint(sk);

            JSONObject res = new JSONObject();
            res.put("ok", true);
            res.put("secretKey", sk);
            sendJson(out, 200, res.toString());
            return;
        }

        if ("POST".equals(method) && "/api/vault/unlock".equals(path)) {
            if (!vaultFile.exists()) {
                sendJson(out, 404, "{\"error\":\"VAULT_NOT_FOUND\"}");
                return;
            }
            JSONObject disk = new JSONObject(readTextFile(vaultFile));
            String mp = body.optString("masterPassword", "");
            String sk = body.optString("secretKey", "").trim();
            if (sk.isEmpty()) sk = loadSkHint();
            if (sk.isEmpty()) {
                sendJson(out, 400, "{\"error\":\"首次解锁请填写恢复密钥 (KG-...)\"}");
                return;
            }
            try {
                byte[][] keys = CryptoCompat.unlockEnvelope(disk.getJSONObject("envelope"), mp, sk);
                rawVault = disk;
                graphKey = keys[0];
                secretKey = keys[1];
                saveSkHint(sk);
                awayFailCount = 0;
                sendJson(out, 200, "{\"ok\":true}");
            } catch (Exception e) {
                sendJson(out, 400, "{\"error\":\"主密码或恢复密钥不正确\"}");
            }
            return;
        }

        if ("POST".equals(method) && "/api/vault/biometric-unlock".equals(path)) {
            if (!vaultFile.exists() || !bioCredsFile.exists()) {
                sendJson(out, 400, "{\"error\":\"尚未开启指纹解锁\"}");
                return;
            }
            String sk = loadSkHint();
            if (sk.isEmpty()) {
                sendJson(out, 400, "{\"error\":\"缺少本地恢复密钥，请先使用主密码解锁一次\"}");
                return;
            }
            try {
                JSONObject creds = new JSONObject(readTextFile(bioCredsFile));
                String mp = creds.optString("mp", "");
                JSONObject disk = new JSONObject(readTextFile(vaultFile));
                byte[][] keys = CryptoCompat.unlockEnvelope(disk.getJSONObject("envelope"), mp, sk);
                rawVault = disk;
                graphKey = keys[0];
                secretKey = keys[1];
                awayFailCount = 0;
                sendJson(out, 200, "{\"ok\":true}");
            } catch (Exception e) {
                sendJson(out, 400, "{\"error\":\"指纹解锁凭据失效，请改用主密码\"}");
            }
            return;
        }

        if ("POST".equals(method) && "/api/vault/lock".equals(path)) {
            graphKey = null;
            secretKey = null;
            sendJson(out, 200, "{\"ok\":true}");
            return;
        }

        if (graphKey == null || secretKey == null || rawVault == null) {
            sendJson(out, 401, "{\"error\":\"VAULT_LOCKED\"}");
            return;
        }

        if ("POST".equals(method) && "/api/vault/biometric-enroll".equals(path)) {
            String mp = body.optString("masterPassword", "");
            String sk = loadSkHint();
            if (mp.isEmpty() || sk.isEmpty()) {
                sendJson(out, 400, "{\"error\":\"请输入主密码以开启指纹解锁\"}");
                return;
            }
            try {
                CryptoCompat.unlockEnvelope(rawVault.getJSONObject("envelope"), mp, sk);
                JSONObject creds = new JSONObject();
                creds.put("mp", mp);
                writeTextFile(bioCredsFile, creds.toString());
                biometricEnabled = true;
                savePrefs();
                sendJson(out, 200, "{\"ok\":true}");
            } catch (Exception e) {
                sendJson(out, 400, "{\"error\":\"主密码验证失败\"}");
            }
            return;
        }

        if ("POST".equals(method) && "/api/vault/biometric-disable".equals(path)) {
            if (bioCredsFile.exists()) bioCredsFile.delete();
            biometricEnabled = false;
            savePrefs();
            sendJson(out, 200, "{\"ok\":true}");
            return;
        }

        if ("GET".equals(method) && "/api/graph".equals(path)) {
            JSONArray rawNodes = rawVault.optJSONArray("nodes");
            JSONArray outNodes = new JSONArray();
            if (rawNodes != null) {
                for (int i = 0; i < rawNodes.length(); i++) {
                    JSONObject rec = rawNodes.getJSONObject(i);
                    if (rec.optBoolean("deleted", false)) continue;
                    JSONObject meta = CryptoCompat.decryptAESGCM(graphKey, rec.optJSONObject("graphMetaEnc"));
                    if (meta == null) continue;
                    meta.put("id", rec.getString("id"));
                    meta.put("kind", rec.optString("kind", "account"));
                    meta.put("createdAt", rec.optLong("createdAt", 0));
                    meta.put("updatedAt", rec.optLong("updatedAt", 0));
                    outNodes.put(meta);
                }
            }
            JSONObject graph = new JSONObject();
            graph.put("nodes", outNodes);
            graph.put("edges", new JSONArray());
            JSONObject res = new JSONObject();
            res.put("graph", graph);
            sendJson(out, 200, res.toString());
            return;
        }

        if ("POST".equals(method) && path.startsWith("/api/reveal/")) {
            String id = path.substring("/api/reveal/".length());
            JSONArray rawNodes = rawVault.optJSONArray("nodes");
            if (rawNodes != null) {
                for (int i = 0; i < rawNodes.length(); i++) {
                    JSONObject rec = rawNodes.getJSONObject(i);
                    if (id.equals(rec.optString("id")) && !rec.optBoolean("deleted", false)) {
                        JSONObject sec = CryptoCompat.decryptAESGCM(secretKey, rec.optJSONObject("secretBlobEnc"));
                        JSONObject res = new JSONObject();
                        res.put("ok", true);
                        res.put("secret", sec == null ? new JSONObject() : sec);
                        sendJson(out, 200, res.toString());
                        return;
                    }
                }
            }
            sendJson(out, 404, "{\"error\":\"NODE_NOT_FOUND\"}");
            return;
        }

        if ("POST".equals(method) && "/api/nodes".equals(path)) {
            String title = body.optString("title", "").trim();
            String domain = body.optString("domain", "").trim().toLowerCase();
            String hint = body.optString("identifierHint", "").trim();
            JSONObject secIn = body.optJSONObject("secret");
            String user = secIn != null ? secIn.optString("username", hint) : hint;
            String pass = secIn != null ? secIn.optString("password", "") : "";
            if (title.isEmpty() && user.isEmpty()) {
                sendJson(out, 400, "{\"error\":\"请填写名称或账号\"}");
                return;
            }
            String id = "acc_" + Long.toHexString(new SecureRandom().nextLong() & 0xffffffffffffL);
            JSONObject meta = new JSONObject();
            meta.put("title", title.isEmpty() ? user : title);
            meta.put("domain", domain);
            meta.put("identifierHint", user);
            meta.put("notes", body.optString("notes", ""));
            meta.put("source", "android");
            meta.put("sourceDetail", Build.MODEL + " (Android)");
            meta.put("lastSource", "android");
            meta.put("lastSourceDetail", Build.MODEL + " (Android)");
            meta.put("lastSourceAt", System.currentTimeMillis());
            meta.put("hasSecret", !user.isEmpty() || !pass.isEmpty());

            JSONObject sec = new JSONObject();
            sec.put("username", user);
            sec.put("password", pass);

            JSONObject rec = new JSONObject();
            rec.put("id", id);
            rec.put("kind", "account");
            rec.put("graphMetaEnc", CryptoCompat.encryptAESGCM(graphKey, meta));
            rec.put("secretBlobEnc", CryptoCompat.encryptAESGCM(secretKey, sec));
            rec.put("createdAt", System.currentTimeMillis());
            rec.put("updatedAt", System.currentTimeMillis());
            rec.put("deleted", false);

            JSONArray nodes = rawVault.optJSONArray("nodes");
            if (nodes == null) { nodes = new JSONArray(); rawVault.put("nodes", nodes); }
            nodes.put(rec);
            persistVault();

            JSONObject res = new JSONObject();
            res.put("ok", true);
            JSONObject outNode = new JSONObject();
            outNode.put("id", id);
            outNode.put("title", meta.getString("title"));
            res.put("node", outNode);
            sendJson(out, 200, res.toString());
            return;
        }

        if ("POST".equals(method) && "/api/smart/command".equals(path)) {
            String text = body.optString("text", "").trim();
            if (text.isEmpty()) {
                sendJson(out, 400, "{\"error\":\"请输入内容\"}");
                return;
            }
            // 安卓端随手记快速入库（加密后存入与 Mac 兼容的节点结构，近场同步自动合并）
            String id = "acc_" + Long.toHexString(new SecureRandom().nextLong() & 0xffffffffffffL);
            JSONObject meta = new JSONObject();
            String firstToken = text.split("[，,\\s]+")[0];
            meta.put("title", firstToken.length() > 24 ? firstToken.substring(0, 24) : firstToken);
            meta.put("domain", "");
            meta.put("identifierHint", "");
            meta.put("notes", text);
            meta.put("source", "android");
            meta.put("sourceDetail", Build.MODEL + " (Android)");
            meta.put("lastSource", "android");
            meta.put("lastSourceDetail", Build.MODEL + " (Android)");
            meta.put("lastSourceAt", System.currentTimeMillis());
            meta.put("hasSecret", true);

            JSONObject sec = new JSONObject();
            sec.put("notes", text);

            JSONObject rec = new JSONObject();
            rec.put("id", id);
            rec.put("kind", "account");
            rec.put("graphMetaEnc", CryptoCompat.encryptAESGCM(graphKey, meta));
            rec.put("secretBlobEnc", CryptoCompat.encryptAESGCM(secretKey, sec));
            rec.put("createdAt", System.currentTimeMillis());
            rec.put("updatedAt", System.currentTimeMillis());
            rec.put("deleted", false);

            JSONArray nodes = rawVault.optJSONArray("nodes");
            if (nodes == null) { nodes = new JSONArray(); rawVault.put("nodes", nodes); }
            nodes.put(rec);
            persistVault();

            JSONObject result = new JSONObject();
            result.put("answer", "已加密保存至手机本地密码本，靠近 Mac 时点近场同步即可自动合并。");
            JSONObject res = new JSONObject();
            res.put("ok", true);
            res.put("result", result);
            sendJson(out, 200, res.toString());
            return;
        }

        sendJson(out, 404, "{\"error\":\"NOT_FOUND\"}");
    }

    private static JSONArray mergeLww(JSONArray localArr, JSONArray remoteArr) throws Exception {
        Map<String, JSONObject> map = new LinkedHashMap<String, JSONObject>();
        if (localArr != null) {
            for (int i = 0; i < localArr.length(); i++) {
                JSONObject o = localArr.getJSONObject(i);
                map.put(o.getString("id"), o);
            }
        }
        if (remoteArr != null) {
            for (int i = 0; i < remoteArr.length(); i++) {
                JSONObject r = remoteArr.getJSONObject(i);
                String id = r.getString("id");
                JSONObject l = map.get(id);
                if (l == null || r.optLong("updatedAt", 0) > l.optLong("updatedAt", 0)) {
                    map.put(id, r);
                }
            }
        }
        JSONArray out = new JSONArray();
        for (JSONObject v : map.values()) out.put(v);
        return out;
    }

    private static int countAlive(JSONArray arr) {
        if (arr == null) return 0;
        int c = 0;
        for (int i = 0; i < arr.length(); i++) {
            JSONObject o = arr.optJSONObject(i);
            if (o != null && !o.optBoolean("deleted", false)) c++;
        }
        return c;
    }

    private static JSONObject postJson(String urlStr, JSONObject payload) throws Exception {
        HttpURLConnection conn = (HttpURLConnection) new URL(urlStr).openConnection();
        conn.setRequestMethod("POST");
        conn.setConnectTimeout(5000);
        conn.setReadTimeout(8000);
        conn.setDoOutput(true);
        conn.setRequestProperty("Content-Type", "application/json; charset=utf-8");
        byte[] data = payload.toString().getBytes(StandardCharsets.UTF_8);
        try (OutputStream os = conn.getOutputStream()) { os.write(data); }
        int code = conn.getResponseCode();
        InputStream is = code >= 200 && code < 300 ? conn.getInputStream() : conn.getErrorStream();
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        if (is != null) {
            byte[] buf = new byte[4096];
            int n;
            while ((n = is.read(buf)) > 0) bos.write(buf, 0, n);
        }
        String respStr = bos.toString("UTF-8");
        return respStr.isEmpty() ? new JSONObject() : new JSONObject(respStr);
    }

    private static class ProbeMacTask implements Runnable {
        private final LocalVaultServer srv;
        private final String ip;
        private final CountDownLatch latch;
        ProbeMacTask(LocalVaultServer srv, String ip, CountDownLatch latch) {
            this.srv = srv;
            this.ip = ip;
            this.latch = latch;
        }
        @Override public void run() {
            HttpURLConnection conn = null;
            try {
                URL url = new URL("http://" + ip + ":4178/api/nearby/ping");
                conn = (HttpURLConnection) url.openConnection();
                conn.setRequestMethod("GET");
                conn.setConnectTimeout(250);
                conn.setReadTimeout(250);
                if (conn.getResponseCode() == 200) {
                    BufferedReader br = new BufferedReader(new InputStreamReader(conn.getInputStream(), StandardCharsets.UTF_8));
                    StringBuilder sb = new StringBuilder();
                    String line;
                    while ((line = br.readLine()) != null) sb.append(line);
                    br.close();
                    JSONObject obj = new JSONObject(sb.toString());
                    String name = obj.optString("name", ip);
                    srv.addDiscoveredMac("KeyGraph-" + name, ip, 4178);
                }
            } catch (Exception ignored) {
            } finally {
                if (conn != null) conn.disconnect();
                latch.countDown();
            }
        }
    }

    private void scanSubnetForMacs() {
        String localIp = getLocalLanIp();
        if (localIp == null || localIp.isEmpty()) return;
        int lastDot = localIp.lastIndexOf('.');
        if (lastDot <= 0) return;
        String prefix = localIp.substring(0, lastDot + 1);
        ExecutorService scanPool = Executors.newFixedThreadPool(32);
        CountDownLatch latch = new CountDownLatch(254);
        for (int i = 1; i <= 254; i++) {
            String ip = prefix + i;
            if (ip.equals(localIp)) {
                latch.countDown();
                continue;
            }
            scanPool.submit(new ProbeMacTask(this, ip, latch));
        }
        try {
            latch.await(2200L, TimeUnit.MILLISECONDS);
        } catch (InterruptedException ignored) {}
        scanPool.shutdownNow();
    }

    private static String getLocalLanIp() {
        try {
            Enumeration<NetworkInterface> ifaces = NetworkInterface.getNetworkInterfaces();
            while (ifaces != null && ifaces.hasMoreElements()) {
                NetworkInterface nif = ifaces.nextElement();
                if (!nif.isUp() || nif.isLoopback()) continue;
                Enumeration<InetAddress> addrs = nif.getInetAddresses();
                while (addrs.hasMoreElements()) {
                    InetAddress addr = addrs.nextElement();
                    if (addr instanceof Inet4Address && !addr.isLoopbackAddress()) {
                        String ip = addr.getHostAddress();
                        if (isPrivateLan(ip)) return ip;
                    }
                }
            }
        } catch (Exception ignored) {}
        return "";
    }

    private static boolean isPrivateLan(String ip) {
        if (ip == null) return false;
        return ip.startsWith("127.") || ip.startsWith("192.168.") || ip.startsWith("10.")
                || ip.startsWith("169.254.") || ip.matches("^172\\.(1[6-9]|2\\d|3[0-1])\\..*");
    }

    private String readAsset(String name) throws IOException {
        try (InputStream is = ctx.getAssets().open(name)) {
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            byte[] buf = new byte[8192];
            int n;
            while ((n = is.read(buf)) > 0) bos.write(buf, 0, n);
            return bos.toString("UTF-8");
        }
    }

    private static String readLine(BufferedInputStream bin) throws IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        int c;
        while ((c = bin.read()) != -1) {
            if (c == '\n') break;
            if (c != '\r') bos.write(c);
        }
        if (c == -1 && bos.size() == 0) return null;
        return bos.toString("UTF-8");
    }

    private static String readTextFile(File f) throws IOException {
        try (FileInputStream fis = new FileInputStream(f)) {
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            byte[] buf = new byte[8192];
            int n;
            while ((n = fis.read(buf)) > 0) bos.write(buf, 0, n);
            return bos.toString("UTF-8");
        }
    }

    private static void writeTextFile(File f, String txt) throws IOException {
        try (FileOutputStream fos = new FileOutputStream(f)) {
            fos.write(txt.getBytes(StandardCharsets.UTF_8));
        }
    }

    private static void sendJson(OutputStream out, int status, String json) throws IOException {
        byte[] b = json.getBytes(StandardCharsets.UTF_8);
        String head = "HTTP/1.1 " + status + " OK\r\n"
                + "Content-Type: application/json; charset=utf-8\r\n"
                + "Access-Control-Allow-Origin: *\r\n"
                + "Content-Length: " + b.length + "\r\nConnection: close\r\n\r\n";
        out.write(head.getBytes(StandardCharsets.UTF_8));
        out.write(b);
        out.flush();
    }

    private static void sendHtml(OutputStream out, int status, String html) throws IOException {
        byte[] b = html.getBytes(StandardCharsets.UTF_8);
        String head = "HTTP/1.1 " + status + " OK\r\n"
                + "Content-Type: text/html; charset=utf-8\r\n"
                + "Content-Length: " + b.length + "\r\nConnection: close\r\n\r\n";
        out.write(head.getBytes(StandardCharsets.UTF_8));
        out.write(b);
        out.flush();
    }
}
