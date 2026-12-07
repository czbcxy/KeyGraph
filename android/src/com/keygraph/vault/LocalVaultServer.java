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
    private final File macPeersFile;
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
    private volatile boolean biometricExplicitlyDisabled = false;
    private volatile String lastMacHost = "";
    private volatile int lastMacPort = 4178;
    private volatile int awayFailCount = 0;
    private volatile String currentPairCode = "";
    private volatile String currentMasterPassword = "";
    private final Set<String> trustedPeerTokens = Collections.synchronizedSet(new HashSet<>());
    private final Map<String, JSONObject> discoveredMacs = Collections.synchronizedMap(new LinkedHashMap<String, JSONObject>());
    private final Map<String, String> macPeerTokens = Collections.synchronizedMap(new HashMap<String, String>());
    private final Map<String, JSONObject> pendingPairRequests = Collections.synchronizedMap(new LinkedHashMap<String, JSONObject>());
    private final String deviceId;

    public LocalVaultServer(Context ctx) {
        this.ctx = ctx.getApplicationContext();
        this.vaultFile = new File(ctx.getFilesDir(), "vault.kg.json");
        this.peersFile = new File(ctx.getFilesDir(), "nearby_peers.json");
        this.macPeersFile = new File(ctx.getFilesDir(), "mac_peers.json");
        this.skFile = new File(ctx.getFilesDir(), "sk_hint.dat");
        this.prefsFile = new File(ctx.getFilesDir(), "mobile_prefs.json");
        this.bioCredsFile = new File(ctx.getFilesDir(), "bio_creds.json");
        this.deviceId = "android_" + Build.MODEL.replaceAll("[^a-zA-Z0-9]", "");
        loadTrustedTokens();
        loadMacTokens();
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
            biometricExplicitlyDisabled = p.optBoolean("biometricExplicitlyDisabled", false);
            lastMacHost = p.optString("lastMacHost", "");
            lastMacPort = p.optInt("lastMacPort", 4178);
        } catch (Exception ignored) {}
    }

    private void savePrefs() {
        try {
            JSONObject p = new JSONObject();
            p.put("autoLockAway", autoLockAway);
            p.put("biometricEnabled", biometricEnabled && bioCredsFile.exists());
            p.put("biometricExplicitlyDisabled", biometricExplicitlyDisabled);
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

    private void loadMacTokens() {
        if (!macPeersFile.exists()) return;
        try {
            JSONObject obj = new JSONObject(readTextFile(macPeersFile));
            Iterator<String> it = obj.keys();
            while (it.hasNext()) {
                String k = it.next();
                String v = obj.optString(k, "");
                if (!v.isEmpty()) macPeerTokens.put(k, v);
            }
        } catch (Exception ignored) {}
    }

    private void saveMacTokens() {
        try {
            JSONObject obj = new JSONObject();
            synchronized (macPeerTokens) {
                for (Map.Entry<String, String> e : macPeerTokens.entrySet()) {
                    obj.put(e.getKey(), e.getValue());
                }
            }
            writeTextFile(macPeersFile, obj.toString());
        } catch (Exception ignored) {}
    }

    private synchronized void persistVault() throws IOException {
        if (rawVault == null) return;
        try { rawVault.put("updatedAt", System.currentTimeMillis()); } catch (Exception ignored) {}
        writeTextFile(vaultFile, rawVault.toString());
    }

    private void handleClient(Socket sock) {
        try (Socket s = sock) {
            s.setSoTimeout(30000);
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
            if ("/api/nearby/pair-ack".equals(path) || "/api/nearby/pair-request".equals(path) || "/api/nearby/pair-status".equals(path) || "/api/nearby/snapshot".equals(path) || "/api/nearby/apply".equals(path)) {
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
        } catch (Throwable e) {
            try {
                JSONObject err = new JSONObject();
                String msg = e.getMessage();
                if (msg == null || msg.isEmpty()) msg = e.getClass().getSimpleName();
                err.put("error", msg);
                sendJson(sock.getOutputStream(), 500, err.toString());
            } catch (Throwable ignored) {}
        }
    }

    private void handleNearby(String path, String bodyStr, OutputStream out) throws Exception {
        JSONObject body = bodyStr.isEmpty() ? new JSONObject() : new JSONObject(bodyStr);
        if ("/api/nearby/pair-request".equals(path)) {
            String reqId = body.optString("reqId", "");
            if (reqId.isEmpty()) reqId = "req_" + System.currentTimeMillis();
            JSONObject item = new JSONObject();
            item.put("reqId", reqId);
            item.put("deviceId", body.optString("deviceId", ""));
            item.put("name", body.optString("name", "Mac 设备"));
            item.put("platform", body.optString("platform", "macOS"));
            item.put("status", "pending");
            item.put("peerToken", "");
            item.put("createdAt", System.currentTimeMillis());
            pendingPairRequests.put(reqId, item);
            JSONObject res = new JSONObject();
            res.put("ok", true);
            res.put("pending", true);
            res.put("reqId", reqId);
            sendJson(out, 200, res.toString());
            return;
        }
        if ("/api/nearby/pair-status".equals(path)) {
            String reqId = body.optString("reqId", "");
            JSONObject item = pendingPairRequests.get(reqId);
            JSONObject res = new JSONObject();
            if (item == null) {
                res.put("status", "expired");
            } else {
                res.put("status", item.optString("status", "pending"));
                res.put("peerToken", item.optString("peerToken", ""));
                res.put("deviceId", deviceId);
                res.put("name", Build.MODEL + " (Android)");
                res.put("platform", "Android");
            }
            sendJson(out, 200, res.toString());
            return;
        }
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
            if (graphKey != null && secretKey != null) {
                JSONObject vk = new JSONObject();
                vk.put("gk", android.util.Base64.encodeToString(graphKey, android.util.Base64.NO_WRAP));
                vk.put("sk", android.util.Base64.encodeToString(secretKey, android.util.Base64.NO_WRAP));
                res.put("vaultKeys", vk);
            }
            if (rawVault != null && rawVault.has("aiConfigEnc") && !rawVault.isNull("aiConfigEnc")) {
                res.put("aiConfigEnc", rawVault.getJSONObject("aiConfigEnc"));
            }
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
            res.put("deviceId", getDeviceId());
            res.put("deviceName", "KeyGraph-" + android.os.Build.MODEL);
            res.put("platform", "Android");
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
                biometricExplicitlyDisabled = true;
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

        if ("GET".equals(method) && "/api/nearby/pending-pair".equals(path)) {
            JSONArray arr = new JSONArray();
            long now = System.currentTimeMillis();
            synchronized (pendingPairRequests) {
                Iterator<Map.Entry<String, JSONObject>> it = pendingPairRequests.entrySet().iterator();
                while (it.hasNext()) {
                    JSONObject item = it.next().getValue();
                    if (now - item.optLong("createdAt", 0) > 120000) {
                        it.remove();
                        continue;
                    }
                    if ("pending".equals(item.optString("status"))) arr.put(item);
                }
            }
            JSONObject res = new JSONObject();
            res.put("ok", true);
            res.put("pending", arr);
            sendJson(out, 200, res.toString());
            return;
        }

        if ("POST".equals(method) && "/api/nearby/pair-decision".equals(path)) {
            String reqId = body.optString("reqId", "");
            boolean approve = body.optBoolean("approve", false);
            JSONObject item = pendingPairRequests.get(reqId);
            if (item == null) {
                sendJson(out, 200, "{\"ok\":false,\"error\":\"配对请求已过期\"}");
                return;
            }
            if (!approve) {
                item.put("status", "rejected");
                sendJson(out, 200, "{\"ok\":true,\"status\":\"rejected\"}");
                return;
            }
            byte[] tokBytes = new byte[16];
            new SecureRandom().nextBytes(tokBytes);
            StringBuilder sb = new StringBuilder("tok_");
            for (byte b : tokBytes) sb.append(String.format("%02x", b));
            String token = sb.toString();
            saveTrustedToken(token);
            item.put("peerToken", token);
            item.put("status", "approved");
            JSONObject res = new JSONObject();
            res.put("ok", true);
            res.put("status", "approved");
            sendJson(out, 200, res.toString());
            return;
        }

        if ("GET".equals(method) && "/api/nearby/discover-macs".equals(path)) {
            if (!lastMacHost.isEmpty()) {
                new ProbeMacTask(this, lastMacHost, new CountDownLatch(1)).run();
            }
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

        if ("POST".equals(method) && "/api/nearby/preview-mac".equals(path)) {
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
                byte[] ptBytes = new byte[16];
                new SecureRandom().nextBytes(ptBytes);
                StringBuilder ptsb = new StringBuilder("tok_");
                for (byte b : ptBytes) ptsb.append(String.format("%02x", b));
                String phoneTok = ptsb.toString();
                if (!pairCode.isEmpty()) {
                    JSONObject pairBody = new JSONObject();
                    pairBody.put("pairCode", pairCode);
                    pairBody.put("deviceId", deviceId);
                    pairBody.put("name", Build.MODEL + " (Android)");
                    pairBody.put("platform", "Android");
                    pairBody.put("port", PORT);
                    pairBody.put("phoneToken", phoneTok);
                    JSONObject pairAck = postJson("http://" + host + ":" + port + "/api/nearby/pair-ack", pairBody);
                    tok = pairAck.optString("peerToken", "");
                    if (!pairAck.optBoolean("ok", false) || tok.isEmpty()) {
                        sendJson(out, 403, "{\"error\":\"" + pairAck.optString("error", "配对失败") + "\"}");
                        return;
                    }
                } else {
                    String reqId = "req_" + System.currentTimeMillis();
                    JSONObject reqBody = new JSONObject();
                    reqBody.put("reqId", reqId);
                    reqBody.put("deviceId", deviceId);
                    reqBody.put("name", Build.MODEL + " (Android)");
                    reqBody.put("platform", "Android");
                    reqBody.put("port", PORT);
                    reqBody.put("phoneToken", phoneTok);
                    JSONObject rq = postJson("http://" + host + ":" + port + "/api/nearby/pair-request", reqBody);
                    if (!rq.optBoolean("ok", false)) {
                        sendJson(out, 403, "{\"error\":\"" + rq.optString("error", "发起配对请求失败") + "\"}");
                        return;
                    }
                    long deadline = System.currentTimeMillis() + 35000;
                    while (System.currentTimeMillis() < deadline) {
                        Thread.sleep(700);
                        JSONObject stBody = new JSONObject();
                        stBody.put("reqId", reqId);
                        JSONObject st = postJson("http://" + host + ":" + port + "/api/nearby/pair-status", stBody);
                        String status = st.optString("status", "");
                        if ("approved".equals(status) && !st.optString("peerToken", "").isEmpty()) {
                            tok = st.optString("peerToken", "");
                            break;
                        }
                        if ("rejected".equals(status)) {
                            sendJson(out, 403, "{\"error\":\"Mac 端已拒绝配对请求\"}");
                            return;
                        }
                    }
                    if (tok == null || tok.isEmpty()) {
                        sendJson(out, 408, "{\"error\":\"等待 Mac 端确认配对超时，请重试\"}");
                        return;
                    }
                }
                saveTrustedToken(phoneTok);
                macPeerTokens.put(key, tok);
                saveMacTokens();
            }
            JSONObject snapReq = new JSONObject();
            snapReq.put("peerToken", tok);
            JSONObject snap = postJson("http://" + host + ":" + port + "/api/nearby/snapshot", snapReq);
            if ("UNAUTHORIZED_PEER".equals(snap.optString("error", ""))) {
                macPeerTokens.remove(key);
                saveMacTokens();
                sendJson(out, 401, "{\"needPair\":true,\"error\":\"Mac 配对凭据已过期，请输入 Mac 端 6 位配对码重新配对\"}");
                return;
            }
            lastMacHost = host;
            lastMacPort = port;
            savePrefs();
            if (snap.has("error") && !snap.optString("error", "").isEmpty()) {
                sendJson(out, 400, "{\"error\":\"" + snap.optString("error", "Mac 端同步失败") + "\"}");
                return;
            }
            String recKey = snap.optString("recoveryKey", "").trim();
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
                if (!recKey.isEmpty()) saveSkHint(recKey);
                persistVault();
            }
            JSONArray localArr = rawVault.optJSONArray("nodes") != null ? rawVault.getJSONArray("nodes") : new JSONArray();
            JSONArray remoteArr = snap.optJSONArray("nodes") != null ? snap.getJSONArray("nodes") : new JSONArray();
            java.util.Set<String> localIds = new java.util.HashSet<>();
            java.util.Set<String> remoteIds = new java.util.HashSet<>();
            for (int i = 0; i < localArr.length(); i++) {
                JSONObject n = localArr.getJSONObject(i);
                if (!n.optBoolean("deleted", false)) localIds.add(n.optString("id"));
            }
            for (int i = 0; i < remoteArr.length(); i++) {
                JSONObject n = remoteArr.getJSONObject(i);
                if (!n.optBoolean("deleted", false)) remoteIds.add(n.optString("id"));
            }
            int mergeCount = 0;
            for (String id : localIds) if (!remoteIds.contains(id)) mergeCount++;
            for (String id : remoteIds) if (!localIds.contains(id)) mergeCount++;
            JSONObject res = new JSONObject();
            res.put("ok", true);
            res.put("phoneCount", localIds.size());
            res.put("macCount", remoteIds.size());
            res.put("mergeCount", mergeCount);
            res.put("gotRecoveryKey", !recKey.isEmpty());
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
                byte[] ptBytes = new byte[16];
                new SecureRandom().nextBytes(ptBytes);
                StringBuilder ptsb = new StringBuilder("tok_");
                for (byte b : ptBytes) ptsb.append(String.format("%02x", b));
                String phoneTok = ptsb.toString();
                if (!pairCode.isEmpty()) {
                    JSONObject pairBody = new JSONObject();
                    pairBody.put("pairCode", pairCode);
                    pairBody.put("deviceId", deviceId);
                    pairBody.put("name", Build.MODEL + " (Android)");
                    pairBody.put("platform", "Android");
                    pairBody.put("port", PORT);
                    pairBody.put("phoneToken", phoneTok);
                    JSONObject pairAck = postJson("http://" + host + ":" + port + "/api/nearby/pair-ack", pairBody);
                    tok = pairAck.optString("peerToken", "");
                    if (!pairAck.optBoolean("ok", false) || tok.isEmpty()) {
                        sendJson(out, 403, "{\"error\":\"" + pairAck.optString("error", "配对失败") + "\"}");
                        return;
                    }
                } else {
                    String reqId = "req_" + System.currentTimeMillis();
                    JSONObject reqBody = new JSONObject();
                    reqBody.put("reqId", reqId);
                    reqBody.put("deviceId", deviceId);
                    reqBody.put("name", Build.MODEL + " (Android)");
                    reqBody.put("platform", "Android");
                    reqBody.put("port", PORT);
                    reqBody.put("phoneToken", phoneTok);
                    JSONObject rq = postJson("http://" + host + ":" + port + "/api/nearby/pair-request", reqBody);
                    if (!rq.optBoolean("ok", false)) {
                        sendJson(out, 403, "{\"error\":\"" + rq.optString("error", "发起配对请求失败") + "\"}");
                        return;
                    }
                    long deadline = System.currentTimeMillis() + 35000;
                    while (System.currentTimeMillis() < deadline) {
                        Thread.sleep(700);
                        JSONObject stBody = new JSONObject();
                        stBody.put("reqId", reqId);
                        JSONObject st = postJson("http://" + host + ":" + port + "/api/nearby/pair-status", stBody);
                        String status = st.optString("status", "");
                        if ("approved".equals(status) && !st.optString("peerToken", "").isEmpty()) {
                            tok = st.optString("peerToken", "");
                            break;
                        }
                        if ("rejected".equals(status)) {
                            sendJson(out, 403, "{\"error\":\"Mac 端已拒绝配对请求\"}");
                            return;
                        }
                    }
                    if (tok == null || tok.isEmpty()) {
                        sendJson(out, 408, "{\"error\":\"等待 Mac 端确认配对超时，请重试\"}");
                        return;
                    }
                }
                saveTrustedToken(phoneTok);
                macPeerTokens.put(key, tok);
                saveMacTokens();
            }

            JSONObject snapReq = new JSONObject();
            snapReq.put("peerToken", tok);
            JSONObject snap = postJson("http://" + host + ":" + port + "/api/nearby/snapshot", snapReq);
            if ("UNAUTHORIZED_PEER".equals(snap.optString("error", ""))) {
                macPeerTokens.remove(key);
                saveMacTokens();
                sendJson(out, 401, "{\"needPair\":true,\"error\":\"Mac 配对凭据已过期，请输入 Mac 端 6 位配对码重新配对\"}");
                return;
            }
            if (snap.has("error") && !snap.optString("error", "").isEmpty()) {
                sendJson(out, 400, "{\"error\":\"" + snap.optString("error", "Mac 端同步失败") + "\"}");
                return;
            }
            String recKey = snap.optString("recoveryKey", "").trim();
            if (!recKey.isEmpty()) {
                saveSkHint(recKey);
            }
            if (rawVault == null) {
                if (vaultFile.exists()) {
                    rawVault = new JSONObject(readTextFile(vaultFile));
                } else {
                    rawVault = new JSONObject();
                    rawVault.put("schemaVersion", 1);
                    rawVault.put("createdAt", System.currentTimeMillis());
                }
            }
            byte[] syncedGk = null;
            byte[] syncedSk = null;
            if (snap.has("vaultKeys") && !snap.isNull("vaultKeys")) {
                JSONObject vk = snap.getJSONObject("vaultKeys");
                String gkB64 = vk.optString("gk", "");
                String skB64 = vk.optString("sk", "");
                if (!gkB64.isEmpty() && !skB64.isEmpty()) {
                    syncedGk = android.util.Base64.decode(gkB64, android.util.Base64.DEFAULT);
                    syncedSk = android.util.Base64.decode(skB64, android.util.Base64.DEFAULT);
                }
            }
            if (syncedGk != null && syncedSk != null) {
                if (graphKey != null && secretKey != null && (!Arrays.equals(graphKey, syncedGk) || !Arrays.equals(secretKey, syncedSk))) {
                    JSONArray oldNodes = rawVault.optJSONArray("nodes");
                    if (oldNodes != null) {
                        for (int i = 0; i < oldNodes.length(); i++) {
                            JSONObject n = oldNodes.getJSONObject(i);
                            try {
                                if (n.has("graphMetaEnc") && !n.isNull("graphMetaEnc")) {
                                    JSONObject meta = CryptoCompat.decryptAESGCM(graphKey, n.getJSONObject("graphMetaEnc"));
                                    if (meta != null) n.put("graphMetaEnc", CryptoCompat.encryptAESGCM(syncedGk, meta));
                                }
                            } catch (Exception ignored) {}
                            try {
                                if (n.has("secretBlobEnc") && !n.isNull("secretBlobEnc")) {
                                    JSONObject sec = CryptoCompat.decryptAESGCM(secretKey, n.getJSONObject("secretBlobEnc"));
                                    if (sec != null) n.put("secretBlobEnc", CryptoCompat.encryptAESGCM(syncedSk, sec));
                                }
                            } catch (Exception ignored) {}
                        }
                    }
                    JSONArray oldEdges = rawVault.optJSONArray("edges");
                    if (oldEdges != null) {
                        for (int i = 0; i < oldEdges.length(); i++) {
                            JSONObject e = oldEdges.getJSONObject(i);
                            try {
                                if (e.has("graphMetaEnc") && !e.isNull("graphMetaEnc")) {
                                    JSONObject meta = CryptoCompat.decryptAESGCM(graphKey, e.getJSONObject("graphMetaEnc"));
                                    if (meta != null) e.put("graphMetaEnc", CryptoCompat.encryptAESGCM(syncedGk, meta));
                                }
                            } catch (Exception ignored) {}
                        }
                    }
                }
                graphKey = syncedGk;
                secretKey = syncedSk;
                if (!currentMasterPassword.isEmpty()) {
                    JSONObject newEnv = new JSONObject();
                    CryptoCompat.wrapKeys(currentMasterPassword, "", syncedGk, syncedSk, newEnv);
                    rawVault.put("envelope", newEnv);
                    saveSkHint("");
                } else if (snap.has("envelope")) {
                    rawVault.put("envelope", snap.getJSONObject("envelope"));
                }
            } else if (snap.has("envelope")) {
                JSONObject macEnv = snap.getJSONObject("envelope");
                if (!rawVault.has("envelope")) {
                    rawVault.put("envelope", macEnv);
                } else {
                    String localSalt = rawVault.getJSONObject("envelope").optString("salt", "");
                    String macSalt = macEnv.optString("salt", "");
                    if (!macSalt.isEmpty() && !macSalt.equals(localSalt) && !currentMasterPassword.isEmpty()) {
                        byte[][] macKeys = null;
                        try {
                            macKeys = CryptoCompat.unlockEnvelope(macEnv, currentMasterPassword, "");
                        } catch (Exception ignored) {
                            if (!recKey.isEmpty()) {
                                try { macKeys = CryptoCompat.unlockEnvelope(macEnv, currentMasterPassword, recKey); } catch (Exception ignored2) {}
                            }
                        }
                        if (macKeys == null) {
                            sendJson(out, 400, "{\"error\":\"Mac 端主密码与本机不一致，或 Mac 端未解锁\"}");
                            return;
                        }
                        byte[] newGk = macKeys[0];
                        byte[] newSk = macKeys[1];
                        if (graphKey != null && secretKey != null) {
                            JSONArray oldNodes = rawVault.optJSONArray("nodes");
                            if (oldNodes != null) {
                                for (int i = 0; i < oldNodes.length(); i++) {
                                    JSONObject n = oldNodes.getJSONObject(i);
                                    try {
                                        if (n.has("graphMetaEnc") && !n.isNull("graphMetaEnc")) {
                                            JSONObject meta = CryptoCompat.decryptAESGCM(graphKey, n.getJSONObject("graphMetaEnc"));
                                            if (meta != null) n.put("graphMetaEnc", CryptoCompat.encryptAESGCM(newGk, meta));
                                        }
                                    } catch (Exception ignored) {}
                                    try {
                                        if (n.has("secretBlobEnc") && !n.isNull("secretBlobEnc")) {
                                            JSONObject sec = CryptoCompat.decryptAESGCM(secretKey, n.getJSONObject("secretBlobEnc"));
                                            if (sec != null) n.put("secretBlobEnc", CryptoCompat.encryptAESGCM(newSk, sec));
                                        }
                                    } catch (Exception ignored) {}
                                }
                            }
                            JSONArray oldEdges = rawVault.optJSONArray("edges");
                            if (oldEdges != null) {
                                for (int i = 0; i < oldEdges.length(); i++) {
                                    JSONObject e = oldEdges.getJSONObject(i);
                                    try {
                                        if (e.has("graphMetaEnc") && !e.isNull("graphMetaEnc")) {
                                            JSONObject meta = CryptoCompat.decryptAESGCM(graphKey, e.getJSONObject("graphMetaEnc"));
                                            if (meta != null) e.put("graphMetaEnc", CryptoCompat.encryptAESGCM(newGk, meta));
                                        }
                                    } catch (Exception ignored) {}
                                }
                            }
                        }
                        rawVault.put("envelope", macEnv);
                        graphKey = newGk;
                        secretKey = newSk;
                    }
                }
            }
            JSONArray localBeforeArr = rawVault.optJSONArray("nodes");
            JSONArray remoteBeforeArr = snap.optJSONArray("nodes");
            int phoneBefore = countAlive(localBeforeArr);
            int macBefore = countAlive(remoteBeforeArr);
            JSONArray mergedNodes = mergeLww(localBeforeArr, remoteBeforeArr);
            JSONArray mergedEdges = mergeLww(rawVault.optJSONArray("edges"), snap.optJSONArray("edges"));
            rawVault.put("nodes", mergedNodes);
            rawVault.put("edges", mergedEdges);
            if (snap.has("aiConfigEnc") && !snap.isNull("aiConfigEnc")) {
                rawVault.put("aiConfigEnc", snap.getJSONObject("aiConfigEnc"));
            }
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
            res.put("phoneBefore", phoneBefore);
            res.put("macBefore", macBefore);
            sendJson(out, 200, res.toString());
            return;
        }

        if ("POST".equals(method) && "/api/vault/init".equals(path)) {
            String mp = body.optString("masterPassword", "");
            if (mp.length() < 4) {
                sendJson(out, 400, "{\"error\":\"主密码至少需要 4 位字符\"}");
                return;
            }
            String sk = body.has("secretKey") ? body.optString("secretKey", "") : "";
            JSONObject env = new JSONObject();
            byte[][] keys = CryptoCompat.createEnvelope(mp, sk, env);
            graphKey = keys[0];
            secretKey = keys[1];
            currentMasterPassword = mp;
            rawVault = new JSONObject();
            rawVault.put("schemaVersion", 1);
            rawVault.put("createdAt", System.currentTimeMillis());
            rawVault.put("updatedAt", System.currentTimeMillis());
            rawVault.put("envelope", env);
            rawVault.put("nodes", new JSONArray());
            rawVault.put("edges", new JSONArray());
            persistVault();
            saveSkHint(sk);
            try {
                JSONObject creds = new JSONObject();
                creds.put("mp", mp);
                writeTextFile(bioCredsFile, creds.toString());
                biometricEnabled = true;
                savePrefs();
            } catch (Exception ignored) {}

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
            String savedSk = loadSkHint();
            try {
                byte[][] keys;
                try {
                    keys = CryptoCompat.unlockEnvelope(disk.getJSONObject("envelope"), mp, sk);
                } catch (Exception firstErr) {
                    if (savedSk.isEmpty() || savedSk.equals(sk)) throw firstErr;
                    sk = savedSk;
                    keys = CryptoCompat.unlockEnvelope(disk.getJSONObject("envelope"), mp, sk);
                }
                rawVault = disk;
                graphKey = keys[0];
                secretKey = keys[1];
                currentMasterPassword = mp;
                saveSkHint(sk);
                awayFailCount = 0;
                if (!biometricExplicitlyDisabled) {
                    try {
                        JSONObject creds = new JSONObject();
                        creds.put("mp", mp);
                        writeTextFile(bioCredsFile, creds.toString());
                        biometricEnabled = true;
                        savePrefs();
                    } catch (Exception ignored) {}
                }
                sendJson(out, 200, "{\"ok\":true}");
            } catch (Exception e) {
                sendJson(out, 400, "{\"error\":\"主密码不正确\"}");
            }
            return;
        }

        if ("POST".equals(method) && "/api/vault/biometric-unlock".equals(path)) {
            if (!vaultFile.exists() || !bioCredsFile.exists()) {
                sendJson(out, 400, "{\"error\":\"尚未开启指纹解锁\"}");
                return;
            }
            String sk = loadSkHint();
            try {
                JSONObject creds = new JSONObject(readTextFile(bioCredsFile));
                String mp = creds.optString("mp", "");
                JSONObject disk = new JSONObject(readTextFile(vaultFile));
                JSONObject env = disk.getJSONObject("envelope");
                byte[][] keys;
                try {
                    keys = CryptoCompat.unlockEnvelope(env, mp, "");
                    if (!sk.isEmpty()) saveSkHint("");
                } catch (Exception firstErr) {
                    if (sk.isEmpty()) throw firstErr;
                    keys = CryptoCompat.unlockEnvelope(env, mp, sk);
                }
                rawVault = disk;
                graphKey = keys[0];
                secretKey = keys[1];
                currentMasterPassword = mp;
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
            currentMasterPassword = "";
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
            if (mp.isEmpty()) {
                sendJson(out, 400, "{\"error\":\"请输入主密码以开启指纹解锁\"}");
                return;
            }
            try {
                try {
                    CryptoCompat.unlockEnvelope(rawVault.getJSONObject("envelope"), mp, "");
                } catch (Exception firstErr) {
                    if (sk.isEmpty()) throw firstErr;
                    CryptoCompat.unlockEnvelope(rawVault.getJSONObject("envelope"), mp, sk);
                }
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
            biometricExplicitlyDisabled = true;
            savePrefs();
            sendJson(out, 200, "{\"ok\":true}");
            return;
        }

        if ("GET".equals(method) && "/api/graph".equals(path)) {
            JSONArray rawNodes = rawVault.optJSONArray("nodes");
            JSONArray outNodes = new JSONArray();
            int aliveRaw = 0;
            int decryptFail = 0;
            if (rawNodes != null) {
                for (int i = 0; i < rawNodes.length(); i++) {
                    JSONObject rec = rawNodes.getJSONObject(i);
                    if (rec.optBoolean("deleted", false)) continue;
                    aliveRaw++;
                    JSONObject meta = null;
                    try {
                        meta = CryptoCompat.decryptAESGCM(graphKey, rec.optJSONObject("graphMetaEnc"));
                    } catch (Exception ignored) {
                        decryptFail++;
                    }
                    if (meta == null) continue;
                    meta.put("id", rec.getString("id"));
                    meta.put("kind", rec.optString("kind", "account"));
                    meta.put("createdAt", rec.optLong("createdAt", 0));
                    meta.put("updatedAt", rec.optLong("updatedAt", 0));
                    outNodes.put(meta);
                }
            }
            if (aliveRaw > 0 && outNodes.length() == 0 && decryptFail > 0) {
                sendJson(out, 400, "{\"error\":\"密钥不匹配，无法解密同步的 " + decryptFail + " 条账号（请确认 Mac 与手机使用相同主密码）\"}");
                return;
            }
            JSONObject graph = new JSONObject();
            graph.put("nodes", outNodes);
            graph.put("edges", new JSONArray());
            JSONObject res = new JSONObject();
            res.put("graph", graph);
            sendJson(out, 200, res.toString());
            return;
        }

        if ("POST".equals(method) && (path.startsWith("/api/reveal/") || (path.startsWith("/api/nodes/") && path.endsWith("/reveal")))) {
            String id = path.startsWith("/api/reveal/")
                    ? path.substring("/api/reveal/".length())
                    : path.substring("/api/nodes/".length(), path.length() - "/reveal".length());
            try { id = URLDecoder.decode(id, "UTF-8"); } catch (Exception ignored) {}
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
            String[] aiParsed = tryAiParseIngest(text);
            boolean usedAi = aiParsed != null;
            String[] parsed = usedAi ? aiParsed : parseSmartIngest(text);
            String title = parsed[0];
            String domain = parsed[1];
            String username = parsed[2];
            String password = parsed[3];
            String hint = maskIdentifier(username);

            String id = "acc_" + Long.toHexString(new SecureRandom().nextLong() & 0xffffffffffffL);
            JSONObject meta = new JSONObject();
            meta.put("title", title);
            meta.put("domain", domain);
            meta.put("identifierHint", hint);
            meta.put("notes", text);
            meta.put("source", "android");
            meta.put("sourceDetail", Build.MODEL + " (Android)");
            meta.put("lastSource", "android");
            meta.put("lastSourceDetail", Build.MODEL + " (Android)");
            meta.put("lastSourceAt", System.currentTimeMillis());
            meta.put("hasSecret", !username.isEmpty() || !password.isEmpty());

            JSONObject sec = new JSONObject();
            if (!username.isEmpty()) sec.put("username", username);
            if (!password.isEmpty()) sec.put("password", password);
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
            result.put("answer", (usedAi ? "AI 智能解析并保存「" : "已保存「") + title + "」" + (!hint.isEmpty() ? "（账号 " + hint : "（") + (!password.isEmpty() ? "，已提取密码）" : "，未识别到密码）"));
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

    private String[] tryAiParseIngest(String text) {
        try {
            if (rawVault == null || secretKey == null || !rawVault.has("aiConfigEnc") || rawVault.isNull("aiConfigEnc")) return null;
            JSONObject cfg = CryptoCompat.decryptAESGCM(secretKey, rawVault.getJSONObject("aiConfigEnc"));
            if (cfg == null || !cfg.optBoolean("enabled", false)) return null;
            String baseUrl = cfg.optString("baseUrl", "").trim().replaceAll("/+$", "");
            String apiKey = cfg.optString("apiKey", "").trim();
            String model = cfg.optString("model", "deepseek-chat").trim();
            if (baseUrl.isEmpty() || apiKey.isEmpty()) return null;

            JSONObject sysMsg = new JSONObject();
            sysMsg.put("role", "system");
            sysMsg.put("content", "你是密码本结构化解析器。从用户随口输入中提取账号信息，严格只输出 JSON：{\"title\":\"网站或应用名\",\"domain\":\"域名(可空)\",\"username\":\"账号/手机号/邮箱(可空)\",\"password\":\"密码(可空)\"}。不要输出任何解释或 markdown 代码块。");
            JSONObject userMsg = new JSONObject();
            userMsg.put("role", "user");
            userMsg.put("content", text);
            JSONArray msgs = new JSONArray();
            msgs.put(sysMsg);
            msgs.put(userMsg);
            JSONObject payload = new JSONObject();
            payload.put("model", model);
            payload.put("temperature", 0.1);
            payload.put("messages", msgs);

            HttpURLConnection conn = (HttpURLConnection) new URL(baseUrl + "/chat/completions").openConnection();
            conn.setRequestMethod("POST");
            conn.setConnectTimeout(5000);
            conn.setReadTimeout(9000);
            conn.setDoOutput(true);
            conn.setRequestProperty("Content-Type", "application/json; charset=utf-8");
            conn.setRequestProperty("Authorization", "Bearer " + apiKey);
            byte[] data = payload.toString().getBytes(StandardCharsets.UTF_8);
            try (OutputStream os = conn.getOutputStream()) { os.write(data); }
            if (conn.getResponseCode() < 200 || conn.getResponseCode() >= 300) return null;
            BufferedReader br = new BufferedReader(new InputStreamReader(conn.getInputStream(), StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder();
            String line;
            while ((line = br.readLine()) != null) sb.append(line);
            br.close();
            JSONObject resp = new JSONObject(sb.toString());
            String content = resp.getJSONArray("choices").getJSONObject(0).getJSONObject("message").getString("content").trim();
            content = content.replaceAll("^```(?:json)?\\s*", "").replaceAll("\\s*```$", "").trim();
            JSONObject obj = new JSONObject(content);
            String title = obj.optString("title", "").trim();
            if (title.isEmpty()) return null;
            return new String[]{
                    title.length() > 24 ? title.substring(0, 24) : title,
                    obj.optString("domain", "").trim().toLowerCase(),
                    obj.optString("username", "").trim(),
                    obj.optString("password", "").trim()
            };
        } catch (Exception ignored) {
            return null;
        }
    }

    private static String maskIdentifier(String raw) {
        String s = raw == null ? "" : raw.trim();
        if (s.isEmpty()) return "";
        if (s.matches("^1\\d{10}$")) return s.substring(0, 3) + "****" + s.substring(7);
        int at = s.indexOf('@');
        if (at > 0) {
            String u = s.substring(0, at);
            String d = s.substring(at + 1);
            String head = u.length() <= 2 ? u.substring(0, 1) : u.substring(0, 2);
            return head + "***@" + d;
        }
        if (s.length() > 8) return s.substring(0, 3) + "***" + s.substring(s.length() - 3);
        return s;
    }

    private static String[] parseSmartIngest(String text) {
        String norm = text.replace('：', ':').replace('，', ' ').replace(',', ' ').trim();
        String username = "";
        String password = "";

        // 1. 优先匹配「前缀标签」密码，且密码仅取合法 ASCII 字符（遇到中文如“是12306的新账号”自动截断）
        java.util.regex.Matcher mp = java.util.regex.Pattern.compile("(?:密码|口令|秘钥|密钥|pass(?:word)?|pwd|key)\\s*:?\\s*([A-Za-z0-9!@#$%^&*._+\\-=~?]+)", java.util.regex.Pattern.CASE_INSENSITIVE).matcher(norm);
        if (mp.find()) password = mp.group(1).trim();

        // 2. 匹配账号：支持「账号15709298119」和「125213账号 / 125213的账号」两种语序
        java.util.regex.Matcher muPre = java.util.regex.Pattern.compile("(?:账号|用户名|账户|邮箱|手机|user(?:name)?|account)\\s*:?\\s*([A-Za-z0-9._@+\\-]+)", java.util.regex.Pattern.CASE_INSENSITIVE).matcher(norm);
        if (muPre.find()) username = muPre.group(1).trim();
        if (username.isEmpty()) {
            java.util.regex.Matcher muSuf = java.util.regex.Pattern.compile("([A-Za-z0-9._@+\\-]{2,})\\s*(?:的)?(?:账号|用户名|账户|邮箱|手机)").matcher(norm);
            if (muSuf.find()) username = muSuf.group(1).trim();
        }

        // 3. 提取站点/应用名：先移除已提取的账号/密码片段，再从「是12306的新账号」或首词中提取
        String cleaned = norm
                .replaceAll("(?i)(?:密码|口令|秘钥|密钥|pass(?:word)?|pwd|key)\\s*:?\\s*[A-Za-z0-9!@#$%^&*._+\\-=~?]+", " ")
                .replaceAll("(?i)(?:账号|用户名|账户|邮箱|手机|user(?:name)?|account)\\s*:?\\s*[A-Za-z0-9._@+\\-]+", " ")
                .replaceAll("[A-Za-z0-9._@+\\-]{2,}\\s*(?:的)?(?:账号|用户名|账户|邮箱|手机)", " ")
                .trim();

        String title = "";
        java.util.regex.Matcher mt = java.util.regex.Pattern.compile("(?:是|在|为|属于|用于)\\s*([A-Za-z0-9\\u4e00-\\u9fa5._-]{2,24}?)(?:的?(?:新|旧)?(?:账号|账户|密码|网站|平台|App|系统)|$|\\s)").matcher(cleaned);
        if (mt.find()) title = mt.group(1).trim();

        String[] rest = cleaned.isEmpty() ? new String[0] : cleaned.split("\\s+");
        if (username.isEmpty() && rest.length >= 2) {
            for (int i = 0; i < rest.length; i++) {
                if (rest[i].contains("@") || rest[i].matches("^1\\d{10}$")) { username = rest[i]; break; }
            }
            if (username.isEmpty() && rest.length >= 3) username = rest[1];
        }
        if (password.isEmpty() && rest.length >= 3) {
            password = rest[rest.length - 1];
        }
        if (title.isEmpty()) {
            title = rest.length > 0 ? rest[0] : (text.split("[，,\\s]+")[0]);
        }
        if (title.length() > 24) title = title.substring(0, 24);
        String domain = "";
        String lowTitle = title.toLowerCase();
        if (lowTitle.contains(".") && !lowTitle.contains("@")) {
            domain = lowTitle.replaceAll("^https?://", "").replaceAll("^www\\.", "").split("/")[0];
        }
        return new String[]{title, domain, username, password};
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
        String fallback = "";
        try {
            Enumeration<NetworkInterface> ifaces = NetworkInterface.getNetworkInterfaces();
            while (ifaces != null && ifaces.hasMoreElements()) {
                NetworkInterface nif = ifaces.nextElement();
                if (!nif.isUp() || nif.isLoopback()) continue;
                String ifName = nif.getName() == null ? "" : nif.getName().toLowerCase();
                if (ifName.startsWith("tun") || ifName.startsWith("ppp") || ifName.startsWith("rmnet")
                        || ifName.startsWith("dummy") || ifName.startsWith("docker") || ifName.startsWith("veth")) {
                    continue;
                }
                Enumeration<InetAddress> addrs = nif.getInetAddresses();
                while (addrs.hasMoreElements()) {
                    InetAddress addr = addrs.nextElement();
                    if (addr instanceof Inet4Address && !addr.isLoopbackAddress()) {
                        String ip = addr.getHostAddress();
                        if (isPrivateLan(ip) && !ip.startsWith("127.")) {
                            if (ifName.startsWith("wlan") || ifName.startsWith("eth") || ifName.startsWith("ap")) {
                                return ip;
                            }
                            if (fallback.isEmpty()) fallback = ip;
                        }
                    }
                }
            }
        } catch (Exception ignored) {}
        return fallback;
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
