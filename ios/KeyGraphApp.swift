import UIKit
import WebKit
import LocalAuthentication
import CryptoKit
import CommonCrypto
import Darwin

// MARK: - CryptoCompat (aligned with Node & Android)
enum CryptoCompat {
    static func pbkdf2(password: String, salt: Data, iterations: Int = 120_000, keyLen: Int = 32) -> Data? {
        guard let pwData = password.data(using: .utf8) else { return nil }
        var derived = Data(count: keyLen)
        let status = derived.withUnsafeMutableBytes { outPtr in
            salt.withUnsafeBytes { saltPtr in
                pwData.withUnsafeBytes { pwPtr in
                    CCKeyDerivationPBKDF(
                        CCPBKDFAlgorithm(kCCPBKDF2),
                        pwPtr.baseAddress?.assumingMemoryBound(to: Int8.self), pwData.count,
                        saltPtr.baseAddress?.assumingMemoryBound(to: UInt8.self), salt.count,
                        CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256),
                        UInt32(iterations),
                        outPtr.baseAddress?.assumingMemoryBound(to: UInt8.self), keyLen
                    )
                }
            }
        }
        return status == kCCSuccess ? derived : nil
    }

    static func randomBytes(_ count: Int) -> Data {
        var bytes = [UInt8](repeating: 0, count: count)
        _ = SecRandomCopyBytes(kSecRandomDefault, count, &bytes)
        return Data(bytes)
    }

    static func generateSecretKey() -> String {
        let raw = randomBytes(10).map { String(format: "%02X", $0) }.joined()
        var parts: [String] = []
        var idx = raw.startIndex
        while idx < raw.endIndex {
            let next = raw.index(idx, offsetBy: 4, limitedBy: raw.endIndex) ?? raw.endIndex
            parts.append(String(raw[idx..<next]))
            idx = next
        }
        return "KG-" + parts.joined(separator: "-")
    }

    static func encryptAESGCM(key: Data, obj: [String: Any]) -> [String: String]? {
        guard let plain = try? JSONSerialization.data(withJSONObject: obj, options: []),
              let symKey = Optional(SymmetricKey(data: key)),
              let ivData = Optional(randomBytes(12)),
              let nonce = try? AES.GCM.Nonce(data: ivData),
              let sealed = try? AES.GCM.seal(plain, using: symKey, nonce: nonce) else { return nil }
        return [
            "iv": ivData.base64EncodedString(),
            "tag": sealed.tag.base64EncodedString(),
            "ct": sealed.ciphertext.base64EncodedString()
        ]
    }

    static func decryptAESGCM(key: Data, enc: [String: Any]?) -> [String: Any]? {
        guard let enc = enc,
              let ivStr = enc["iv"] as? String, let tagStr = enc["tag"] as? String, let ctStr = enc["ct"] as? String,
              let iv = Data(base64Encoded: ivStr), let tag = Data(base64Encoded: tagStr), let ct = Data(base64Encoded: ctStr),
              let nonce = try? AES.GCM.Nonce(data: iv),
              let box = try? AES.GCM.SealedBox(nonce: nonce, ciphertext: ct, tag: tag),
              let plain = try? AES.GCM.open(box, using: SymmetricKey(data: key)),
              let obj = try? JSONSerialization.jsonObject(with: plain) as? [String: Any] else { return nil }
        return obj
    }

    static func deriveKek(masterPassword: String, secretKey: String, salt: Data) -> Data? {
        let combined = "\(masterPassword)::\(secretKey.trimmingCharacters(in: .whitespacesAndNewlines).uppercased())"
        return pbkdf2(password: combined, salt: salt, iterations: 120_000, keyLen: 32)
    }

    static func createEnvelope(masterPassword: String, secretKey: String) -> (env: [String: Any], graphKey: Data, secretKey: Data)? {
        let salt = randomBytes(16)
        guard let kek = deriveKek(masterPassword: masterPassword, secretKey: secretKey, salt: salt) else { return nil }
        let gk = randomBytes(32)
        let sk = randomBytes(32)
        guard let wrapGk = encryptAESGCM(key: kek, obj: ["k": gk.base64EncodedString()]),
              let wrapSk = encryptAESGCM(key: kek, obj: ["k": sk.base64EncodedString()]) else { return nil }
        let env: [String: Any] = ["salt": salt.base64EncodedString(), "wrapGk": wrapGk, "wrapSk": wrapSk]
        return (env, gk, sk)
    }

    static func unlockEnvelope(env: [String: Any], masterPassword: String, secretKey: String) -> (Data, Data)? {
        guard let saltStr = env["salt"] as? String, let salt = Data(base64Encoded: saltStr),
              let kek = deriveKek(masterPassword: masterPassword, secretKey: secretKey, salt: salt),
              let gkObj = decryptAESGCM(key: kek, enc: env["wrapGk"] as? [String: Any]),
              let skObj = decryptAESGCM(key: kek, enc: env["wrapSk"] as? [String: Any]),
              let gkStr = gkObj["k"] as? String, let skStr = skObj["k"] as? String,
              let gk = Data(base64Encoded: gkStr), let sk = Data(base64Encoded: skStr) else { return nil }
        return (gk, sk)
    }
}

// MARK: - LocalVaultServer
final class LocalVaultServer {
    static let port: UInt16 = 4179
    private let docsDir: URL
    private let vaultURL: URL
    private let skURL: URL
    private let prefsURL: URL
    private let bioURL: URL
    private let peersURL: URL

    private var rawVault: [String: Any]?
    private var graphKey: Data?
    private var secretKey: Data?
    private var currentPairCode = ""
    private var trustedTokens = Set<String>()
    private var macTokens: [String: String] = [:]
    private var discoveredMacs: [String: [String: Any]] = [:]
    private var autoLockAway = false
    private var biometricEnabled = false
    private var lastMacHost = ""
    private var lastMacPort = 4178
    private var awayFailCount = 0
    private var listenFd: Int32 = -1
    private var running = false
    private let lock = NSLock()
    let deviceId = "ios_\(UIDevice.current.name.filter { $0.isLetter || $0.isNumber })"

    init() {
        docsDir = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
        vaultURL = docsDir.appendingPathComponent("vault.kg.json")
        skURL = docsDir.appendingPathComponent("sk_hint.dat")
        prefsURL = docsDir.appendingPathComponent("mobile_prefs.json")
        bioURL = docsDir.appendingPathComponent("bio_creds.json")
        peersURL = docsDir.appendingPathComponent("nearby_peers.json")
        loadPrefs()
        loadPeers()
    }

    func setPairCode(_ code: String) {
        lock.lock(); currentPairCode = code.trimmingCharacters(in: .whitespacesAndNewlines); lock.unlock()
    }

    func addDiscoveredMac(name: String, host: String, port: Int) {
        lock.lock()
        let key = "\(host):\(port)"
        discoveredMacs[key] = ["name": name, "host": host, "port": port, "paired": macTokens[key] != nil]
        lock.unlock()
    }

    func start() {
        guard !running else { return }
        listenFd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        guard listenFd >= 0 else { return }
        var yes: Int32 = 1
        setsockopt(listenFd, SOL_SOCKET, SO_REUSEADDR, &yes, socklen_t(MemoryLayout<Int32>.size))
        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = LocalVaultServer.port.bigEndian
        addr.sin_addr.s_addr = INADDR_ANY.bigEndian
        let bindRes = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(listenFd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bindRes == 0, Darwin.listen(listenFd, 32) == 0 else { close(listenFd); return }
        running = true

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self = self else { return }
            while self.running {
                var caddr = sockaddr_in()
                var clen = socklen_t(MemoryLayout<sockaddr_in>.size)
                let clientFd = withUnsafeMutablePointer(to: &caddr) {
                    $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                        Darwin.accept(self.listenFd, $0, &clen)
                    }
                }
                if clientFd >= 0 {
                    DispatchQueue.global(qos: .userInitiated).async {
                        self.handleClient(fd: clientFd)
                    }
                }
            }
        }

        DispatchQueue.global(qos: .background).async { [weak self] in
            guard let self = self else { return }
            while self.running {
                Thread.sleep(forTimeInterval: 12.0)
                self.checkMacAway()
            }
        }
    }

    private func checkMacAway() {
        lock.lock()
        let shouldCheck = (graphKey != nil && secretKey != nil && autoLockAway && !lastMacHost.isEmpty)
        let host = lastMacHost
        let port = lastMacPort
        lock.unlock()
        guard shouldCheck else { return }
        guard let url = URL(string: "http://\(host):\(port)/api/nearby/ping") else { return }
        var req = URLRequest(url: url, timeoutInterval: 2.0)
        req.httpMethod = "GET"
        let sem = DispatchSemaphore(value: 0)
        var ok = false
        URLSession.shared.dataTask(with: req) { _, resp, _ in
            if let http = resp as? HTTPURLResponse, http.statusCode == 200 { ok = true }
            sem.signal()
        }.resume()
        _ = sem.wait(timeout: .now() + 2.5)
        lock.lock()
        if ok { awayFailCount = 0 }
        else {
            awayFailCount += 1
            if awayFailCount >= 2 {
                graphKey = nil; secretKey = nil; awayFailCount = 0
            }
        }
        lock.unlock()
    }

    private func handleClient(fd: Int32) {
        defer { Darwin.close(fd) }
        var buf = [UInt8](repeating: 0, count: 65536)
        let n = Darwin.recv(fd, &buf, buf.count, 0)
        guard n > 0 else { return }
        let raw = Data(buf[0..<n])
        guard let headerEnd = raw.range(of: Data("\r\n\r\n".utf8)) else { return }
        let headerStr = String(data: raw[..<headerEnd.lowerBound], encoding: .utf8) ?? ""
        let lines = headerStr.components(separatedBy: "\r\n")
        guard let first = lines.first else { return }
        let parts = first.split(separator: " ")
        guard parts.count >= 2 else { return }
        let method = String(parts[0])
        let path = String(parts[1]).components(separatedBy: "?").first ?? "/"

        var contentLen = 0
        for l in lines {
            if l.lowercased().hasPrefix("content-length:") {
                contentLen = Int(l.dropFirst(15).trimmingCharacters(in: .whitespaces)) ?? 0
            }
        }
        var bodyData = Data(raw[headerEnd.upperBound...])
        while bodyData.count < contentLen {
            let m = Darwin.recv(fd, &buf, buf.count, 0)
            if m <= 0 { break }
            bodyData.append(contentsOf: buf[0..<m])
        }

        if method == "GET" && (path == "/" || path == "/mobile" || path == "/mobile.html") {
            if let htmlURL = Bundle.main.url(forResource: "mobile", withExtension: "html"),
               let html = try? Data(contentsOf: htmlURL) {
                sendRaw(fd: fd, status: 200, contentType: "text/html; charset=utf-8", data: html)
                return
            }
        }

        let bodyObj = (try? JSONSerialization.jsonObject(with: bodyData)) as? [String: Any] ?? [:]

        if path.hasPrefix("/api/nearby/") && path != "/api/nearby/discover-macs" && path != "/api/nearby/sync-mac" {
            let (code, obj) = handleNearby(path: path, body: bodyObj)
            sendJson(fd: fd, status: code, obj: obj)
            return
        }

        let (code, obj) = handleLocalApi(method: method, path: path, body: bodyObj)
        sendJson(fd: fd, status: code, obj: obj)
    }

    private func handleNearby(path: String, body: [String: Any]) -> (Int, [String: Any]) {
        if path == "/api/nearby/pair-ack" {
            let code = (body["pairCode"] as? String ?? "").trimmingCharacters(in: .whitespaces)
            lock.lock(); let expected = currentPairCode; lock.unlock()
            if expected.isEmpty || expected != code {
                return (403, ["ok": false, "error": "配对码不匹配"])
            }
            let tok = "tok_" + CryptoCompat.randomBytes(16).map { String(format: "%02x", $0) }.joined()
            lock.lock(); trustedTokens.insert(tok); savePeers(); lock.unlock()
            return (200, ["ok": true, "deviceId": deviceId, "name": "\(UIDevice.current.name) (iOS)", "platform": "iOS", "peerToken": tok])
        }
        let tok = body["peerToken"] as? String ?? ""
        lock.lock(); let valid = !tok.isEmpty && trustedTokens.contains(tok); lock.unlock()
        if !valid { return (401, ["error": "UNAUTHORIZED_PEER"]) }

        if path == "/api/nearby/snapshot" {
            let disk = rawVault ?? loadVaultFromDisk() ?? [:]
            return (200, [
                "deviceId": deviceId,
                "name": "\(UIDevice.current.name) (iOS)",
                "platform": "iOS",
                "nodes": disk["nodes"] ?? [],
                "edges": disk["edges"] ?? []
            ])
        }
        if path == "/api/nearby/apply" {
            var v = rawVault ?? loadVaultFromDisk() ?? ["schemaVersion": 1, "createdAt": Int(Date().timeIntervalSince1970 * 1000)]
            if let env = body["envelope"], v["envelope"] == nil { v["envelope"] = env }
            v["nodes"] = body["nodes"] ?? []
            v["edges"] = body["edges"] ?? []
            rawVault = v
            persistVault()
            return (200, ["ok": true])
        }
        return (404, ["error": "NOT_FOUND"])
    }

    private func handleLocalApi(method: String, path: String, body: [String: Any]) -> (Int, [String: Any]) {
        if method == "GET" && path == "/api/status" {
            let exists = FileManager.default.fileExists(atPath: vaultURL.path)
            let unlocked = (graphKey != nil && secretKey != nil && rawVault != nil)
            let hasSk = FileManager.default.fileExists(atPath: skURL.path)
            let bioOk = biometricEnabled && FileManager.default.fileExists(atPath: bioURL.path)
            return (200, ["exists": exists, "unlocked": unlocked, "hasSavedSk": hasSk, "biometricEnabled": bioOk, "autoLockAway": autoLockAway, "lastMacHost": lastMacHost])
        }
        if method == "GET" && path == "/api/nearby/discover-macs" {
            lock.lock(); let macs = Array(discoveredMacs.values); lock.unlock()
            return (200, ["ok": true, "macs": macs])
        }
        if method == "POST" && path == "/api/nearby/sync-mac" {
            let host = (body["host"] as? String ?? "").trimmingCharacters(in: .whitespaces)
            let port = body["port"] as? Int ?? 4178
            let pairCode = (body["pairCode"] as? String ?? "").trimmingCharacters(in: .whitespaces)
            let key = "\(host):\(port)"
            var tok = macTokens[key] ?? ""
            if tok.isEmpty {
                if pairCode.isEmpty { return (401, ["needPair": true, "error": "请输入 Mac 端 6 位配对码"]) }
                guard let ack = postJsonSync(url: "http://\(host):\(port)/api/nearby/pair-ack", body: ["pairCode": pairCode]),
                      let ok = ack["ok"] as? Bool, ok, let t = ack["peerToken"] as? String else {
                    return (403, ["error": "配对失败"])
                }
                tok = t
                macTokens[key] = tok
            }
            guard let snap = postJsonSync(url: "http://\(host):\(port)/api/nearby/snapshot", body: ["peerToken": tok]) else {
                return (502, ["error": "无法连接 Mac"])
            }
            var v = rawVault ?? loadVaultFromDisk() ?? ["schemaVersion": 1, "createdAt": Int(Date().timeIntervalSince1970 * 1000)]
            if let env = snap["envelope"], v["envelope"] == nil { v["envelope"] = env }
            let mergedN = mergeLww(local: v["nodes"] as? [[String: Any]] ?? [], remote: snap["nodes"] as? [[String: Any]] ?? [])
            let mergedE = mergeLww(local: v["edges"] as? [[String: Any]] ?? [], remote: snap["edges"] as? [[String: Any]] ?? [])
            v["nodes"] = mergedN; v["edges"] = mergedE
            rawVault = v; persistVault()
            _ = postJsonSync(url: "http://\(host):\(port)/api/nearby/apply", body: ["peerToken": tok, "nodes": mergedN, "edges": mergedE])
            lastMacHost = host; lastMacPort = port; awayFailCount = 0; savePrefs()
            let count = mergedN.filter { ($0["deleted"] as? Bool) != true }.count
            return (200, ["ok": true, "totalNodes": count])
        }
        if method == "POST" && path == "/api/mobile/prefs" {
            if let a = body["autoLockAway"] as? Bool { autoLockAway = a; awayFailCount = 0 }
            savePrefs()
            return (200, ["ok": true, "autoLockAway": autoLockAway])
        }
        if method == "POST" && path == "/api/vault/init" {
            let mp = body["masterPassword"] as? String ?? ""
            if mp.count < 4 { return (400, ["error": "主密码至少 4 位"]) }
            let sk = CryptoCompat.generateSecretKey()
            guard let (env, gk, sKey) = CryptoCompat.createEnvelope(masterPassword: mp, secretKey: sk) else {
                return (500, ["error": "加密初始化失败"])
            }
            graphKey = gk; secretKey = sKey
            rawVault = ["schemaVersion": 1, "createdAt": Int(Date().timeIntervalSince1970 * 1000), "envelope": env, "nodes": [], "edges": []]
            persistVault()
            try? sk.write(to: skURL, atomically: true, encoding: .utf8)
            return (200, ["ok": true, "secretKey": sk])
        }
        if method == "POST" && path == "/api/vault/unlock" {
            guard let disk = loadVaultFromDisk(), let env = disk["envelope"] as? [String: Any] else {
                return (404, ["error": "VAULT_NOT_FOUND"])
            }
            let mp = body["masterPassword"] as? String ?? ""
            var sk = (body["secretKey"] as? String ?? "").trimmingCharacters(in: .whitespaces)
            if sk.isEmpty { sk = (try? String(contentsOf: skURL, encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines)) ?? "" }
            guard let (gk, sKey) = CryptoCompat.unlockEnvelope(env: env, masterPassword: mp, secretKey: sk) else {
                return (400, ["error": "主密码或恢复密钥不正确"])
            }
            rawVault = disk; graphKey = gk; secretKey = sKey; awayFailCount = 0
            try? sk.write(to: skURL, atomically: true, encoding: .utf8)
            return (200, ["ok": true])
        }
        if method == "POST" && path == "/api/vault/biometric-unlock" {
            guard let disk = loadVaultFromDisk(), let env = disk["envelope"] as? [String: Any],
                  let bioData = try? Data(contentsOf: bioURL),
                  let creds = (try? JSONSerialization.jsonObject(with: bioData)) as? [String: Any],
                  let mp = creds["mp"] as? String,
                  let sk = try? String(contentsOf: skURL, encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines),
                  let (gk, sKey) = CryptoCompat.unlockEnvelope(env: env, masterPassword: mp, secretKey: sk) else {
                return (400, ["error": "指纹解锁失败，请使用主密码"])
            }
            rawVault = disk; graphKey = gk; secretKey = sKey; awayFailCount = 0
            return (200, ["ok": true])
        }
        if method == "POST" && path == "/api/vault/lock" {
            graphKey = nil; secretKey = nil
            return (200, ["ok": true])
        }

        guard let gk = graphKey, let sKey = secretKey, var v = rawVault else {
            return (401, ["error": "VAULT_LOCKED"])
        }

        if method == "POST" && path == "/api/vault/biometric-enroll" {
            let mp = body["masterPassword"] as? String ?? ""
            guard let env = v["envelope"] as? [String: Any],
                  let sk = try? String(contentsOf: skURL, encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines),
                  CryptoCompat.unlockEnvelope(env: env, masterPassword: mp, secretKey: sk) != nil,
                  let data = try? JSONSerialization.data(withJSONObject: ["mp": mp]) else {
                return (400, ["error": "主密码验证失败"])
            }
            try? data.write(to: bioURL)
            biometricEnabled = true; savePrefs()
            return (200, ["ok": true])
        }
        if method == "POST" && path == "/api/vault/biometric-disable" {
            try? FileManager.default.removeItem(at: bioURL)
            biometricEnabled = false; savePrefs()
            return (200, ["ok": true])
        }
        if method == "GET" && path == "/api/graph" {
            let rawNodes = v["nodes"] as? [[String: Any]] ?? []
            var outNodes: [[String: Any]] = []
            for rec in rawNodes {
                if (rec["deleted"] as? Bool) == true { continue }
                guard var meta = CryptoCompat.decryptAESGCM(key: gk, enc: rec["graphMetaEnc"] as? [String: Any]) else { continue }
                meta["id"] = rec["id"]
                meta["kind"] = rec["kind"] ?? "account"
                meta["createdAt"] = rec["createdAt"] ?? 0
                meta["updatedAt"] = rec["updatedAt"] ?? 0
                outNodes.append(meta)
            }
            return (200, ["graph": ["nodes": outNodes, "edges": []]])
        }
        if method == "POST" && path.hasPrefix("/api/nodes/") && path.hasSuffix("/reveal") {
            let id = String(path.dropFirst("/api/nodes/".count).dropLast("/reveal".count))
            let rawNodes = v["nodes"] as? [[String: Any]] ?? []
            for rec in rawNodes where (rec["id"] as? String) == id {
                let sec = CryptoCompat.decryptAESGCM(key: sKey, enc: rec["secretBlobEnc"] as? [String: Any]) ?? [:]
                return (200, ["secret": sec])
            }
            return (404, ["error": "NODE_NOT_FOUND"])
        }
        if method == "POST" && path == "/api/nodes" {
            let title = (body["title"] as? String ?? "").trimmingCharacters(in: .whitespaces)
            let domain = (body["domain"] as? String ?? "").trimmingCharacters(in: .whitespaces).lowercased()
            let secIn = body["secret"] as? [String: Any] ?? [:]
            let user = (secIn["username"] as? String ?? body["identifierHint"] as? String ?? "").trimmingCharacters(in: .whitespaces)
            let pass = secIn["password"] as? String ?? ""
            if title.isEmpty && user.isEmpty { return (400, ["error": "请填写名称或账号"]) }
            let now = Int(Date().timeIntervalSince1970 * 1000)
            let id = "acc_" + CryptoCompat.randomBytes(6).map { String(format: "%02x", $0) }.joined()
            let meta: [String: Any] = [
                "title": title.isEmpty ? user : title, "domain": domain, "identifierHint": user,
                "notes": body["notes"] as? String ?? "", "source": "ios",
                "sourceDetail": "\(UIDevice.current.name) (iOS)", "hasSecret": (!user.isEmpty || !pass.isEmpty)
            ]
            guard let metaEnc = CryptoCompat.encryptAESGCM(key: gk, obj: meta),
                  let secEnc = CryptoCompat.encryptAESGCM(key: sKey, obj: ["username": user, "password": pass]) else {
                return (500, ["error": "加密失败"])
            }
            let rec: [String: Any] = ["id": id, "kind": "account", "graphMetaEnc": metaEnc, "secretBlobEnc": secEnc, "createdAt": now, "updatedAt": now, "deleted": false]
            var nodes = v["nodes"] as? [[String: Any]] ?? []
            nodes.append(rec)
            v["nodes"] = nodes; rawVault = v; persistVault()
            return (200, ["ok": true, "node": ["id": id, "title": meta["title"] ?? ""]])
        }
        return (404, ["error": "NOT_FOUND"])
    }

    private func mergeLww(local: [[String: Any]], remote: [[String: Any]]) -> [[String: Any]] {
        var map: [String: [String: Any]] = [:]
        for item in local { if let id = item["id"] as? String { map[id] = item } }
        for item in remote {
            guard let id = item["id"] as? String else { continue }
            if let cur = map[id] {
                let ru = item["updatedAt"] as? Int64 ?? 0
                let lu = cur["updatedAt"] as? Int64 ?? 0
                if ru >= lu { map[id] = item }
            } else { map[id] = item }
        }
        return Array(map.values)
    }

    private func postJsonSync(url: String, body: [String: Any]) -> [String: Any]? {
        guard let u = URL(string: url), let bodyData = try? JSONSerialization.data(withJSONObject: body) else { return nil }
        var req = URLRequest(url: u, timeoutInterval: 8.0)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.httpBody = bodyData
        let sem = DispatchSemaphore(value: 0)
        var out: [String: Any]?
        URLSession.shared.dataTask(with: req) { data, _, _ in
            if let d = data, let obj = try? JSONSerialization.jsonObject(with: d) as? [String: Any] { out = obj }
            sem.signal()
        }.resume()
        _ = sem.wait(timeout: .now() + 9.0)
        return out
    }

    private func loadVaultFromDisk() -> [String: Any]? {
        guard let d = try? Data(contentsOf: vaultURL) else { return nil }
        return (try? JSONSerialization.jsonObject(with: d)) as? [String: Any]
    }
    private func persistVault() {
        guard let v = rawVault, let d = try? JSONSerialization.data(withJSONObject: v) else { return }
        try? d.write(to: vaultURL)
    }
    private func loadPrefs() {
        guard let d = try? Data(contentsOf: prefsURL), let p = (try? JSONSerialization.jsonObject(with: d)) as? [String: Any] else { return }
        autoLockAway = p["autoLockAway"] as? Bool ?? false
        biometricEnabled = p["biometricEnabled"] as? Bool ?? false
        lastMacHost = p["lastMacHost"] as? String ?? ""
        lastMacPort = p["lastMacPort"] as? Int ?? 4178
    }
    private func savePrefs() {
        let p: [String: Any] = ["autoLockAway": autoLockAway, "biometricEnabled": biometricEnabled, "lastMacHost": lastMacHost, "lastMacPort": lastMacPort]
        if let d = try? JSONSerialization.data(withJSONObject: p) { try? d.write(to: prefsURL) }
    }
    private func loadPeers() {
        guard let d = try? Data(contentsOf: peersURL), let arr = (try? JSONSerialization.jsonObject(with: d)) as? [String] else { return }
        trustedTokens = Set(arr)
    }
    private func savePeers() {
        if let d = try? JSONSerialization.data(withJSONObject: Array(trustedTokens)) { try? d.write(to: peersURL) }
    }
    private func sendJson(fd: Int32, status: Int, obj: [String: Any]) {
        let data = (try? JSONSerialization.data(withJSONObject: obj)) ?? Data("{}".utf8)
        sendRaw(fd: fd, status: status, contentType: "application/json; charset=utf-8", data: data)
    }
    private func sendRaw(fd: Int32, status: Int, contentType: String, data: Data) {
        let head = "HTTP/1.1 \(status) OK\r\nContent-Type: \(contentType)\r\nContent-Length: \(data.count)\r\nConnection: close\r\n\r\n"
        var payload = Data(head.utf8)
        payload.append(data)
        payload.withUnsafeBytes { ptr in
            if let base = ptr.baseAddress { _ = Darwin.send(fd, base, payload.count, 0) }
        }
    }
}

// MARK: - ViewController & AppDelegate
final class KeyGraphViewController: UIViewController, WKScriptMessageHandler, NetServiceBrowserDelegate, NetServiceDelegate {
    private var webView: WKWebView!
    private let server = LocalVaultServer()
    private var netService: NetService?
    private var browser: NetServiceBrowser?
    private var resolvingServices: [NetService] = []

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = UIColor(red: 250/255, green: 247/255, blue: 242/255, alpha: 1)
        server.start()
        startBonjour()

        let cfg = WKWebViewConfiguration()
        let ucc = WKUserContentController()
        ucc.add(self, name: "keygraph")
        let bridgeJS = """
        window.KeyGraphNearby = {
          setPairCode: function(c) { window.webkit.messageHandlers.keygraph.postMessage({action:'setPairCode', code: String(c||'')}); },
          copy: function(t) { window.webkit.messageHandlers.keygraph.postMessage({action:'copy', text: String(t||'')}); },
          isBiometricSupported: function() { return true; },
          promptBiometric: function() { window.webkit.messageHandlers.keygraph.postMessage({action:'promptBiometric'}); },
          promptDeviceAuth: function() { window.webkit.messageHandlers.keygraph.postMessage({action:'promptDeviceAuth'}); }
        };
        """
        ucc.addUserScript(WKUserScript(source: bridgeJS, injectionTime: .atDocumentStart, forMainFrameOnly: true))
        cfg.userContentController = ucc

        webView = WKWebView(frame: .zero, configuration: cfg)
        webView.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(webView)
        NSLayoutConstraint.activate([
            webView.topAnchor.constraint(equalTo: view.safeAreaLayoutGuide.topAnchor),
            webView.bottomAnchor.constraint(equalTo: view.bottomAnchor),
            webView.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            webView.trailingAnchor.constraint(equalTo: view.trailingAnchor)
        ])
        if let url = URL(string: "http://127.0.0.1:\(LocalVaultServer.port)/") {
            webView.load(URLRequest(url: url))
        }
    }

    func userContentController(_ userContentController: WKUserContentController, didReceive message: WKScriptMessage) {
        guard let body = message.body as? [String: Any], let action = body["action"] as? String else { return }
        if action == "setPairCode" {
            server.setPairCode(body["code"] as? String ?? "")
        } else if action == "copy" {
            UIPasteboard.general.string = body["text"] as? String ?? ""
        } else if action == "promptBiometric" || action == "promptDeviceAuth" {
            let ctx = LAContext()
            var err: NSError?
            let policy: LAPolicy = (action == "promptDeviceAuth") ? .deviceOwnerAuthentication : .deviceOwnerAuthenticationWithBiometrics
            let cbFn = (action == "promptDeviceAuth") ? "onDeviceAuthResult" : "onAndroidBioResult"
            if ctx.canEvaluatePolicy(policy, error: &err) {
                ctx.evaluatePolicy(policy, localizedReason: "验证手机密码、面容或触控 ID 以进入 KeyGraph") { [weak self] ok, _ in
                    DispatchQueue.main.async {
                        self?.webView.evaluateJavaScript("window.\(cbFn) && window.\(cbFn)(\(ok ? "true" : "false"))", completionHandler: nil)
                    }
                }
            } else if action == "promptDeviceAuth" {
                DispatchQueue.main.async { [weak self] in
                    self?.webView.evaluateJavaScript("window.onDeviceAuthResult && window.onDeviceAuthResult(true)", completionHandler: nil)
                }
            }
        }
    }

    private func startBonjour() {
        netService = NetService(domain: "local.", type: "_keygraph._tcp.", name: "KeyGraph-\(UIDevice.current.name)", port: Int32(LocalVaultServer.port))
        netService?.publish()
        browser = NetServiceBrowser()
        browser?.delegate = self
        browser?.searchForServices(ofType: "_keygraph._tcp.", inDomain: "local.")
    }

    func netServiceBrowser(_ browser: NetServiceBrowser, didFind service: NetService, moreComing: Bool) {
        if service.name.contains(UIDevice.current.name) { return }
        resolvingServices.append(service)
        service.delegate = self
        service.resolve(withTimeout: 5.0)
    }

    func netServiceDidResolveAddress(_ sender: NetService) {
        guard let addrs = sender.addresses else { return }
        for addrData in addrs {
            addrData.withUnsafeBytes { ptr in
                guard let sa = ptr.baseAddress?.assumingMemoryBound(to: sockaddr.self) else { return }
                if sa.pointee.sa_family == sa_family_t(AF_INET) {
                    var sin = ptr.baseAddress!.assumingMemoryBound(to: sockaddr_in.self).pointee
                    var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
                    inet_ntop(AF_INET, &sin.sin_addr, &buf, socklen_t(INET_ADDRSTRLEN))
                    let ip = String(cString: buf)
                    server.addDiscoveredMac(name: sender.name, host: ip, port: sender.port)
                }
            }
        }
    }
}

@main
final class AppDelegate: UIResponder, UIApplicationDelegate {
    var window: UIWindow?
    func application(_ application: UIApplication, didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?) -> Bool {
        let w = UIWindow(frame: UIScreen.main.bounds)
        w.rootViewController = KeyGraphViewController()
        w.makeKeyAndVisible()
        self.window = w
        return true
    }
}
