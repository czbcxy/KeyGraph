import UIKit
import WebKit
import LocalAuthentication
import CryptoKit
import CommonCrypto
import Darwin

// MARK: - CryptoCompat (aligned with Node & Android)
enum CryptoCompat {
    static func pbkdf2Data(password: Data, salt: Data, iterations: Int, keyLen: Int) -> Data? {
        var derived = Data(count: keyLen)
        let status = derived.withUnsafeMutableBytes { outPtr in
            salt.withUnsafeBytes { saltPtr in
                password.withUnsafeBytes { pwPtr in
                    CCKeyDerivationPBKDF(
                        CCPBKDFAlgorithm(kCCPBKDF2),
                        pwPtr.baseAddress?.assumingMemoryBound(to: Int8.self), password.count,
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

    static func pbkdf2(password: String, salt: Data, iterations: Int = 120_000, keyLen: Int = 32) -> Data? {
        guard let pwData = password.data(using: .utf8) else { return nil }
        return pbkdf2Data(password: pwData, salt: salt, iterations: iterations, keyLen: keyLen)
    }

    private static func salsa20_8(_ B: inout [UInt32]) {
        var x = B
        func rotl(_ a: UInt32, _ b: UInt32) -> UInt32 { (a << b) | (a >> (32 - b)) }
        for _ in 0..<4 {
            x[4] ^= rotl(x[0] &+ x[12], 7);  x[8] ^= rotl(x[4] &+ x[0], 9);   x[12] ^= rotl(x[8] &+ x[4], 13);  x[0] ^= rotl(x[12] &+ x[8], 18)
            x[9] ^= rotl(x[5] &+ x[1], 7);   x[13] ^= rotl(x[9] &+ x[5], 9);  x[1] ^= rotl(x[13] &+ x[9], 13);  x[5] ^= rotl(x[1] &+ x[13], 18)
            x[14] ^= rotl(x[10] &+ x[6], 7); x[2] ^= rotl(x[14] &+ x[10], 9); x[6] ^= rotl(x[2] &+ x[14], 13);  x[10] ^= rotl(x[6] &+ x[2], 18)
            x[3] ^= rotl(x[15] &+ x[11], 7); x[7] ^= rotl(x[3] &+ x[15], 9);  x[11] ^= rotl(x[7] &+ x[3], 13);  x[15] ^= rotl(x[11] &+ x[7], 18)
            x[1] ^= rotl(x[0] &+ x[3], 7);   x[2] ^= rotl(x[1] &+ x[0], 9);   x[3] ^= rotl(x[2] &+ x[1], 13);   x[0] ^= rotl(x[3] &+ x[2], 18)
            x[6] ^= rotl(x[5] &+ x[4], 7);   x[7] ^= rotl(x[6] &+ x[5], 9);   x[4] ^= rotl(x[7] &+ x[6], 13);   x[5] ^= rotl(x[4] &+ x[7], 18)
            x[11] ^= rotl(x[10] &+ x[9], 7); x[8] ^= rotl(x[11] &+ x[10], 9); x[9] ^= rotl(x[8] &+ x[11], 13);  x[10] ^= rotl(x[9] &+ x[8], 18)
            x[12] ^= rotl(x[15] &+ x[14], 7);x[13] ^= rotl(x[12] &+ x[15], 9);x[14] ^= rotl(x[13] &+ x[12], 13);x[15] ^= rotl(x[14] &+ x[13], 18)
        }
        for i in 0..<16 { B[i] = B[i] &+ x[i] }
    }

    private static func blockMix(_ B: [UInt32], _ Y: inout [UInt32], r: Int) {
        var X = Array(B[((2 * r - 1) * 16)..<(2 * r * 16)])
        for i in 0..<(2 * r) {
            let base = i * 16
            for j in 0..<16 { X[j] ^= B[base + j] }
            salsa20_8(&X)
            let outBase = (i / 2 + (i % 2) * r) * 16
            for j in 0..<16 { Y[outBase + j] = X[j] }
        }
    }

    static func scrypt(password: Data, salt: Data, N: Int = 16384, r: Int = 8, p: Int = 1, dkLen: Int = 32) -> Data? {
        let blockSize = 128 * r
        guard let bData = pbkdf2Data(password: password, salt: salt, iterations: 1, keyLen: p * blockSize) else { return nil }
        var bBytes = [UInt8](bData)
        let wordCount = blockSize / 4
        var V = [UInt32](repeating: 0, count: N * wordCount)
        var X = [UInt32](repeating: 0, count: wordCount)
        var Y = [UInt32](repeating: 0, count: wordCount)

        for pIdx in 0..<p {
            let off = pIdx * blockSize
            for i in 0..<wordCount {
                let b = off + i * 4
                X[i] = UInt32(bBytes[b]) | (UInt32(bBytes[b+1]) << 8) | (UInt32(bBytes[b+2]) << 16) | (UInt32(bBytes[b+3]) << 24)
            }
            for i in 0..<N {
                V.replaceSubrange((i * wordCount)..<((i + 1) * wordCount), with: X)
                blockMix(X, &Y, r: r)
                swap(&X, &Y)
            }
            for _ in 0..<N {
                let j = Int(X[(2 * r - 1) * 16] & UInt32(N - 1))
                let vBase = j * wordCount
                for k in 0..<wordCount { X[k] ^= V[vBase + k] }
                blockMix(X, &Y, r: r)
                swap(&X, &Y)
            }
            for i in 0..<wordCount {
                let b = off + i * 4
                bBytes[b]   = UInt8(X[i] & 0xff)
                bBytes[b+1] = UInt8((X[i] >> 8) & 0xff)
                bBytes[b+2] = UInt8((X[i] >> 16) & 0xff)
                bBytes[b+3] = UInt8((X[i] >> 24) & 0xff)
            }
        }
        return pbkdf2Data(password: password, salt: Data(bBytes), iterations: 1, keyLen: dkLen)
    }

    private static func dataFromHex(_ hex: String) -> Data? {
        let chars = Array(hex)
        guard chars.count % 2 == 0 else { return nil }
        var out = Data(capacity: chars.count / 2)
        var i = 0
        while i < chars.count {
            guard let byte = UInt8(String(chars[i...i+1]), radix: 16) else { return nil }
            out.append(byte)
            i += 2
        }
        return out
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
        guard let pwData = combined.data(using: .utf8) else { return nil }
        return scrypt(password: pwData, salt: salt)
    }

    static func createEnvelope(masterPassword: String, secretKey: String) -> (env: [String: Any], graphKey: Data, secretKey: Data)? {
        let gk = randomBytes(32)
        let sk = randomBytes(32)
        guard let env = wrapKeys(masterPassword: masterPassword, secretKey: secretKey, graphKey: gk, secretKeyData: sk) else { return nil }
        return (env, gk, sk)
    }

    static func wrapKeys(masterPassword: String, secretKey: String, graphKey gk: Data, secretKeyData sk: Data) -> [String: Any]? {
        let salt = randomBytes(16)
        let saltHex = salt.map { String(format: "%02x", $0) }.joined()
        guard let kek = deriveKek(masterPassword: masterPassword, secretKey: secretKey, salt: salt),
              let wrapGk = encryptAESGCM(key: kek, obj: ["k": gk.base64EncodedString()]),
              let wrapSk = encryptAESGCM(key: kek, obj: ["k": sk.base64EncodedString()]) else { return nil }
        return [
            "version": 1,
            "kdf": "scrypt",
            "salt": saltHex,
            "wrappedGraphKey": wrapGk,
            "wrappedSecretKey": wrapSk
        ]
    }

    static func unlockEnvelope(env: [String: Any], masterPassword: String, secretKey: String) -> (Data, Data)? {
        guard let saltStr = env["salt"] as? String else { return nil }
        if let wg = env["wrappedGraphKey"] as? [String: Any],
           let ws = env["wrappedSecretKey"] as? [String: Any],
           let salt = dataFromHex(saltStr),
           let kek = deriveKek(masterPassword: masterPassword, secretKey: secretKey, salt: salt),
           let gkObj = decryptAESGCM(key: kek, enc: wg),
           let skObj = decryptAESGCM(key: kek, enc: ws),
           let gkStr = gkObj["k"] as? String, let skStr = skObj["k"] as? String,
           let gk = Data(base64Encoded: gkStr), let sk = Data(base64Encoded: skStr) {
            return (gk, sk)
        }
        // Fallback for legacy iOS pbkdf2 vaults
        guard let salt = Data(base64Encoded: saltStr),
              let kek = pbkdf2(password: "\(masterPassword)::\(secretKey.trimmingCharacters(in: .whitespacesAndNewlines).uppercased())", salt: salt),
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
    private let macPeersURL: URL

    private var rawVault: [String: Any]?
    private var graphKey: Data?
    private var secretKey: Data?
    private var currentPairCode = ""
    private var currentMasterPassword = ""
    private var trustedTokens = Set<String>()
    private var macTokens: [String: String] = [:]
    private var pendingPairRequests: [String: [String: Any]] = [:]
    private var discoveredMacs: [String: [String: Any]] = [:]
    private var autoLockAway = false
    private var biometricEnabled = false
    private var biometricExplicitlyDisabled = false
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
        macPeersURL = docsDir.appendingPathComponent("mac_peers.json")
        loadPrefs()
        loadPeers()
        loadMacTokens()
    }

    private func loadMacTokens() {
        guard let d = try? Data(contentsOf: macPeersURL),
              let obj = (try? JSONSerialization.jsonObject(with: d)) as? [String: String] else { return }
        macTokens = obj
    }

    private func saveMacTokens() {
        guard let d = try? JSONSerialization.data(withJSONObject: macTokens) else { return }
        try? d.write(to: macPeersURL)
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
        Darwin.signal(SIGPIPE, SIG_IGN)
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

        if path.hasPrefix("/api/nearby/") && path != "/api/nearby/discover-macs" && path != "/api/nearby/sync-mac" && path != "/api/nearby/preview-mac" && path != "/api/nearby/pending-pair" && path != "/api/nearby/pair-decision" {
            let (code, obj) = handleNearby(path: path, body: bodyObj)
            sendJson(fd: fd, status: code, obj: obj)
            return
        }

        let (code, obj) = handleLocalApi(method: method, path: path, body: bodyObj)
        sendJson(fd: fd, status: code, obj: obj)
    }

    private func handleNearby(path: String, body: [String: Any]) -> (Int, [String: Any]) {
        if path == "/api/nearby/pair-request" {
            let reqId = (body["reqId"] as? String).flatMap { $0.isEmpty ? nil : $0 } ?? "req_\(Int(Date().timeIntervalSince1970 * 1000))"
            let item: [String: Any] = [
                "reqId": reqId,
                "deviceId": body["deviceId"] as? String ?? "",
                "name": body["name"] as? String ?? "Mac 设备",
                "platform": body["platform"] as? String ?? "macOS",
                "status": "pending",
                "peerToken": "",
                "createdAt": Int(Date().timeIntervalSince1970 * 1000)
            ]
            lock.lock(); pendingPairRequests[reqId] = item; lock.unlock()
            return (200, ["ok": true, "pending": true, "reqId": reqId])
        }
        if path == "/api/nearby/pair-status" {
            let reqId = body["reqId"] as? String ?? ""
            lock.lock(); let item = pendingPairRequests[reqId]; lock.unlock()
            guard let item = item else { return (200, ["status": "expired"]) }
            return (200, [
                "status": item["status"] ?? "pending",
                "peerToken": item["peerToken"] ?? "",
                "deviceId": deviceId,
                "name": "\(UIDevice.current.name) (iOS)",
                "platform": "iOS"
            ])
        }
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
            var outObj: [String: Any] = [
                "deviceId": deviceId,
                "name": "\(UIDevice.current.name) (iOS)",
                "platform": "iOS",
                "nodes": disk["nodes"] ?? [],
                "edges": disk["edges"] ?? []
            ]
            if let gk = graphKey, let sk = secretKey {
                outObj["vaultKeys"] = ["gk": gk.base64EncodedString(), "sk": sk.base64EncodedString()]
            }
            if let aiEnc = disk["aiConfigEnc"] {
                outObj["aiConfigEnc"] = aiEnc
            }
            return (200, outObj)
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
            return (200, [
                "exists": exists, "unlocked": unlocked, "hasSavedSk": hasSk,
                "biometricEnabled": bioOk, "autoLockAway": autoLockAway, "lastMacHost": lastMacHost,
                "deviceId": deviceId, "deviceName": "\(UIDevice.current.name) (iOS)", "platform": "iOS"
            ])
        }
        if method == "GET" && path == "/api/nearby/pending-pair" {
            let now = Int(Date().timeIntervalSince1970 * 1000)
            var out: [[String: Any]] = []
            lock.lock()
            for (k, item) in pendingPairRequests {
                if now - (item["createdAt"] as? Int ?? 0) > 120_000 {
                    pendingPairRequests.removeValue(forKey: k)
                    continue
                }
                if (item["status"] as? String) == "pending" { out.append(item) }
            }
            lock.unlock()
            return (200, ["ok": true, "pending": out])
        }
        if method == "POST" && path == "/api/nearby/pair-decision" {
            let reqId = body["reqId"] as? String ?? ""
            let approve = body["approve"] as? Bool ?? false
            lock.lock()
            guard var item = pendingPairRequests[reqId] else {
                lock.unlock()
                return (200, ["ok": false, "error": "配对请求已过期"])
            }
            if !approve {
                item["status"] = "rejected"
                pendingPairRequests[reqId] = item
                lock.unlock()
                return (200, ["ok": true, "status": "rejected"])
            }
            let tok = "tok_" + CryptoCompat.randomBytes(16).map { String(format: "%02x", $0) }.joined()
            trustedTokens.insert(tok); savePeers()
            item["peerToken"] = tok
            item["status"] = "approved"
            pendingPairRequests[reqId] = item
            lock.unlock()
            return (200, ["ok": true, "status": "approved"])
        }
        if method == "GET" && path == "/api/nearby/discover-macs" {
            scanSubnetForMacs()
            lock.lock(); let macs = Array(discoveredMacs.values); lock.unlock()
            return (200, ["ok": true, "macs": macs])
        }
        if method == "POST" && path == "/api/nearby/preview-mac" {
            let host = (body["host"] as? String ?? "").trimmingCharacters(in: .whitespaces)
            let port = body["port"] as? Int ?? 4178
            let pairCode = (body["pairCode"] as? String ?? "").trimmingCharacters(in: .whitespaces)
            let key = "\(host):\(port)"
            var tok = macTokens[key] ?? ""
            if tok.isEmpty {
                let phoneTok = "tok_" + CryptoCompat.randomBytes(16).map { String(format: "%02x", $0) }.joined()
                if !pairCode.isEmpty {
                    let pairBody: [String: Any] = [
                        "pairCode": pairCode,
                        "deviceId": deviceId,
                        "name": "\(UIDevice.current.name) (iOS)",
                        "platform": "iOS",
                        "port": Int(LocalVaultServer.port),
                        "phoneToken": phoneTok
                    ]
                    guard let ack = postJsonSync(url: "http://\(host):\(port)/api/nearby/pair-ack", body: pairBody),
                          let ok = ack["ok"] as? Bool, ok, let t = ack["peerToken"] as? String else {
                        return (403, ["error": "配对失败"])
                    }
                    tok = t
                } else {
                    let reqId = "req_\(Int(Date().timeIntervalSince1970 * 1000))"
                    let reqBody: [String: Any] = [
                        "reqId": reqId,
                        "deviceId": deviceId,
                        "name": "\(UIDevice.current.name) (iOS)",
                        "platform": "iOS",
                        "port": Int(LocalVaultServer.port),
                        "phoneToken": phoneTok
                    ]
                    guard let rq = postJsonSync(url: "http://\(host):\(port)/api/nearby/pair-request", body: reqBody),
                          (rq["ok"] as? Bool) == true else {
                        return (403, ["error": "发起配对请求失败"])
                    }
                    let deadline = Date().addingTimeInterval(35.0)
                    while Date() < deadline {
                        Thread.sleep(forTimeInterval: 0.7)
                        if let st = postJsonSync(url: "http://\(host):\(port)/api/nearby/pair-status", body: ["reqId": reqId]) {
                            let status = st["status"] as? String ?? ""
                            if status == "approved", let t = st["peerToken"] as? String, !t.isEmpty {
                                tok = t; break
                            }
                            if status == "rejected" {
                                return (403, ["error": "Mac 端已拒绝配对请求"])
                            }
                        }
                    }
                    if tok.isEmpty { return (408, ["error": "等待 Mac 端确认配对超时，请重试"]) }
                }
                lock.lock(); trustedTokens.insert(phoneTok); savePeers(); lock.unlock()
                macTokens[key] = tok; saveMacTokens()
            }
            guard let snap = postJsonSync(url: "http://\(host):\(port)/api/nearby/snapshot", body: ["peerToken": tok]) else {
                return (502, ["error": "无法连接 Mac"])
            }
            if let err = snap["error"] as? String, err == "UNAUTHORIZED_PEER" {
                macTokens.removeValue(forKey: key); saveMacTokens()
                return (401, ["needPair": true, "error": "Mac 配对已过期，请输入 6 位配对码"])
            }
            lastMacHost = host; lastMacPort = port; savePrefs()
            var gotRecoveryKey = false
            if let rk = snap["recoveryKey"] as? String, !rk.trimmingCharacters(in: .whitespaces).isEmpty {
                try? rk.trimmingCharacters(in: .whitespaces).write(to: skURL, atomically: true, encoding: .utf8)
                gotRecoveryKey = true
            }
            var v = rawVault ?? loadVaultFromDisk() ?? ["schemaVersion": 1, "createdAt": Int(Date().timeIntervalSince1970 * 1000)]
            if let env = snap["envelope"], v["envelope"] == nil {
                v["envelope"] = env
                rawVault = v
                persistVault()
            }
            let localNodes = (v["nodes"] as? [[String: Any]] ?? []).filter { ($0["deleted"] as? Bool) != true }
            let remoteNodes = (snap["nodes"] as? [[String: Any]] ?? []).filter { ($0["deleted"] as? Bool) != true }
            let localIds = Set(localNodes.compactMap { $0["id"] as? String })
            let remoteIds = Set(remoteNodes.compactMap { $0["id"] as? String })
            let mergeCount = localIds.symmetricDifference(remoteIds).count
            return (200, [
                "ok": true,
                "phoneCount": localNodes.count,
                "macCount": remoteNodes.count,
                "mergeCount": mergeCount,
                "gotRecoveryKey": gotRecoveryKey
            ])
        }
        if method == "POST" && path == "/api/nearby/sync-mac" {
            let host = (body["host"] as? String ?? "").trimmingCharacters(in: .whitespaces)
            let port = body["port"] as? Int ?? 4178
            let pairCode = (body["pairCode"] as? String ?? "").trimmingCharacters(in: .whitespaces)
            let key = "\(host):\(port)"
            var tok = macTokens[key] ?? ""
            if tok.isEmpty {
                let phoneTok = "tok_" + CryptoCompat.randomBytes(16).map { String(format: "%02x", $0) }.joined()
                if !pairCode.isEmpty {
                    let pairBody: [String: Any] = [
                        "pairCode": pairCode,
                        "deviceId": deviceId,
                        "name": "\(UIDevice.current.name) (iOS)",
                        "platform": "iOS",
                        "port": Int(LocalVaultServer.port),
                        "phoneToken": phoneTok
                    ]
                    guard let ack = postJsonSync(url: "http://\(host):\(port)/api/nearby/pair-ack", body: pairBody),
                          let ok = ack["ok"] as? Bool, ok, let t = ack["peerToken"] as? String else {
                        return (403, ["error": "配对失败"])
                    }
                    tok = t
                } else {
                    let reqId = "req_\(Int(Date().timeIntervalSince1970 * 1000))"
                    let reqBody: [String: Any] = [
                        "reqId": reqId,
                        "deviceId": deviceId,
                        "name": "\(UIDevice.current.name) (iOS)",
                        "platform": "iOS",
                        "port": Int(LocalVaultServer.port),
                        "phoneToken": phoneTok
                    ]
                    guard let rq = postJsonSync(url: "http://\(host):\(port)/api/nearby/pair-request", body: reqBody),
                          (rq["ok"] as? Bool) == true else {
                        return (403, ["error": "发起配对请求失败"])
                    }
                    let deadline = Date().addingTimeInterval(35.0)
                    while Date() < deadline {
                        Thread.sleep(forTimeInterval: 0.7)
                        if let st = postJsonSync(url: "http://\(host):\(port)/api/nearby/pair-status", body: ["reqId": reqId]) {
                            let status = st["status"] as? String ?? ""
                            if status == "approved", let t = st["peerToken"] as? String, !t.isEmpty {
                                tok = t; break
                            }
                            if status == "rejected" {
                                return (403, ["error": "Mac 端已拒绝配对请求"])
                            }
                        }
                    }
                    if tok.isEmpty { return (408, ["error": "等待 Mac 端确认配对超时，请重试"]) }
                }
                lock.lock(); trustedTokens.insert(phoneTok); savePeers(); lock.unlock()
                macTokens[key] = tok; saveMacTokens()
            }
            guard let snap = postJsonSync(url: "http://\(host):\(port)/api/nearby/snapshot", body: ["peerToken": tok]) else {
                return (502, ["error": "无法连接 Mac"])
            }
            if let err = snap["error"] as? String, err == "UNAUTHORIZED_PEER" {
                macTokens.removeValue(forKey: key); saveMacTokens()
                return (401, ["needPair": true, "error": "Mac 配对已过期，请输入 6 位配对码"])
            }
            var gotRecoveryKey = false
            if let rk = snap["recoveryKey"] as? String, !rk.trimmingCharacters(in: .whitespaces).isEmpty {
                try? rk.trimmingCharacters(in: .whitespaces).write(to: skURL, atomically: true, encoding: .utf8)
                gotRecoveryKey = true
            }
            var v = rawVault ?? loadVaultFromDisk() ?? ["schemaVersion": 1, "createdAt": Int(Date().timeIntervalSince1970 * 1000)]
            if let vk = snap["vaultKeys"] as? [String: Any],
               let gkStr = vk["gk"] as? String, let skStr = vk["sk"] as? String,
               let syncedGk = Data(base64Encoded: gkStr), let syncedSk = Data(base64Encoded: skStr) {
                if let oldGk = graphKey, let oldSk = secretKey, (oldGk != syncedGk || oldSk != syncedSk) {
                    if var oldNodes = v["nodes"] as? [[String: Any]] {
                        for i in 0..<oldNodes.count {
                            if let mEnc = oldNodes[i]["graphMetaEnc"] as? [String: Any],
                               let meta = CryptoCompat.decryptAESGCM(key: oldGk, enc: mEnc),
                               let re = CryptoCompat.encryptAESGCM(key: syncedGk, obj: meta) {
                                oldNodes[i]["graphMetaEnc"] = re
                            }
                            if let sEnc = oldNodes[i]["secretBlobEnc"] as? [String: Any],
                               let sec = CryptoCompat.decryptAESGCM(key: oldSk, enc: sEnc),
                               let re = CryptoCompat.encryptAESGCM(key: syncedSk, obj: sec) {
                                oldNodes[i]["secretBlobEnc"] = re
                            }
                        }
                        v["nodes"] = oldNodes
                    }
                    if var oldEdges = v["edges"] as? [[String: Any]] {
                        for i in 0..<oldEdges.count {
                            if let mEnc = oldEdges[i]["graphMetaEnc"] as? [String: Any],
                               let meta = CryptoCompat.decryptAESGCM(key: oldGk, enc: mEnc),
                               let re = CryptoCompat.encryptAESGCM(key: syncedGk, obj: meta) {
                                oldEdges[i]["graphMetaEnc"] = re
                            }
                        }
                        v["edges"] = oldEdges
                    }
                }
                graphKey = syncedGk
                secretKey = syncedSk
                if !currentMasterPassword.isEmpty,
                   let newEnv = CryptoCompat.wrapKeys(masterPassword: currentMasterPassword, secretKey: "", graphKey: syncedGk, secretKeyData: syncedSk) {
                    v["envelope"] = newEnv
                    try? "".write(to: skURL, atomically: true, encoding: .utf8)
                } else if let macEnv = snap["envelope"] {
                    v["envelope"] = macEnv
                }
            } else if let macEnv = snap["envelope"] as? [String: Any] {
                if v["envelope"] == nil {
                    v["envelope"] = macEnv
                } else if let localEnv = v["envelope"] as? [String: Any],
                          let macSalt = macEnv["salt"] as? String, !macSalt.isEmpty,
                          let localSalt = localEnv["salt"] as? String, macSalt != localSalt,
                          !currentMasterPassword.isEmpty {
                    let recKey = (snap["recoveryKey"] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
                    let unlocked = CryptoCompat.unlockEnvelope(env: macEnv, masterPassword: currentMasterPassword, secretKey: "")
                        ?? (!recKey.isEmpty ? CryptoCompat.unlockEnvelope(env: macEnv, masterPassword: currentMasterPassword, secretKey: recKey) : nil)
                    guard let (newGk, newSk) = unlocked else {
                        return (400, ["error": "Mac 端主密码与本机不一致，请确保两端使用相同主密码"])
                    }
                    if let oldGk = graphKey, let oldSk = secretKey {
                        if var oldNodes = v["nodes"] as? [[String: Any]] {
                            for i in 0..<oldNodes.count {
                                if let mEnc = oldNodes[i]["graphMetaEnc"] as? [String: Any],
                                   let meta = CryptoCompat.decryptAESGCM(key: oldGk, enc: mEnc),
                                   let re = CryptoCompat.encryptAESGCM(key: newGk, obj: meta) {
                                    oldNodes[i]["graphMetaEnc"] = re
                                }
                                if let sEnc = oldNodes[i]["secretBlobEnc"] as? [String: Any],
                                   let sec = CryptoCompat.decryptAESGCM(key: oldSk, enc: sEnc),
                                   let re = CryptoCompat.encryptAESGCM(key: newSk, obj: sec) {
                                    oldNodes[i]["secretBlobEnc"] = re
                                }
                            }
                            v["nodes"] = oldNodes
                        }
                        if var oldEdges = v["edges"] as? [[String: Any]] {
                            for i in 0..<oldEdges.count {
                                if let mEnc = oldEdges[i]["graphMetaEnc"] as? [String: Any],
                                   let meta = CryptoCompat.decryptAESGCM(key: oldGk, enc: mEnc),
                                   let re = CryptoCompat.encryptAESGCM(key: newGk, obj: meta) {
                                    oldEdges[i]["graphMetaEnc"] = re
                                }
                            }
                            v["edges"] = oldEdges
                        }
                    }
                    v["envelope"] = macEnv
                    graphKey = newGk
                    secretKey = newSk
                }
            }
            let localAll = v["nodes"] as? [[String: Any]] ?? []
            let remoteAll = snap["nodes"] as? [[String: Any]] ?? []
            let phoneBefore = localAll.filter { ($0["deleted"] as? Bool) != true }.count
            let macBefore = remoteAll.filter { ($0["deleted"] as? Bool) != true }.count
            let mergedN = mergeLww(local: localAll, remote: remoteAll)
            let mergedE = mergeLww(local: v["edges"] as? [[String: Any]] ?? [], remote: snap["edges"] as? [[String: Any]] ?? [])
            v["nodes"] = mergedN; v["edges"] = mergedE
            if let aiEnc = snap["aiConfigEnc"] as? [String: Any] { v["aiConfigEnc"] = aiEnc }
            rawVault = v; persistVault()
            _ = postJsonSync(url: "http://\(host):\(port)/api/nearby/apply", body: ["peerToken": tok, "nodes": mergedN, "edges": mergedE])
            lastMacHost = host; lastMacPort = port; awayFailCount = 0; savePrefs()
            let count = mergedN.filter { ($0["deleted"] as? Bool) != true }.count
            return (200, ["ok": true, "totalNodes": count, "phoneBefore": phoneBefore, "macBefore": macBefore, "gotRecoveryKey": gotRecoveryKey])
        }
        if method == "POST" && path == "/api/mobile/prefs" {
            if let a = body["autoLockAway"] as? Bool { autoLockAway = a; awayFailCount = 0 }
            savePrefs()
            return (200, ["ok": true, "autoLockAway": autoLockAway])
        }
        if method == "POST" && path == "/api/vault/init" {
            let mp = body["masterPassword"] as? String ?? ""
            if mp.count < 4 { return (400, ["error": "主密码至少 4 位"]) }
            let sk = (body["secretKey"] as? String ?? "").trimmingCharacters(in: .whitespaces)
            guard let (env, gk, sKey) = CryptoCompat.createEnvelope(masterPassword: mp, secretKey: sk) else {
                return (500, ["error": "加密初始化失败"])
            }
            graphKey = gk; secretKey = sKey; currentMasterPassword = mp
            rawVault = ["schemaVersion": 1, "createdAt": Int(Date().timeIntervalSince1970 * 1000), "envelope": env, "nodes": [], "edges": []]
            persistVault()
            try? sk.write(to: skURL, atomically: true, encoding: .utf8)
            if let data = try? JSONSerialization.data(withJSONObject: ["mp": mp]) {
                try? data.write(to: bioURL)
                biometricEnabled = true; savePrefs()
            }
            return (200, ["ok": true, "secretKey": sk])
        }
        if method == "POST" && path == "/api/vault/unlock" {
            guard let disk = loadVaultFromDisk(), let env = disk["envelope"] as? [String: Any] else {
                return (404, ["error": "VAULT_NOT_FOUND"])
            }
            let mp = body["masterPassword"] as? String ?? ""
            var sk = (body["secretKey"] as? String ?? "").trimmingCharacters(in: .whitespaces)
            let savedSk = (try? String(contentsOf: skURL, encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines)) ?? ""
            let unlocked = CryptoCompat.unlockEnvelope(env: env, masterPassword: mp, secretKey: sk)
                ?? (!savedSk.isEmpty && savedSk != sk ? { sk = savedSk; return CryptoCompat.unlockEnvelope(env: env, masterPassword: mp, secretKey: savedSk) }() : nil)
            guard let (gk, sKey) = unlocked else {
                return (400, ["error": "主密码不正确"])
            }
            rawVault = disk; graphKey = gk; secretKey = sKey; currentMasterPassword = mp; awayFailCount = 0
            try? sk.write(to: skURL, atomically: true, encoding: .utf8)
            if !biometricExplicitlyDisabled,
               let data = try? JSONSerialization.data(withJSONObject: ["mp": mp]) {
                try? data.write(to: bioURL)
                biometricEnabled = true; savePrefs()
            }
            return (200, ["ok": true])
        }
        if method == "POST" && path == "/api/vault/biometric-unlock" {
            let sk = (try? String(contentsOf: skURL, encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines)) ?? ""
            guard let disk = loadVaultFromDisk(), let env = disk["envelope"] as? [String: Any],
                  let bioData = try? Data(contentsOf: bioURL),
                  let creds = (try? JSONSerialization.jsonObject(with: bioData)) as? [String: Any],
                  let mp = creds["mp"] as? String,
                  let (gk, sKey) = (CryptoCompat.unlockEnvelope(env: env, masterPassword: mp, secretKey: "")
                                    ?? (!sk.isEmpty ? CryptoCompat.unlockEnvelope(env: env, masterPassword: mp, secretKey: sk) : nil)) else {
                return (400, ["error": "指纹解锁失败，请使用主密码"])
            }
            rawVault = disk; graphKey = gk; secretKey = sKey; currentMasterPassword = mp; awayFailCount = 0
            return (200, ["ok": true])
        }
        if method == "POST" && path == "/api/vault/lock" {
            graphKey = nil; secretKey = nil; currentMasterPassword = ""
            return (200, ["ok": true])
        }

        guard let gk = graphKey, let sKey = secretKey, var v = rawVault else {
            return (401, ["error": "VAULT_LOCKED"])
        }

        if method == "POST" && path == "/api/vault/biometric-enroll" {
            let mp = body["masterPassword"] as? String ?? ""
            let sk = (try? String(contentsOf: skURL, encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines)) ?? ""
            guard let env = v["envelope"] as? [String: Any],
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
            biometricEnabled = false; biometricExplicitlyDisabled = true; savePrefs()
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
        if method == "POST" && path == "/api/smart/command" {
            let text = (body["text"] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            if text.isEmpty { return (400, ["error": "请输入内容"]) }
            let aiRes = tryAiParseIngest(text, sKey: sKey, vault: v)
            let usedAi = aiRes != nil
            let (title, domain, user, pass) = aiRes ?? parseSmartIngest(text)
            let hint = maskIdentifier(user)
            let now = Int(Date().timeIntervalSince1970 * 1000)
            let id = "acc_" + CryptoCompat.randomBytes(6).map { String(format: "%02x", $0) }.joined()
            let meta: [String: Any] = [
                "title": title, "domain": domain, "identifierHint": hint,
                "notes": text, "source": "ios",
                "sourceDetail": "\(UIDevice.current.name) (iOS)",
                "lastSource": "ios", "lastSourceDetail": "\(UIDevice.current.name) (iOS)",
                "lastSourceAt": now, "hasSecret": (!user.isEmpty || !pass.isEmpty)
            ]
            var sec: [String: Any] = ["notes": text]
            if !user.isEmpty { sec["username"] = user }
            if !pass.isEmpty { sec["password"] = pass }
            guard let metaEnc = CryptoCompat.encryptAESGCM(key: gk, obj: meta),
                  let secEnc = CryptoCompat.encryptAESGCM(key: sKey, obj: sec) else {
                return (500, ["error": "加密失败"])
            }
            let rec: [String: Any] = ["id": id, "kind": "account", "graphMetaEnc": metaEnc, "secretBlobEnc": secEnc, "createdAt": now, "updatedAt": now, "deleted": false]
            var nodes = v["nodes"] as? [[String: Any]] ?? []
            nodes.append(rec)
            v["nodes"] = nodes; rawVault = v; persistVault()
            let ans = (usedAi ? "AI 智能解析并保存「\(title)」" : "已保存「\(title)」") + (!hint.isEmpty ? "（账号 \(hint)" : "（") + (!pass.isEmpty ? "，已提取密码）" : "，未识别到密码）")
            return (200, ["ok": true, "result": ["answer": ans]])
        }
        return (404, ["error": "NOT_FOUND"])
    }

    private func tryAiParseIngest(_ text: String, sKey: Data, vault: [String: Any]) -> (String, String, String, String)? {
        guard let aiEnc = vault["aiConfigEnc"] as? [String: Any],
              let cfg = CryptoCompat.decryptAESGCM(key: sKey, enc: aiEnc),
              (cfg["enabled"] as? Bool) == true,
              let rawBase = cfg["baseUrl"] as? String, !rawBase.trimmingCharacters(in: .whitespaces).isEmpty,
              let apiKey = cfg["apiKey"] as? String, !apiKey.trimmingCharacters(in: .whitespaces).isEmpty else { return nil }
        let baseUrl = rawBase.trimmingCharacters(in: .whitespaces).replacingOccurrences(of: "/+$", with: "", options: .regularExpression)
        let model = (cfg["model"] as? String ?? "deepseek-chat").trimmingCharacters(in: .whitespaces)
        guard let url = URL(string: "\(baseUrl)/chat/completions") else { return nil }
        let payload: [String: Any] = [
            "model": model,
            "temperature": 0.1,
            "messages": [
                ["role": "system", "content": "你是密码本结构化解析器。从用户随口输入中提取账号信息，严格只输出 JSON：{\"title\":\"网站或应用名\",\"domain\":\"域名(可空)\",\"username\":\"账号/手机号/邮箱(可空)\",\"password\":\"密码(可空)\"}。不要输出任何解释或 markdown 代码块。"],
                ["role": "user", "content": text]
            ]
        ]
        guard let bodyData = try? JSONSerialization.data(withJSONObject: payload) else { return nil }
        var req = URLRequest(url: url, timeoutInterval: 9.0)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.setValue("Bearer \(apiKey)", forHTTPHeaderField: "Authorization")
        req.httpBody = bodyData
        let sem = DispatchSemaphore(value: 0)
        var parsed: (String, String, String, String)?
        URLSession.shared.dataTask(with: req) { data, resp, _ in
            defer { sem.signal() }
            guard let http = resp as? HTTPURLResponse, http.statusCode >= 200 && http.statusCode < 300,
                  let d = data,
                  let json = try? JSONSerialization.jsonObject(with: d) as? [String: Any],
                  let choices = json["choices"] as? [[String: Any]],
                  let msg = choices.first?["message"] as? [String: Any],
                  var content = msg["content"] as? String else { return }
            content = content.trimmingCharacters(in: .whitespacesAndNewlines)
                .replacingOccurrences(of: "^```(?:json)?\\s*", with: "", options: .regularExpression)
                .replacingOccurrences(of: "\\s*```$", with: "", options: .regularExpression)
                .trimmingCharacters(in: .whitespacesAndNewlines)
            if let cd = content.data(using: .utf8),
               let obj = try? JSONSerialization.jsonObject(with: cd) as? [String: Any],
               var title = (obj["title"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines), !title.isEmpty {
                if title.count > 24 { title = String(title.prefix(24)) }
                let dom = (obj["domain"] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                let u = (obj["username"] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
                let p = (obj["password"] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
                parsed = (title, dom, u, p)
            }
        }.resume()
        _ = sem.wait(timeout: .now() + 9.5)
        return parsed
    }

    private func maskIdentifier(_ raw: String) -> String {
        let s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if s.isEmpty { return "" }
        if s.range(of: "^1\\d{10}$", options: .regularExpression) != nil {
            return "\(s.prefix(3))****\(s.suffix(4))"
        }
        if let at = s.firstIndex(of: "@") {
            let u = String(s[..<at])
            let d = String(s[s.index(after: at)...])
            let head = u.count <= 2 ? String(u.prefix(1)) : String(u.prefix(2))
            return "\(head)***@\(d)"
        }
        if s.count > 8 { return "\(s.prefix(3))***\(s.suffix(3))" }
        return s
    }

    private func parseSmartIngest(_ text: String) -> (String, String, String, String) {
        let norm = text.replacingOccurrences(of: "：", with: ":").replacingOccurrences(of: "，", with: " ").replacingOccurrences(of: ",", with: " ")
        let ns = norm as NSString
        var user = ""
        var pass = ""
        if let rp = try? NSRegularExpression(pattern: "(?:密码|口令|秘钥|密钥|pass(?:word)?|pwd|key)\\s*:?\\s*([A-Za-z0-9!@#$%^&*._+\\-=~?]+)", options: [.caseInsensitive]),
           let m = rp.firstMatch(in: norm, range: NSRange(location: 0, length: ns.length)), m.numberOfRanges > 1 {
            pass = ns.substring(with: m.range(at: 1))
        }
        if let ru = try? NSRegularExpression(pattern: "(?:账号|用户名|账户|邮箱|手机|user(?:name)?|account)\\s*:?\\s*([A-Za-z0-9._@+\\-]+)", options: [.caseInsensitive]),
           let m = ru.firstMatch(in: norm, range: NSRange(location: 0, length: ns.length)), m.numberOfRanges > 1 {
            user = ns.substring(with: m.range(at: 1))
        }
        if user.isEmpty,
           let rus = try? NSRegularExpression(pattern: "([A-Za-z0-9._@+\\-]{2,})\\s*(?:的)?(?:账号|用户名|账户|邮箱|手机)"),
           let m = rus.firstMatch(in: norm, range: NSRange(location: 0, length: ns.length)), m.numberOfRanges > 1 {
            user = ns.substring(with: m.range(at: 1))
        }
        var cleaned = norm
        for pat in [
            "(?:密码|口令|秘钥|密钥|pass(?:word)?|pwd|key)\\s*:?\\s*[A-Za-z0-9!@#$%^&*._+\\-=~?]+",
            "(?:账号|用户名|账户|邮箱|手机|user(?:name)?|account)\\s*:?\\s*[A-Za-z0-9._@+\\-]+",
            "[A-Za-z0-9._@+\\-]{2,}\\s*(?:的)?(?:账号|用户名|账户|邮箱|手机)"
        ] {
            if let r = try? NSRegularExpression(pattern: pat, options: [.caseInsensitive]) {
                cleaned = r.stringByReplacingMatches(in: cleaned, range: NSRange(location: 0, length: (cleaned as NSString).length), withTemplate: " ")
            }
        }
        var title = ""
        let cns = cleaned as NSString
        if let rt = try? NSRegularExpression(pattern: "(?:是|在|为|属于|用于)\\s*([A-Za-z0-9\\u4e00-\\u9fa5._-]{2,24}?)(?:的?(?:新|旧)?(?:账号|账户|密码|网站|平台|App|系统)|$|\\s)"),
           let m = rt.firstMatch(in: cleaned, range: NSRange(location: 0, length: cns.length)), m.numberOfRanges > 1 {
            title = cns.substring(with: m.range(at: 1))
        }
        let rest = cleaned.split(whereSeparator: { $0.isWhitespace }).map(String.init)
        if user.isEmpty && rest.count >= 2 {
            for t in rest {
                if t.contains("@") || t.range(of: "^1\\d{10}$", options: .regularExpression) != nil { user = t; break }
            }
            if user.isEmpty && rest.count >= 3 { user = rest[1] }
        }
        if pass.isEmpty && rest.count >= 3 { pass = rest.last ?? "" }
        if title.isEmpty {
            title = rest.first ?? text.split(whereSeparator: { $0.isWhitespace }).first.map(String.init) ?? "未命名"
        }
        if title.count > 24 { title = String(title.prefix(24)) }
        let low = title.lowercased()
        var domain = ""
        if low.contains(".") && !low.contains("@") {
            domain = low.replacingOccurrences(of: "^https?://", with: "", options: .regularExpression).replacingOccurrences(of: "^www\\.", with: "", options: .regularExpression).components(separatedBy: "/").first ?? ""
        }
        return (title, domain, user, pass)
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
        biometricExplicitlyDisabled = p["biometricExplicitlyDisabled"] as? Bool ?? false
        lastMacHost = p["lastMacHost"] as? String ?? ""
        lastMacPort = p["lastMacPort"] as? Int ?? 4178
    }
    private func savePrefs() {
        let p: [String: Any] = [
            "autoLockAway": autoLockAway,
            "biometricEnabled": biometricEnabled,
            "biometricExplicitlyDisabled": biometricExplicitlyDisabled,
            "lastMacHost": lastMacHost,
            "lastMacPort": lastMacPort
        ]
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

    private func getLocalLanIp() -> String? {
        var ifaddr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddr) == 0, let first = ifaddr else { return nil }
        defer { freeifaddrs(ifaddr) }
        var fallback: String?
        var cur: UnsafeMutablePointer<ifaddrs>? = first
        while let p = cur {
            let flags = Int32(p.pointee.ifa_flags)
            let isUp = (flags & (IFF_UP | IFF_RUNNING)) == (IFF_UP | IFF_RUNNING)
            let isLoopback = (flags & IFF_LOOPBACK) != 0
            if isUp && !isLoopback, let sa = p.pointee.ifa_addr, sa.pointee.sa_family == UInt8(AF_INET) {
                let ifName = String(cString: p.pointee.ifa_name)
                if !ifName.hasPrefix("utun") && !ifName.hasPrefix("pdp_ip") && !ifName.hasPrefix("awdl") {
                    var sin = sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee }
                    var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
                    inet_ntop(AF_INET, &sin.sin_addr, &buf, socklen_t(INET_ADDRSTRLEN))
                    let ip = String(cString: buf)
                    if ip.hasPrefix("192.168.") || ip.hasPrefix("10.") || ip.hasPrefix("172.") {
                        if ifName == "en0" { return ip }
                        if fallback == nil { fallback = ip }
                    }
                }
            }
            cur = p.pointee.ifa_next
        }
        return fallback
    }

    func scanSubnetForMacs() {
        guard let localIp = getLocalLanIp() else { return }
        let parts = localIp.split(separator: ".")
        guard parts.count == 4 else { return }
        let prefix = "\(parts[0]).\(parts[1]).\(parts[2])."
        let group = DispatchGroup()
        let q = DispatchQueue(label: "keygraph.ios.scan", attributes: .concurrent)
        let sem = DispatchSemaphore(value: 32)
        let cfg = URLSessionConfiguration.ephemeral
        cfg.timeoutIntervalForRequest = 0.28
        cfg.timeoutIntervalForResource = 0.35
        let sess = URLSession(configuration: cfg)

        for i in 1...254 {
            let ip = "\(prefix)\(i)"
            if ip == localIp { continue }
            group.enter()
            q.async {
                sem.wait()
                guard let url = URL(string: "http://\(ip):4178/api/nearby/ping") else {
                    sem.signal(); group.leave(); return
                }
                sess.dataTask(with: url) { data, resp, _ in
                    if let http = resp as? HTTPURLResponse, http.statusCode == 200,
                       let d = data, let obj = try? JSONSerialization.jsonObject(with: d) as? [String: Any] {
                        let name = obj["name"] as? String ?? ip
                        self.addDiscoveredMac(name: "KeyGraph-\(name)", host: ip, port: 4178)
                    }
                    sem.signal()
                    group.leave()
                }.resume()
            }
        }
        _ = group.wait(timeout: .now() + 2.5)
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
