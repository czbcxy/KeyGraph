import Foundation
import LocalAuthentication

let reason = CommandLine.arguments.count > 1
    ? CommandLine.arguments[1]
    : "请验证 Touch ID 指纹以解锁灵钥 KeyGraph"
let mode = CommandLine.arguments.count > 2
    ? CommandLine.arguments[2]
    : "unlock"

func emit(_ ok: Bool, reason: String, code: Int, message: String = "") {
    let payload: [String: Any] = [
        "ok": ok,
        "reason": reason,
        "code": code,
        "message": message,
    ]
    if let data = try? JSONSerialization.data(withJSONObject: payload),
       let text = String(data: data, encoding: .utf8) {
        print(text)
    } else {
        print("{\"ok\":false,\"reason\":\"internal_error\",\"code\":-999}")
    }
    fflush(stdout)
    exit(ok ? 0 : 1)
}

let ctx = LAContext()
// enroll 模式隐藏密码兜底按钮，强制真实录入验证指纹；unlock 模式提供“改用总密码”快捷回退按钮
ctx.localizedFallbackTitle = (mode == "enroll") ? "" : "改用总密码"

var canErr: NSError?
// 严格使用纯生物识别策略 (.deviceOwnerAuthenticationWithBiometrics)，绝不用系统锁屏密码替代指纹！
guard ctx.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &canErr) else {
    let code = canErr?.code ?? -6
    let msg = canErr?.localizedDescription ?? "本机不支持或尚未在系统设置中录入 Touch ID 指纹"
    if code == LAError.biometryLockout.rawValue {
        emit(false, reason: "biometry_lockout", code: code, message: msg)
    } else {
        emit(false, reason: "unavailable", code: code, message: msg)
    }
    exit(1)
}

let sem = DispatchSemaphore(value: 0)
var evalSuccess = false
var evalErr: NSError?

ctx.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason) { success, err in
    evalSuccess = success
    evalErr = err as NSError?
    sem.signal()
}
sem.wait()

if evalSuccess {
    emit(true, reason: "ok", code: 0)
} else {
    let code = evalErr?.code ?? -1
    let msg = evalErr?.localizedDescription ?? "指纹验证未通过"
    switch code {
    case LAError.authenticationFailed.rawValue:
        // macOS Touch ID 连续 3 次指纹不匹配后返回 authenticationFailed (-1)
        emit(false, reason: "auth_failed", code: code, message: msg)
    case LAError.biometryLockout.rawValue:
        emit(false, reason: "biometry_lockout", code: code, message: msg)
    case LAError.userFallback.rawValue:
        emit(false, reason: "fallback_password", code: code, message: msg)
    case LAError.userCancel.rawValue, LAError.systemCancel.rawValue, LAError.appCancel.rawValue:
        emit(false, reason: "cancelled", code: code, message: msg)
    case LAError.biometryNotAvailable.rawValue, LAError.biometryNotEnrolled.rawValue, LAError.passcodeNotSet.rawValue:
        emit(false, reason: "unavailable", code: code, message: msg)
    default:
        emit(false, reason: "error", code: code, message: msg)
    }
}
