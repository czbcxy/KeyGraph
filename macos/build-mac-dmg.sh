#!/bin/zsh
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
DIST_DIR="$ROOT_DIR/dist"
APP_NAME="KeyGraph"
APP_BUNDLE="$DIST_DIR/${APP_NAME}.app"
DMG_LITE="$DIST_DIR/KeyGraph-0.1.0-macOS-arm64-lite.dmg"
DMG_STANDALONE="$DIST_DIR/KeyGraph-0.1.0-macOS-arm64-standalone.dmg"
STAGE_DIR="$DIST_DIR/dmg-stage"

echo "==> 1. 清理旧构建产物..."
rm -rf "$APP_BUNDLE" "$DMG_LITE" "$DMG_STANDALONE" "$DIST_DIR/KeyGraph-0.1.0-macOS-arm64.dmg" "$STAGE_DIR"
mkdir -p "$APP_BUNDLE/Contents/MacOS" "$APP_BUNDLE/Contents/Resources/app"

echo "==> 2. 编译原生 Swift WKWebView + Touch ID 应用壳 (arm64, 兼容 macOS 13.0+)..."
swiftc -O -target arm64-apple-macosx13.0 "$ROOT_DIR/macos/KeyGraphApp.swift" \
  -framework Cocoa -framework WebKit -framework LocalAuthentication -framework Speech -framework AVFoundation -framework Carbon \
  -o "$APP_BUNDLE/Contents/MacOS/KeyGraph"

swiftc -O -target arm64-apple-macosx13.0 "$ROOT_DIR/macos/biometric-cli.swift" \
  -framework Foundation -framework LocalAuthentication \
  -o "$ROOT_DIR/build/biometric-auth"
cp "$ROOT_DIR/build/biometric-auth" "$APP_BUNDLE/Contents/MacOS/biometric-auth"
chmod +x "$ROOT_DIR/build/biometric-auth" "$APP_BUNDLE/Contents/MacOS/biometric-auth"

echo "==> 3. 写入 Info.plist 与原生图标 icon.icns..."
cp "$ROOT_DIR/build/icon.icns" "$APP_BUNDLE/Contents/Resources/AppIcon.icns"
cat > "$APP_BUNDLE/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>KeyGraph</string>
  <key>CFBundleDisplayName</key><string>KeyGraph 灵钥</string>
  <key>CFBundleIdentifier</key><string>com.keygraph.vault</string>
  <key>CFBundleVersion</key><string>0.1.0</string>
  <key>CFBundleShortVersionString</key><string>0.1.0</string>
  <key>CFBundleExecutable</key><string>KeyGraph</string>
  <key>CFBundleIconFile</key><string>AppIcon</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>LSMinimumSystemVersion</key><string>13.0</string>
  <key>NSHighResolutionCapable</key><true/>
  <key>NSMicrophoneUsageDescription</key><string>用于语音输入录入账号备忘信息</string>
  <key>NSSpeechRecognitionUsageDescription</key><string>用于将您的语音实时识别为文字以保存账号</string>
  <key>NSAppTransportSecurity</key>
  <dict>
    <key>NSAllowsLocalNetworking</key><true/>
  </dict>
  <key>NSAppleEventsUsageDescription</key><string>KeyGraph 需要自动在浏览器中打开扩展安装页面。</string>
</dict>
</plist>
PLIST

echo "==> 4. 打包 KeyGraph 核心引擎、前端界面与 Chrome 插件..."
cp -R "$ROOT_DIR/src" "$APP_BUNDLE/Contents/Resources/app/src"
cp -R "$ROOT_DIR/public" "$APP_BUNDLE/Contents/Resources/app/public"
cp -R "$ROOT_DIR/extension" "$APP_BUNDLE/Contents/Resources/app/extension"
cp "$ROOT_DIR/package.json" "$APP_BUNDLE/Contents/Resources/app/package.json"

pack_dmg() {
  local target_dmg="$1"
  local vol_name="$2"
  codesign --force --deep --sign - "$APP_BUNDLE" 2>/dev/null || true
  rm -rf "$STAGE_DIR"
  mkdir -p "$STAGE_DIR"
  cp -R "$APP_BUNDLE" "$STAGE_DIR/"
  ln -s /Applications "$STAGE_DIR/Applications"
  local stage_mb
  stage_mb=$(du -sm "$STAGE_DIR" | awk '{print $1 + 60}')
  hdiutil create -volname "$vol_name" \
    -size "${stage_mb}m" \
    -srcfolder "$STAGE_DIR" \
    -ov -format UDZO "$target_dmg" >/dev/null
  rm -rf "$STAGE_DIR"
}

echo "==> 5. 封装轻量版 (Lite, 需已装 Node.js)..."
pack_dmg "$DMG_LITE" "KeyGraph 灵钥 (Lite)"

echo "==> 6. 内置独立 Node.js v22 运行时并封装独立完整版 (Standalone, 零依赖免装 Node.js)..."
NODE_BIN="$(which node)"
if [ -n "$NODE_BIN" ] && [ -x "$NODE_BIN" ]; then
  cp "$NODE_BIN" "$APP_BUNDLE/Contents/MacOS/node"
  chmod +x "$APP_BUNDLE/Contents/MacOS/node"
  pack_dmg "$DMG_STANDALONE" "KeyGraph 灵钥 (Standalone)"
fi

echo "==> 双版本打包全部完成！"
ls -lh "$DMG_LITE" "$DMG_STANDALONE"
