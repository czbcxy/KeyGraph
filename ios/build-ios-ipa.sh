#!/usr/bin/env zsh
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
IOS_DIR="$ROOT_DIR/ios"
BUILD_DIR="$ROOT_DIR/build/ios"
DIST_DIR="$ROOT_DIR/dist"
PAYLOAD_DIR="$BUILD_DIR/Payload"
APP_DIR="$PAYLOAD_DIR/KeyGraph.app"
IPA_PATH="$DIST_DIR/KeyGraph-0.1.0-iOS-unsigned.ipa"

SDK_PATH="$(xcrun --sdk iphoneos --show-sdk-path)"

echo "==> 1. 清理旧 iOS 构建目录..."
rm -rf "$BUILD_DIR"
mkdir -p "$APP_DIR" "$DIST_DIR"

echo "==> 2. 编译 arm64 iOS 原生二进制 (Swift + WKWebView + FaceID)..."
xcrun --sdk iphoneos swiftc \
  -O \
  -parse-as-library \
  -swift-version 5 \
  -target arm64-apple-ios15.0 \
  -sdk "$SDK_PATH" \
  "$IOS_DIR/KeyGraphApp.swift" \
  -o "$APP_DIR/KeyGraph" \
  -framework UIKit \
  -framework WebKit \
  -framework LocalAuthentication \
  -framework CryptoKit

echo "==> 3. 写入 Info.plist 与最新 mobile.html..."
cp "$IOS_DIR/Info.plist" "$APP_DIR/Info.plist"
cp "$ROOT_DIR/public/mobile.html" "$APP_DIR/mobile.html"
if [ -f "$ROOT_DIR/macos/AppIcon.png" ]; then
  cp "$ROOT_DIR/macos/AppIcon.png" "$APP_DIR/AppIcon.png"
fi

echo "==> 4. 打包为未签名 IPA..."
rm -f "$IPA_PATH"
(cd "$BUILD_DIR" && zip -qr "$IPA_PATH" Payload)

echo "==> iOS IPA 构建完成！"
ls -lh "$IPA_PATH"
