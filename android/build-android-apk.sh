#!/bin/zsh
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
AND_DIR="$ROOT_DIR/android"
SDK_DIR="$HOME/Library/Android/sdk"
BUILD_TOOLS="$SDK_DIR/build-tools/34.0.0"
PLATFORM_JAR="$SDK_DIR/platforms/android-34/android.jar"
OUT_DIR="$ROOT_DIR/build/android"
DIST_APK="$ROOT_DIR/dist/KeyGraph-0.1.0-Android.apk"
KEYSTORE="$ROOT_DIR/build/android-debug.jks"

echo "==> 1. 准备资源与移动端网页..."
rm -rf "$OUT_DIR"
mkdir -p "$OUT_DIR/compiled_res" "$OUT_DIR/gen" "$OUT_DIR/classes" "$OUT_DIR/dex" "$AND_DIR/assets" "$AND_DIR/res/mipmap-xxhdpi"
cp "$ROOT_DIR/public/mobile.html" "$AND_DIR/assets/mobile.html"
cp "$ROOT_DIR/extension/icon128.png" "$AND_DIR/res/mipmap-xxhdpi/ic_launcher.png"

echo "==> 2. 编译 Android 资源与 R.java (aapt2)..."
"$BUILD_TOOLS/aapt2" compile --dir "$AND_DIR/res" -o "$OUT_DIR/res.zip"
"$BUILD_TOOLS/aapt2" link \
  -I "$PLATFORM_JAR" \
  --manifest "$AND_DIR/AndroidManifest.xml" \
  --java "$OUT_DIR/gen" \
  -A "$AND_DIR/assets" \
  -o "$OUT_DIR/unaligned.apk" \
  "$OUT_DIR/res.zip"

echo "==> 3. 编译 Java 源码 (CryptoCompat + LocalVaultServer + MainActivity)..."
javac -g:none -source 1.8 -target 1.8 \
  -bootclasspath "$PLATFORM_JAR" \
  -classpath "$PLATFORM_JAR" \
  -d "$OUT_DIR/classes" \
  "$OUT_DIR/gen/com/keygraph/vault/R.java" \
  "$AND_DIR/src/com/keygraph/vault/"*.java

echo "==> 4. 打包 DEX 与对齐 APK (d8 + zipalign)..."
"$BUILD_TOOLS/d8" --no-desugaring --min-api 26 --lib "$PLATFORM_JAR" --output "$OUT_DIR/dex" $(find "$OUT_DIR/classes" -name "*.class")
cp "$OUT_DIR/unaligned.apk" "$OUT_DIR/with_dex.apk"
(cd "$OUT_DIR/dex" && zip -q "$OUT_DIR/with_dex.apk" classes.dex)
"$BUILD_TOOLS/zipalign" -f -p 4 "$OUT_DIR/with_dex.apk" "$OUT_DIR/aligned.apk"

echo "==> 5. 签名输出最终 APK..."
if [ ! -f "$KEYSTORE" ]; then
  keytool -genkeypair -v -keystore "$KEYSTORE" -storepass keygraph2026 -keypass keygraph2026 \
    -alias keygraph -keyalg RSA -keysize 2048 -validity 10000 \
    -dname "CN=KeyGraph, OU=Security, O=KeyGraph, L=Beijing, S=Beijing, C=CN" >/dev/null 2>&1
fi
"$BUILD_TOOLS/apksigner" sign \
  --ks "$KEYSTORE" \
  --ks-pass pass:keygraph2026 \
  --key-pass pass:keygraph2026 \
  --out "$DIST_APK" \
  "$OUT_DIR/aligned.apk"

echo "==> Android APK 构建完成！"
ls -lh "$DIST_APK"
