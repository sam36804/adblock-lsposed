#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
export LANG=C.UTF-8 LC_ALL=C.UTF-8
# S4: 工具链路径可覆盖，不写死个人目录
TOOLS="${ADBLOCK_TOOLS:-$HOME/workspace/kaiadan_apk/tools}"
export JAVA_HOME="${JAVA_HOME:-$TOOLS/jdk}"
export PATH="$JAVA_HOME/bin:$PATH"
BT="${BUILD_TOOLS:-$TOOLS/android-sdk/build-tools/34.0.0}"
ANDROID_JAR="${ANDROID_JAR:-$TOOLS/android-sdk/platforms/android-34/android.jar}"
for f in "$BT/aapt2" "$ANDROID_JAR" "$JAVA_HOME/bin/javac"; do
  [ -e "$f" ] || { echo "缺工具: $f（用 ADBLOCK_TOOLS/JAVA_HOME/BUILD_TOOLS/ANDROID_JAR 覆盖）" >&2; exit 1; }
done
APP="$PWD/app"; BUILD="$PWD/build"
OUT="$PWD/output/广告拦截助手_LSPosed_v0.42.apk"
# native 库：没有就先编（需 NDK），编不了明确报错不假成功
if [ ! -f "$PWD/native/libadnative.so" ] || [ "$PWD/native/adnative.c" -nt "$PWD/native/libadnative.so" ]; then
  echo "native 源码已更新，重编 libadnative.so..."
  bash "$PWD/native/build_native.sh"
fi
rm -rf "$BUILD"; mkdir -p "$BUILD/gen" "$BUILD/classes" "$BUILD/dex" "$PWD/output"
"$BT/aapt2" compile --dir "$APP/res" -o "$BUILD/res.zip"
"$BT/aapt2" link -o "$BUILD/unsigned.apk" -I "$ANDROID_JAR" \
  --manifest "$APP/AndroidManifest.xml" -A "$APP/assets" \
  --java "$BUILD/gen" --min-sdk-version 26 --target-sdk-version 34 \
  --version-code 42 --version-name 0.42 "$BUILD/res.zip"
find "$APP/src" "$BUILD/gen" -name '*.java' > "$BUILD/sources.txt"
javac -encoding UTF-8 --release 8 \
  -cp "$ANDROID_JAR:$PWD/libs/xposed-api-82.jar" \
  -d "$BUILD/classes" @"$BUILD/sources.txt"
find "$BUILD/classes" -name '*.class' > "$BUILD/classes.txt"
"$BT/d8" --lib "$ANDROID_JAR" --min-api 26 --output "$BUILD/dex" @"$BUILD/classes.txt"
cd "$BUILD/dex" && zip -q "$BUILD/unsigned.apk" classes.dex && cd "$OLDPWD"
mkdir -p "$BUILD/lib/arm64-v8a"
cp "$PWD/native/libadnative.so" "$BUILD/lib/arm64-v8a/"
cd "$BUILD" && zip -q -0 "$BUILD/unsigned.apk" lib/arm64-v8a/libadnative.so && cd "$OLDPWD"
# S4: 现代 LSPosed 声明 META-INF/xposed 一并打包（与 assets 旧声明并存兼容）
if [ -d "$APP/meta/META-INF" ]; then
  cd "$APP/meta" && zip -q -r "$BUILD/unsigned.apk" META-INF && cd "$OLDPWD"
fi
KS_PASS="${KS_PASS:-}"
[ -n "$KS_PASS" ] || { echo "请设置 KS_PASS（签名口令）" >&2; exit 1; }
KEY_PASS="${KEY_PASS:-$KS_PASS}"
if [ ! -f "$PWD/release.keystore" ]; then
  keytool -genkeypair -keystore "$PWD/release.keystore" -alias adblock \
    -keyalg RSA -keysize 2048 -validity 10950 \
    -storepass "$KS_PASS" -keypass "$KEY_PASS" \
    -dname "CN=LvManCang, O=GreenRiceShop, C=CN"
fi
"$BT/zipalign" -p -f 4 "$BUILD/unsigned.apk" "$BUILD/aligned.apk"
"$BT/apksigner" sign --ks "$PWD/release.keystore" \
  --ks-pass "pass:$KS_PASS" --key-pass "pass:$KEY_PASS" \
  --out "$OUT" "$BUILD/aligned.apk"
"$BT/apksigner" verify "$OUT" && echo VERIFY_OK
"$BT/aapt2" dump badging "$OUT" >/dev/null
ls -lh "$OUT"
echo "BUILD_OK $OUT"
