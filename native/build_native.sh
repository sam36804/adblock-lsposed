#!/usr/bin/env bash
# 编 adnative.c -> libadnative.so（S4：旧脚本编的是已放弃的 adhook/ByteHook）
set -euo pipefail
cd "$(dirname "$0")"
NDK="${ANDROID_NDK_HOME:-${NDK_HOME:-}}"
if [ -z "$NDK" ]; then
  for c in "$HOME/Android/Sdk/ndk"/* "$HOME/workspace/tools/android-sdk/ndk"/* ./tools/android-ndk-*; do
    [ -d "$c/toolchains" ] && NDK="$c" && break
  done
fi
if [ -z "$NDK" ] || [ ! -d "$NDK/toolchains" ]; then
  echo "找不到 Android NDK，请设置 ANDROID_NDK_HOME 后重试" >&2
  exit 1
fi
API="${ANDROID_API:-26}"
case "$(uname -s)" in
  Darwin) HOST_TAG=darwin-x86_64 ;;
  *) HOST_TAG=linux-x86_64 ;;
esac
CLANG="$NDK/toolchains/llvm/prebuilt/$HOST_TAG/bin/aarch64-linux-android${API}-clang"
[ -x "$CLANG" ] || { echo "找不到 $CLANG" >&2; exit 1; }
if ! "$CLANG" -shared -fPIC -O2 -std=c11 -Wall -Wextra \
  adnative.c -llog -ldl \
  -Wl,-soname,libadnative.so -o libadnative.so 2>/dev/null; then
  # NDK 不完整（如缺 libc++.so.1）时用系统 clang + NDK sysroot 兜底
  echo "NDK clang 不可用，改系统 clang + sysroot" >&2
  SYSROOT="$NDK/toolchains/llvm/prebuilt/$HOST_TAG/sysroot"
  RESDIR="$(ls -d "$NDK"/toolchains/llvm/prebuilt/$HOST_TAG/lib/clang/* 2>/dev/null | head -1)"
  clang --target="aarch64-linux-android${API}" --sysroot="$SYSROOT" \
    ${RESDIR:+-resource-dir="$RESDIR"} --rtlib=compiler-rt -fuse-ld=lld \
    -shared -fPIC -O2 -std=c11 -Wall -Wextra \
    adnative.c -llog -ldl -Wl,-soname,libadnative.so -o libadnative.so
fi
echo "NATIVE_OK libadnative.so"
