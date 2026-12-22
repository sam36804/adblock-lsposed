# 广告拦截助手 v0.31 源码扫描请求

请逐行扫描找 bug / 优化点，重点：
1. LSPosed 经典 Xposed API 82 模块，目标 Flutter 应用（libflutter 自带 BoringSSL，Java 层抓不到）。
2. native/adnative.c：getaddrinfo/connect/sendto DNS 解析、TLS SNI、HTTP Host、BoringSSL SSL_read/SSL_write/SSL_get_servername 符号探测（v0.31 改每秒轮询 libflutter）。符号找不到时特征码扫描可行性。
3. HookMain.java / MainActivity.java / Store.java / RulesProvider.java / LogReceiver.java / app/assets/index.html：接线、假成功、竞态、日志/规则存储、AI 接口调用、导出诊断报告。
4. 设备：REDMI K90 Ultra，Android 17 (API 37)，root，LSPosed 2.2.2 API 102，arm64-v8a。
5. 已知：目标自连 8.8.8.8:53 查 DNS 绕系统解析；198.44.248.101:6868 不是 VPN 不要建议屏蔽；ShadowHook/ByteHook 路线已失败不要重复建议。
6. 本包已排除 release.keystore、构建产物、NDK 工具链；build.sh 签名口令已脱敏为环境变量。真机 v0.31 诊断报告尚未回传。

请给：严重/中等/轻微分级、文件行号、复现路径、修复建议；区分已证实与推测。
