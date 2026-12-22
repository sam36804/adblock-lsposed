package com.lvmancang.adblock;

import android.content.ComponentName;
import android.content.ContentValues;
import android.content.Context;
import android.content.Intent;
import android.database.Cursor;
import android.net.Uri;
import android.util.Base64;
import android.webkit.WebView;

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.net.InetAddress;
import java.net.URL;
import java.net.UnknownHostException;
import java.util.HashMap;
import java.util.Collections;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.ArrayList;
import java.util.List;

import org.json.JSONArray;
import org.json.JSONObject;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.zip.GZIPInputStream;

import de.robv.android.xposed.IXposedHookLoadPackage;
import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

/**
 * LSPosed 模块入口：在目标应用进程里记录网络请求，并按规则屏蔽。
 * 覆盖：DNS 解析（域名级）、OkHttp（完整 URL）、HttpURLConnection、WebView 加载。
 * 说明：Native/Cronet/QUIC 等通道看不到完整 URL，但域名解析大多仍走 Java 层。
 */
public class HookMain implements IXposedHookLoadPackage {

    private String pkg;
    private String processName;
    private final java.util.Set<Object> instrumentedBuilders =
            Collections.newSetFromMap(new java.util.WeakHashMap<>());
    // S7: volatile 不可变快照，读线程无同步遍历也不会 CME
    private volatile Set<String> blockedHosts = Collections.emptySet();
    private volatile long rulesLoadedAt = 0;
    private final Map<String, Long> lastReport = new ConcurrentHashMap<>();
    private final List<JSONObject> rewriteRules = new ArrayList<>();

    // M2: 日志上报异步队列。网络线程只入队（非阻塞），单线程批量 IPC 发送；
    // 屏蔽判定 isBlocked 保持同步，不异步化判定。队列满丢弃并计数，诊断明示。
    private static final class LogEvent {
        String host, method, source, url;
        boolean blocked;
        String reqHeaders, reqBody, respHeaders, respBody;
        int respCode;
        long durationMs, reqSize, respSize, time;
    }
    private final LogQueue<LogEvent> logQueue = new LogQueue<>(256, 32,
            this::deliverLogEvent);
    private final java.util.concurrent.atomic.AtomicBoolean rulesRefreshing =
            new java.util.concurrent.atomic.AtomicBoolean(false);

    private boolean deliverLogEvent(LogEvent e) {
        Context ctx = appContext();
        // 注入早期 Context 可能未就绪：队列线程里等一会儿，不丢首批诊断
        for (int i = 0; ctx == null && i < 20; i++) {
            try { Thread.sleep(500); } catch (InterruptedException ie) { return false; }
            ctx = appContext();
        }
        if (ctx == null) return false;
        if (sendViaProvider(ctx, e)) return true;
        try {
            Intent intent = new Intent(Store.ACTION_LOG);
            intent.setComponent(new ComponentName(
                    "com.lvmancang.adblock", "com.lvmancang.adblock.LogReceiver"));
            intent.putExtra("pkg", pkg);
            intent.putExtra("host", e.host.toLowerCase());
            intent.putExtra("method", e.method == null ? "" : e.method);
            intent.putExtra("source", e.source);
            intent.putExtra("blocked", e.blocked);
            intent.putExtra("url", e.url == null ? "" : e.url);
            intent.putExtra("time", e.time);
            intent.putExtra("reqHeaders", cap(e.reqHeaders));
            intent.putExtra("reqBody", cap(e.reqBody));
            intent.putExtra("respCode", e.respCode);
            intent.putExtra("respHeaders", cap(e.respHeaders));
            intent.putExtra("respBody", cap(e.respBody));
            intent.putExtra("duration", e.durationMs);
            intent.putExtra("reqSize", e.reqSize);
            intent.putExtra("respSize", e.respSize);
            ctx.sendBroadcast(intent);
            return true;
        } catch (Exception ignored) { return false; }
    }

    private boolean enqueueLog(LogEvent e) {
        boolean ok = logQueue.offer(e);
        if (!ok) {
            long d = logQueue.droppedCount();
            if (d == 1 || d % 100 == 0) {
                XposedBridge.log("[广告拦截助手] 日志队列满，已丢弃 " + d
                        + " 条（不阻塞目标网络线程）");
            }
        }
        return ok;
    }

    @Override
    public void handleLoadPackage(XC_LoadPackage.LoadPackageParam lpparam) {
        pkg = lpparam.packageName;
        processName = lpparam.processName;
        try {
            appSourceDir = lpparam.appInfo.sourceDir;
            appSplitDirs = lpparam.appInfo.splitSourceDirs;
            nativeLibDir = lpparam.appInfo.nativeLibraryDir;
        } catch (Exception ignored) {}
        if (pkg.equals("com.lvmancang.adblock") || pkg.equals("android")
                || pkg.equals("com.android.systemui")
                || pkg.equals("com.android.phone")
                || pkg.equals("com.google.android.gms")) {
            return;
        }
        // M7: 只主进程装 Hook，子进程重复注入只会重复日志/翻倍查询
        if (processName != null && !processName.equals(pkg)) {
            XposedBridge.log("[广告拦截助手] 跳过子进程 " + processName);
            return;
        }
        XposedBridge.log("[广告拦截助手] 已注入 " + pkg);
        diag("模块已注入 包名=" + pkg + " 进程=" + lpparam.processName);
        try {
            System.loadLibrary("adnative");
            diag("Native 入口库早期 loadLibrary 成功");
            diag(nativeRegister());
        } catch (Throwable e) {
            diag("Native 入口库早期 loadLibrary 失败: " + e);
        }
        hookDns();
        hookUrlConnection();
        hookWebView();
        hookOkHttp(lpparam.classLoader);
        hookExtraChannels(lpparam.classLoader);
        hookClassLoaderWatch(lpparam.classLoader);
        hookConscryptPlaintext(lpparam.classLoader);
        hookDexLoaderWatch();
        hookSocketPlaintext();
        hookWebViewClients();
        diagEnvironment(lpparam.classLoader);
        diag("全部 Hook 挂载完成");
        // 延迟发注入心跳和诊断（注入时 Context 还没就绪，必须等）
        new Thread(() -> {
            for (int delay : new int[]{1000, 2000, 4000, 8000, 15000}) {
                try { Thread.sleep(delay); } catch (Exception ignored) {}
                if (appContext() != null) {
                    report("__hook__", "", "注入", false, pkg);
                    if (!diagSent) sendDiag();
                    if (diagSent) {
                        // 诊断先发出去，再加载 Native 库；即使加载崩了也能看到前半段
                        try {
                            System.loadLibrary("adnative");
                            diag("Native 入口库 loadLibrary 成功，已登记回调");
                            diag(nativeRegister());
                        } catch (Throwable e) {
                            diag("Native 入口库 loadLibrary 失败: " + e);
                        }
                        diag(vpnStatusLine());
                        diagSent = false;
                        sendDiag();
                        break;
                    }
                }
            }
        }).start();
    }

    // ---------- 上下文 / 规则 / 日志 ----------

    /** 检测 VPN：开着时流量走隧道，只能看到代理服务器，看不到真实域名。 */
    private String vpnStatusLine() {
        try {
            Context ctx = appContext();
            if (ctx == null) return "VPN 状态: 未知（Context 未就绪）";
            android.net.ConnectivityManager cm = (android.net.ConnectivityManager)
                    ctx.getSystemService(Context.CONNECTIVITY_SERVICE);
            if (cm == null) return "VPN 状态: 未知";
            for (android.net.Network n : cm.getAllNetworks()) {
                android.net.NetworkCapabilities caps = cm.getNetworkCapabilities(n);
                if (caps != null && caps.hasTransport(
                        android.net.NetworkCapabilities.TRANSPORT_VPN)) {
                    return "⚠️ 检测到 VPN 已开启：流量走隧道，只能看到代理服务器，"
                            + "看不到真实域名。测抓包前请先关 VPN 再强停重开应用。";
                }
            }
            return "VPN 状态: 未开启 ✅";
        } catch (Throwable e) {
            return "VPN 状态: 检测失败 " + e;
        }
    }

    private volatile Context cachedContext = null;

    private Context appContext() {
        Context c = cachedContext;
        if (c != null) return c;
        try {
            Class<?> at = Class.forName("android.app.ActivityThread");
            Object app = at.getMethod("currentApplication").invoke(null);
            cachedContext = (Context) app; // M2: 缓存，免每请求反射
            return cachedContext;
        } catch (Exception e) {
            return null;
        }
    }

    /** 规范化 host：小写、去尾点、去端口（ip:port -> ip）、去方括号。 */
    static String normalizeHost(String host) {
        if (host == null) return "";
        String h = host.trim().toLowerCase(java.util.Locale.ROOT);
        int scheme = h.indexOf("://");
        if (scheme >= 0) h = h.substring(scheme + 3);
        int slash = h.indexOf('/');
        if (slash >= 0) h = h.substring(0, slash);
        if (h.startsWith("[")) {
            int end = h.indexOf(']');
            if (end > 0) h = h.substring(1, end);
        } else {
            int colon = h.lastIndexOf(':');
            // 单冒号且冒号后全数字才当端口（IPv6 多冒号不动）
            if (colon > 0 && h.indexOf(':') == colon
                    && h.substring(colon + 1).matches("[0-9]+")) {
                h = h.substring(0, colon);
            }
        }
        while (h.endsWith(".")) h = h.substring(0, h.length() - 1);
        return h;
    }

    private void refreshRulesIfNeeded() {
        long now = System.currentTimeMillis();
        if (now - rulesLoadedAt < 5000) return;
        if (rulesLoadedAt != 0) {
            // M2: 已加载过则后台单飞刷新，判定用现有快照同步返回，
            // 不让目标网络线程等 ContentResolver IPC（规则最多多旧一轮刷新）。
            // 冷启动（从未加载）仍同步刷新，避免首批请求漏拦。
            if (rulesRefreshing.compareAndSet(false, true)) {
                Thread th = new Thread(() -> {
                    try { refreshRulesSync(); }
                    finally { rulesRefreshing.set(false); }
                }, "adblock-rules-refresh");
                th.setDaemon(true);
                th.start();
            }
            return;
        }
        refreshRulesSync();
    }

    private synchronized void refreshRulesSync() {
        long now = System.currentTimeMillis();
        if (now - rulesLoadedAt < 5000) return;
        Context ctx = appContext();
        if (ctx == null) return; // M1: 未就绪不记账，下次重试
        try {
            Uri uri = new Uri.Builder().scheme("content")
                    .authority(Store.AUTHORITY).path("rules")
                    .appendQueryParameter("pkg", pkg).build();
            Set<String> fresh = new HashSet<>();
            boolean got = false;
            try (Cursor c = ctx.getContentResolver().query(uri, null, null, null, null)) {
                if (c != null) {
                    got = true;
                    while (c.moveToNext()) {
                        if ("true".equals(c.getString(1))) {
                            String n = normalizeHost(c.getString(0));
                            if (!n.isEmpty()) fresh.add(n);
                        }
                    }
                }
            }
            if (!got) return; // 查询失败保留旧规则，不记账
            blockedHosts = Collections.unmodifiableSet(fresh); // S7 整体替换
            // v0.40: 改写规则解析失败不能拖住记账——原实现 JSONArray 抛错
            // 跳到外层 catch，rulesLoadedAt 不更新，之后每个请求都同步
            // 重查 Provider（IPC 风暴）。改写失败保留旧改写规则即可。
            try {
            Uri rewriteUri = new Uri.Builder().scheme("content")
                    .authority(Store.AUTHORITY).path("rules")
                    .appendQueryParameter("pkg", pkg)
                    .appendQueryParameter("type", "rewrite").build();
            try (Cursor c = ctx.getContentResolver()
                    .query(rewriteUri, null, null, null, null)) {
                if (c != null && c.moveToFirst()) {
                    JSONArray arr = new JSONArray(c.getString(1));
                    synchronized (rewriteRules) {
                        rewriteRules.clear();
                        for (int i = 0; i < arr.length(); i++) {
                            rewriteRules.add(arr.getJSONObject(i));
                        }
                    }
                }
            }
            } catch (Exception ignored) {}
            rulesLoadedAt = now; // M1: 屏蔽规则成功才记账
        } catch (Exception ignored) {}
    }

    private boolean isBlocked(String host) {
        String h = normalizeHost(host);
        if (h.isEmpty()) return false;
        refreshRulesIfNeeded();
        for (String b : blockedHosts) { // 快照遍历，无 CME
            if (h.equals(b) || h.endsWith("." + b)) return true;
        }
        return false;
    }

    private void report(String host, String method, String source,
                        boolean blocked, String url) {
        if (host == null || host.isEmpty()) return;
        // 同一域名+路径 2 秒内只报一次，避免刷屏和性能问题
        String key = host + "|" + (url == null ? "" : url);
        long now = System.currentTimeMillis();
        Long last = lastReport.get(key);
        if (last != null && now - last < 2000 && !blocked) return;
        if (appContext() == null && rulesLoadedAt == 0 && logQueue.pending() > 64) {
            return; // L2: Context 未就绪且队列已积压，不记账不吞早期日志
        }
        lastReport.put(key, now);
        if (lastReport.size() > 500) {
            long cutoff = now - 10000;
            lastReport.entrySet().removeIf(e -> e.getValue() < cutoff);
            if (lastReport.size() > 500) lastReport.clear();
        }
        LogEvent e = new LogEvent();
        e.host = host; e.method = method; e.source = source;
        e.blocked = blocked; e.url = url; e.time = now;
        enqueueLog(e); // M2: 只入队，不在网络线程做 IPC
    }


    private boolean sendViaProvider(Context ctx, LogEvent e) {
        try {
            ContentValues v = new ContentValues();
            v.put("pkg", pkg);
            v.put("host", e.host.toLowerCase());
            v.put("method", e.method == null ? "" : e.method);
            v.put("source", e.source);
            v.put("blocked", e.blocked);
            v.put("url", e.url == null ? "" : e.url);
            v.put("time", e.time);
            v.put("reqHeaders", cap(e.reqHeaders));
            v.put("reqBody", cap(e.reqBody));
            v.put("respCode", e.respCode);
            v.put("respHeaders", cap(e.respHeaders));
            v.put("respBody", cap(e.respBody));
            v.put("duration", e.durationMs);
            v.put("reqSize", e.reqSize);
            v.put("respSize", e.respSize);
            Uri uri = Uri.parse("content://" + Store.AUTHORITY + "/logs");
            return ctx.getContentResolver().insert(uri, v) != null;
        } catch (Exception ex) {
            return false;
        }
    }

    /** 返回是否成功入队（M2 异步发送，不代表已落盘）。 */
    private boolean reportDetail(String host, String method, String source,
                              boolean blocked, String url, String reqHeaders,
                              String reqBody, int respCode, String respHeaders,
                              String respBody, long durationMs,
                              long reqSize, long respSize) {
        if (host == null || host.isEmpty()) return false;
        LogEvent e = new LogEvent();
        e.host = host; e.method = method; e.source = source;
        e.blocked = blocked; e.url = url;
        e.reqHeaders = reqHeaders; e.reqBody = reqBody;
        e.respCode = respCode; e.respHeaders = respHeaders;
        e.respBody = respBody; e.durationMs = durationMs;
        e.reqSize = reqSize; e.respSize = respSize;
        e.time = System.currentTimeMillis();
        return enqueueLog(e);
    }

    private String cap(String s) {
        if (s == null) return "";
        if (s.length() <= 16000) return s;
        int end = 16000;
        // v0.40: 不截断代理对，避免孤立高代理进日志乱码
        if (Character.isHighSurrogate(s.charAt(end - 1))) end--;
        return s.substring(0, end) + "\n…（已截断，原长 " + s.length() + " 字符）";
    }

    private String hostOf(String url) {
        try {
            String h = Uri.parse(url).getHost();
            return h == null ? "" : h;
        } catch (Exception e) {
            return "";
        }
    }

    // ---------- DNS：域名级记录与屏蔽 ----------

    private void hookDns() {
        try {
            XposedHelpers.findAndHookMethod(InetAddress.class, "getAllByName",
                    String.class, new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam param) {
                            String host = (String) param.args[0];
                            if (host == null || host.isEmpty()) return;
                            boolean blocked = isBlocked(host);
                            report(host, "", "DNS", blocked, "");
                            if (blocked) {
                                param.setThrowable(new UnknownHostException(
                                        "Blocked by 广告拦截助手: " + host));
                            }
                        }
                    });
        } catch (Throwable t) {
            XposedBridge.log("[广告拦截助手] DNS hook 失败: " + t);
        }
    }

    // ---------- HttpURLConnection ----------

    private void hookUrlConnection() {
        // M12: 无参 + openConnection(Proxy) 两重载都挂
        XC_MethodHook hook = new XC_MethodHook() {
            @Override
            protected void afterHookedMethod(MethodHookParam param) {
                URL url = (URL) param.thisObject;
                String host = url.getHost();
                boolean blocked = isBlocked(host);
                report(host, "", "URLConnection", blocked, url.toString());
                if (blocked) {
                    param.setThrowable(new UnknownHostException(
                            "Blocked by 广告拦截助手: " + host));
                }
            }
        };
        try {
            XposedHelpers.findAndHookMethod(URL.class, "openConnection", hook);
        } catch (Throwable t) {
            XposedBridge.log("[广告拦截助手] URLConnection hook 失败: " + t);
        }
        try {
            XposedHelpers.findAndHookMethod(URL.class, "openConnection",
                    java.net.Proxy.class, hook);
        } catch (Throwable t) {
            XposedBridge.log("[广告拦截助手] openConnection(Proxy) hook 失败: " + t);
        }
    }

    // ---------- WebView ----------

    private void hookWebView() {
        XC_MethodHook hook = new XC_MethodHook() {
            @Override
            protected void beforeHookedMethod(MethodHookParam param) {
                String url = (String) param.args[0];
                if (url == null || url.startsWith("about:") || url.startsWith("data:")) return;
                String host = hostOf(url);
                boolean blocked = isBlocked(host);
                report(host, "GET", "WebView", blocked, url);
                if (blocked) param.setResult(null);
            }
        };
        try {
            XposedHelpers.findAndHookMethod(WebView.class, "loadUrl", String.class, hook);
            XposedHelpers.findAndHookMethod(WebView.class, "loadUrl",
                    String.class, Map.class, hook);
        } catch (Throwable t) {
            XposedBridge.log("[广告拦截助手] WebView hook 失败: " + t);
        }
        // M12: postUrl / loadDataWithBaseURL 首参同为 URL，复用同一判定
        try {
            XposedHelpers.findAndHookMethod(WebView.class, "postUrl",
                    String.class, byte[].class, hook);
        } catch (Throwable t) {
            XposedBridge.log("[广告拦截助手] WebView.postUrl hook 失败: " + t);
        }
        try {
            XposedHelpers.findAndHookMethod(WebView.class, "loadDataWithBaseURL",
                    String.class, String.class, String.class, String.class,
                    String.class, hook);
        } catch (Throwable t) {
            XposedBridge.log("[广告拦截助手] loadDataWithBaseURL hook 失败: " + t);
        }
    }

    // ---------- OkHttp：完整 URL + 合成空响应屏蔽 ----------

    /** v0.41: OkHttp4 RealCall 在 <base>.internal.connection，Callback/
     *  Call/ResponseBody 在 <base>。原按同一 prefix 找，enqueue 找
     *  Callback 必失败被吞（屏蔽不生效），Builder 侧又因找不到
     *  RealCall 开 capture 与 RealCall 重复抓取。统一归一到 base。 */
    private static String okBasePrefix(String prefix) {
        String suf = ".internal.connection";
        return prefix.endsWith(suf)
                ? prefix.substring(0, prefix.length() - suf.length()) : prefix;
    }
    private Class<?> findRealCall(String base, ClassLoader cl) {
        try { return XposedHelpers.findClass(base + ".RealCall", cl); }
        catch (Throwable t) {
            return XposedHelpers.findClass(
                    base + ".internal.connection.RealCall", cl);
        }
    }

    private void hookOkHttp(final ClassLoader cl) {
        List<String> prefixes = new ArrayList<>();
        prefixes.add("okhttp3");
        prefixes.add("com.squareup.okhttp3");
        for (String p : scanDexPrefixes(".OkHttpClient$Builder")) {
            p = okBasePrefix(p);
            if (!prefixes.contains(p)) prefixes.add(p);
        }
        for (String p : scanDexPrefixes(".RealCall")) {
            p = okBasePrefix(p);
            if (!prefixes.contains(p)) prefixes.add(p);
        }
        for (final String prefix : prefixes) {
            if (hookedOkPrefixes.contains(prefix)) continue;
            boolean any = false;
            // RealCall 全量抓取（不依赖 Builder）
            try {
                findRealCall(prefix, cl);
                any = hookOkHttpRealCallFull(prefix, cl);
            } catch (Throwable ignored) {}
            // Builder 拦截器：负责屏蔽空响应与改写（记录交给 RealCall，避免重复）
            try {
                Class<?> builderClass = XposedHelpers.findClass(
                        prefix + ".OkHttpClient$Builder", cl);
                final Class<?> interceptorClass = XposedHelpers.findClass(
                        prefix + ".Interceptor", cl);
                final boolean realCallHooked = any;
                XposedHelpers.findAndHookMethod(builderClass, "build",
                        new XC_MethodHook() {
                            @Override
                            protected void beforeHookedMethod(MethodHookParam param) {
                                try {
                                    // M11: 同一 Builder 多次 build 只加一层拦截器
                                    synchronized (instrumentedBuilders) {
                                        if (!instrumentedBuilders.add(param.thisObject)) return;
                                    }
                                    OkHttpHandler handler =
                                            new OkHttpHandler(prefix, cl);
                                    handler.capture = !realCallHooked;
                                    Object interceptor = Proxy.newProxyInstance(
                                            cl, new Class<?>[]{interceptorClass},
                                            handler);
                                    Method add = param.thisObject.getClass()
                                            .getMethod("addInterceptor", interceptorClass);
                                    add.invoke(param.thisObject, interceptor);
                                } catch (Throwable ignored) {}
                            }
                        });
                any = true;
                diag("OkHttp Hook 成功: " + prefix);
            } catch (Throwable ignored) {}
            if (any) hookedOkPrefixes.add(prefix);
        }
    }

    private class OkHttpHandler implements InvocationHandler {
        final ThreadLocal<Boolean> lastRespComplete = new ThreadLocal<>();
        private final String prefix;
        private final ClassLoader cl;
        boolean capture = true;

        OkHttpHandler(String prefix, ClassLoader cl) {
            this.prefix = prefix;
            this.cl = cl;
        }

        @Override
        public Object invoke(Object proxy, Method method, Object[] args) throws Throwable {
            if (!"intercept".equals(method.getName())) {
                // M11: equals/hashCode/toString 不能返回 null
                String mn = method.getName();
                if ("hashCode".equals(mn)) return System.identityHashCode(proxy);
                if ("equals".equals(mn)) return proxy == (args == null ? null : args[0]);
                if ("toString".equals(mn)) return "AdBlockInterceptor(" + prefix + ")";
                return null;
            }
            if (args == null || args.length == 0) return null;
            Object chain = args[0];
            Object request;
            String url;
            try {
                request = chain.getClass().getMethod("request").invoke(chain);
                url = String.valueOf(
                        request.getClass().getMethod("url").invoke(request));
            } catch (InvocationTargetException e) {
                throw e.getCause() != null ? e.getCause() : e; // S6 解包
            }
            String httpMethod = "";
            try {
                httpMethod = String.valueOf(
                        request.getClass().getMethod("method").invoke(request));
            } catch (Exception ignored) {}
            String host = hostOf(url);
            boolean blocked = isBlocked(host);
            String reqHeaders = headersToString(safeCall(request, "headers"));
            String reqBody = readRequestBody(request);
            long reqSize = bodySize(safeCall(request, "body"), reqBody);
            if (blocked) {
                if (capture) reportDetail(host, httpMethod, "OkHttp", true, url,
                        reqHeaders, reqBody, 204, "", "（已被屏蔽，返回空响应）",
                        0, reqSize, 0);
                Object fake = fakeResponse(request);
                if (fake != null) return fake;
                throw new UnknownHostException("Blocked by 广告拦截助手: " + host);
            }
            long start = System.currentTimeMillis();
            Object response;
            try {
                response = chain.getClass()
                        .getMethod("proceed", request.getClass())
                        .invoke(chain, request);
            } catch (InvocationTargetException e) {
                // S6: IOException 等原样抛回应用，不包 InvocationTargetException
                throw e.getCause() != null ? e.getCause() : e;
            }
            long duration = System.currentTimeMillis() - start;
            int code = 0;
            try {
                code = (Integer) response.getClass().getMethod("code").invoke(response);
            } catch (Exception ignored) {}
            String respHeaders = headersToString(safeCall(response, "headers"));
            String respBody = readResponseBody(response);
            long respSize = bodySize(safeCall(response, "body"), respBody);
            Object rewritten = applyRewrite(response, url, host, respBody);
            if (rewritten != null) {
                if (capture) reportDetail(host, httpMethod, "OkHttp", false, url,
                        reqHeaders, reqBody, code, respHeaders,
                        respBody + "\n（响应体已被改写规则修改）", duration,
                        reqSize, respSize);
                return rewritten;
            }
            if (capture) reportDetail(host, httpMethod, "OkHttp", false, url,
                    reqHeaders, reqBody, code, respHeaders, respBody, duration,
                    reqSize, respSize);
            return response;
        }

        long bodySize(Object body, String text) {
            try {
                if (body != null) {
                    Object len = body.getClass()
                            .getMethod("contentLength").invoke(body);
                    if (len instanceof Number && ((Number) len).longValue() > 0) {
                        return ((Number) len).longValue();
                    }
                }
            } catch (Exception ignored) {}
            return text == null ? 0
                    : text.getBytes(StandardCharsets.UTF_8).length;
        }

        Object safeCall(Object target, String name) {
            try {
                return target.getClass().getMethod(name).invoke(target);
            } catch (Exception e) {
                return null;
            }
        }

        String headersToString(Object headers) {
            if (headers == null) return "";
            try {
                int size = (Integer) headers.getClass().getMethod("size").invoke(headers);
                StringBuilder sb = new StringBuilder();
                for (int i = 0; i < size; i++) {
                    Object name = headers.getClass()
                            .getMethod("name", int.class).invoke(headers, i);
                    Object value = headers.getClass()
                            .getMethod("value", int.class).invoke(headers, i);
                    sb.append(name).append(": ").append(value).append('\n');
                }
                return sb.toString().trim();
            } catch (Exception e) {
                return "";
            }
        }

        String readRequestBody(Object request) {
            try {
                Object body = safeCall(request, "body");
                if (body == null) return "";
                Object oneShot = safeCall(body, "isOneShot");
                Object duplex = safeCall(body, "isDuplex");
                if (Boolean.TRUE.equals(oneShot) || Boolean.TRUE.equals(duplex)) {
                    return "（流式/一次性请求体，未抓取）";
                }
                // S6: 先看长度，大请求体不全量进内存
                long declared = -1;
                try {
                    Object cl2 = body.getClass().getMethod("contentLength").invoke(body);
                    if (cl2 instanceof Number) declared = ((Number) cl2).longValue();
                } catch (Exception ignored) {}
                if (declared > 65536L) {
                    return "（请求体过大 " + declared + " 字节，未抓取）";
                }
                if (declared < 0) {
                    // 长度未知可能是一次性大流，不冒险 writeTo 全量
                    return "（请求体长度未知，未抓取）";
                }
                Class<?> bufferClass = Class.forName("okio.Buffer", true, cl);
                Object buffer = bufferClass.newInstance();
                body.getClass().getMethod("writeTo",
                        Class.forName("okio.BufferedSink", true, cl))
                        .invoke(body, buffer);
                long size = (Long) bufferClass.getMethod("size").invoke(buffer);
                byte[] bytes = (byte[]) bufferClass
                        .getMethod("readByteArray", long.class)
                        .invoke(buffer, Math.min(size, 65536L));
                return bytesToText(bytes, size);
            } catch (Throwable t) {
                return "（请求体读取失败: " + t.getClass().getSimpleName() + "）";
            }
        }

        String readResponseBody(Object response) {
            lastRespComplete.set(false);
            try {
                Object body = safeCall(response, "body");
                long declared = -1;
                String ctype = "";
                if (body != null) {
                    try {
                        Object cl2 = body.getClass()
                                .getMethod("contentLength").invoke(body);
                        if (cl2 instanceof Number) declared = ((Number) cl2).longValue();
                    } catch (Exception ignored) {}
                    Object ct = safeCall(body, "contentType");
                    if (ct != null) ctype = String.valueOf(ct).toLowerCase();
                }
                // S6: 流式类型不 peek，避免扣住长连接
                if (ctype.contains("text/event-stream")
                        || ctype.contains("application/octet-stream")
                        || ctype.startsWith("video/") || ctype.startsWith("audio/")) {
                    return "（流式响应，未抓取）";
                }
                long peekLen = declared >= 0 && declared <= 65536L
                        ? Math.max(declared, 1) : 16384L;
                Object peek = response.getClass()
                        .getMethod("peekBody", long.class).invoke(response, peekLen);
                if (peek == null) return "";
                byte[] bytes = (byte[]) peek.getClass()
                        .getMethod("bytes").invoke(peek);
                // 只有完整拿到（长度已知且未截断）才允许改写
                lastRespComplete.set(declared >= 0 && declared <= 65536L
                        && bytes.length >= declared);
                return bytesToText(bytes, declared >= 0 ? declared : bytes.length);
            } catch (Throwable t) {
                return "（响应体读取失败: " + t.getClass().getSimpleName() + "）";
            }
        }

        private String bytesToText(byte[] bytes, long totalSize) {
            if (bytes == null || bytes.length == 0) return "";
            // gzip 自动解压
            if (bytes.length > 2 && (bytes[0] & 0xff) == 0x1f
                    && (bytes[1] & 0xff) == 0x8b) {
                try (GZIPInputStream gz = new GZIPInputStream(
                        new ByteArrayInputStream(bytes))) {
                    ByteArrayOutputStream out = new ByteArrayOutputStream();
                    byte[] chunk = new byte[8192];
                    int n;
                    while ((n = gz.read(chunk)) > 0 && out.size() < 65536) {
                        out.write(chunk, 0, n);
                    }
                    return bytesToText(out.toByteArray(), totalSize);
                } catch (Exception ignored) {}
            }
            String text = new String(bytes, StandardCharsets.UTF_8);
            int control = 0;
            for (int i = 0; i < text.length(); i++) {
                char c = text.charAt(i);
                if (c < 32 && c != '\n' && c != '\r' && c != '\t') control++;
            }
            if (text.length() > 0 && control * 10 > text.length()) {
                int preview = Math.min(bytes.length, 512);
                return "（二进制数据，共 " + totalSize + " 字节，前 " + preview +
                        " 字节 Base64）\\n" + Base64.encodeToString(
                        java.util.Arrays.copyOf(bytes, preview), Base64.NO_WRAP);
            }
            return text;
        }

        /** 按规则改写响应体：查找替换或全文替换。无匹配返回 null。 */
        Object applyRewrite(Object response, String url, String host,
                                    String originalText) {
            try {
                refreshRulesIfNeeded();
                JSONObject matched = null;
                synchronized (rewriteRules) {
                    for (JSONObject rule : rewriteRules) {
                        if (!rule.optBoolean("enabled", true)) continue;
                        String ruleHost = rule.optString("host").toLowerCase();
                        String path = rule.optString("path");
                        if ((host.equals(ruleHost) || host.endsWith("." + ruleHost))
                                && (path.isEmpty() || url.contains(path))) {
                            matched = rule;
                            break;
                        }
                    }
                }
                if (matched == null) return null;
                // S6: 截断文本不能替换整个响应体
                if (!Boolean.TRUE.equals(lastRespComplete.get())) return null;
                if (originalText == null || originalText.startsWith("（二进制")
                        || originalText.startsWith("（响应体读取失败")) return null;
                String mode = matched.optString("mode", "findReplace");
                String newText;
                if ("replaceAll".equals(mode)) {
                    newText = matched.optString("replace");
                } else {
                    String find = matched.optString("find");
                    if (find.isEmpty() || !originalText.contains(find)) return null;
                    newText = originalText.replace(find,
                            matched.optString("replace"));
                }
                Object body = safeCall(response, "body");
                Object contentType = body == null ? null : safeCall(body, "contentType");
                Class<?> bodyClass = XposedHelpers.findClass(
                        prefix + ".ResponseBody", cl);
                byte[] newBytes = newText.getBytes(StandardCharsets.UTF_8);
                Object newBody;
                try {
                    newBody = bodyClass.getMethod("create",
                            XposedHelpers.findClass(prefix + ".MediaType", cl),
                            byte[].class).invoke(null, contentType, newBytes);
                } catch (NoSuchMethodException e) {
                    newBody = bodyClass.getMethod("create",
                            byte[].class,
                            XposedHelpers.findClass(prefix + ".MediaType", cl))
                            .invoke(null, newBytes, contentType);
                }
                Object builder = response.getClass()
                        .getMethod("newBuilder").invoke(response);
                try {
                    builder = call(builder, "removeHeader", "Content-Encoding");
                    builder = call(builder, "removeHeader", "Content-Length");
                } catch (Exception ignored) {}
                int newCode = matched.optInt("code", 0);
                if (newCode > 0) builder = call(builder, "code", newCode);
                builder = call(builder, "body", newBody);
                Object rewritten = builder.getClass()
                        .getMethod("build").invoke(builder);
                // v0.41: 关原始 body 释放连接回池，原泄漏致连接池耗尽
                try { if (body != null) body.getClass()
                        .getMethod("close").invoke(body); }
                catch (Exception ignored) {}
                XposedBridge.log("[广告拦截助手] 已改写响应体: " + url);
                return rewritten;
            } catch (Throwable t) {
                XposedBridge.log("[广告拦截助手] 改写失败: " + t);
                return null;
            }
        }

        /** 合成 204 空响应，让广告 SDK 以为请求成功但没拿到广告。 */
        private Object fakeResponse(Object request) {
            try {
                Class<?> responseBuilder = XposedHelpers.findClass(
                        prefix + ".Response$Builder", cl);
                Class<?> protocolClass = XposedHelpers.findClass(
                        prefix + ".Protocol", cl);
                Object protocol = Enum.valueOf(
                        (Class<Enum>) protocolClass, "HTTP_1_1");
                Object builder = responseBuilder.newInstance();
                builder = call(builder, "request", request);
                builder = call(builder, "protocol", protocol);
                builder = call(builder, "code", 204);
                builder = call(builder, "message", "Blocked");
                Object body = emptyBody();
                if (body != null) builder = call(builder, "body", body);
                return builder.getClass().getMethod("build").invoke(builder);
            } catch (Throwable t) {
                return null;
            }
        }

        private Object call(Object target, String name, Object arg) throws Exception {
            for (Method m : target.getClass().getMethods()) {
                if (m.getName().equals(name) && m.getParameterTypes().length == 1
                        && wrap(m.getParameterTypes()[0]).isInstance(arg)) {
                    return m.invoke(target, arg);
                }
            }
            throw new NoSuchMethodException(name);
        }

        private Class<?> wrap(Class<?> c) {
            if (!c.isPrimitive()) return c;
            if (c == int.class) return Integer.class;
            if (c == long.class) return Long.class;
            if (c == boolean.class) return Boolean.class;
            return c;
        }

        private Object emptyBody() {
            try {
                Class<?> bodyClass = XposedHelpers.findClass(
                        prefix + ".ResponseBody", cl);
                Class<?> mediaTypeClass = XposedHelpers.findClass(
                        prefix + ".MediaType", cl);
                Object mediaType = mediaTypeClass
                        .getMethod("parse", String.class).invoke(null, "text/plain");
                // OkHttp4: create(String, MediaType)；OkHttp3: create(MediaType, String)
                try {
                    return bodyClass.getMethod("create", String.class, mediaTypeClass)
                            .invoke(null, "", mediaType);
                } catch (NoSuchMethodException e) {
                    return bodyClass.getMethod("create", mediaTypeClass, String.class)
                            .invoke(null, mediaType, "");
                }
            } catch (Throwable t) {
                return null;
            }
        }
    }

    // ---------- 更多通道：Cronet / Volley / Socket / SNI / HttpsURLConnection ----------

    private void hookExtraChannels(ClassLoader cl) {
        hookCronet(cl);
        hookVolley(cl);
        hookSocket();
        hookSslSni();
        hookHttpsUrlConnectionImpl();
    }

    private final Set<String> hookingInProgress = java.util.Collections.synchronizedSet(new java.util.HashSet<String>());
    private final Set<String> hookedCronetClasses =
            ConcurrentHashMap.newKeySet();

    /** Cronet（Chrome 内核网络栈，很多大厂应用在用）：记录 URL，屏蔽时改成无效地址。 */
    private void hookCronet(ClassLoader cl) {
        String[] engines = {
                "org.chromium.net.CronetEngine",
                "org.chromium.net.impl.CronetEngineImpl",
                "com.google.android.gms.net.CronetEngineImpl"};
        for (String name : engines) {
            try {
                hookCronetClass(XposedHelpers.findClass(name, cl));
            } catch (Throwable ignored) {}
        }
    }

    /**
     * M12: 真挂 newUrlRequestBuilder；挂不上明示「未挂」不假成功。
     * 动态加载的 Cronet 也走这里（loadClass/dex 扫描发现时调用）。
     */
    private boolean hookCronetClass(Class<?> engine) {
        String name = engine.getName();
        if (hookedCronetClasses.contains(name)) return true;
        try {
            java.util.Set<XC_MethodHook.Unhook> hooks =
                    XposedBridge.hookAllMethods(engine, "newUrlRequestBuilder",
                    new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam param) {
                            if (param.args.length == 0
                                    || !(param.args[0] instanceof String)) return;
                            String url = (String) param.args[0];
                            String host = hostOf(url);
                            boolean blocked = isBlocked(host);
                            report(host, "", "Cronet", blocked, url);
                            if (blocked) {
                                param.args[0] = "https://blocked.invalid/";
                            }
                        }
                    });
            if (hooks == null || hooks.isEmpty()) {
                diag("Cronet 未挂（无 newUrlRequestBuilder 方法）: " + name);
                return false;
            }
            hookedCronetClasses.add(name);
            diag("Cronet Hook 成功: " + name + " 方法数=" + hooks.size());
            return true;
        } catch (Throwable t) {
            diag("Cronet 未挂（Hook 失败）: " + name + ": " + t);
            return false;
        }
    }

    private void hookVolley(ClassLoader cl) {
        try {
            Class<?> queue = XposedHelpers.findClass(
                    "com.android.volley.RequestQueue", cl);
            XposedBridge.hookAllMethods(queue, "add", new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) {
                    try {
                        Object request = param.args[0];
                        String url = String.valueOf(request.getClass()
                                .getMethod("getUrl").invoke(request));
                        String host = hostOf(url);
                        boolean blocked = isBlocked(host);
                        report(host, "", "Volley", blocked, url);
                        if (blocked) {
                            request.getClass().getMethod("cancel").invoke(request);
                        }
                    } catch (Exception ignored) {}
                }
            });
        } catch (Throwable ignored) {}
    }

    /** Socket 连接：能看到目标主机名/IP（Native 通道也能覆盖一部分）。 */
    private void hookSocket() {
        XC_MethodHook connectHook = new XC_MethodHook() {
            @Override
            protected void beforeHookedMethod(MethodHookParam param) {
                try {
                    java.net.InetSocketAddress addr =
                            (java.net.InetSocketAddress) param.args[0];
                    String host = addr.getHostString();
                    if (host == null || host.isEmpty()
                            || "localhost".equals(host)
                            || host.startsWith("127.")) return;
                    boolean blocked = isBlocked(host);
                    report(host, "", "Socket", blocked,
                            host + ":" + addr.getPort());
                    if (blocked) {
                        param.setThrowable(new UnknownHostException(
                                "Blocked by 广告拦截助手: " + host));
                    }
                } catch (Exception ignored) {}
            }
        };
        try {
            XposedHelpers.findAndHookMethod(java.net.Socket.class, "connect",
                    java.net.SocketAddress.class, int.class, connectHook);
        } catch (Throwable t) {
            XposedBridge.log("[广告拦截助手] Socket hook 失败: " + t);
        }
        // M12: 单参 connect（内部虽转调两参版，显式挂上防实现差异；上报去重）
        try {
            XposedHelpers.findAndHookMethod(java.net.Socket.class, "connect",
                    java.net.SocketAddress.class, connectHook);
        } catch (Throwable t) {
            XposedBridge.log("[广告拦截助手] Socket.connect(addr) hook 失败: " + t);
        }
        // M12: 带主机名的构造器在构造内就解析+连接，before 判定才能拦
        XC_MethodHook ctorHostHook = new XC_MethodHook() {
            @Override
            protected void beforeHookedMethod(MethodHookParam param) {
                try {
                    String host = null;
                    int port = 0;
                    if (param.args[0] instanceof String) {
                        host = (String) param.args[0];
                    } else if (param.args[0] instanceof InetAddress) {
                        host = ((InetAddress) param.args[0]).getHostAddress();
                    }
                    if (param.args.length > 1
                            && param.args[1] instanceof Integer) {
                        port = (Integer) param.args[1];
                    }
                    if (host == null || host.isEmpty()
                            || "localhost".equals(host)
                            || host.startsWith("127.")) return;
                    boolean blocked = isBlocked(host);
                    report(host, "", "Socket", blocked, host + ":" + port);
                    if (blocked) {
                        param.setThrowable(new UnknownHostException(
                                "Blocked by 广告拦截助手: " + host));
                    }
                } catch (Exception ignored) {}
            }
        };
        Object[][] ctors = {
                {String.class, int.class},
                {String.class, int.class, InetAddress.class, int.class},
                {InetAddress.class, int.class},
                {InetAddress.class, int.class, InetAddress.class, int.class},
        };
        for (Object[] sig : ctors) {
            try {
                Object[] args = new Object[sig.length + 1];
                System.arraycopy(sig, 0, args, 0, sig.length);
                args[sig.length] = ctorHostHook;
                XposedHelpers.findAndHookConstructor(
                        java.net.Socket.class, args);
            } catch (Throwable t) {
                XposedBridge.log("[广告拦截助手] Socket 构造器 hook 失败 "
                        + java.util.Arrays.toString(sig) + ": " + t);
            }
        }
    }

    /** TLS SNI：HTTPS 握手时的服务器域名（加密前可见）。 */
    private void hookSslSni() {
        try {
            XposedHelpers.findAndHookMethod(javax.net.ssl.SSLSocket.class,
                    "startHandshake", new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam param) {
                            try {
                                javax.net.ssl.SSLSocket socket =
                                        (javax.net.ssl.SSLSocket) param.thisObject;
                                String host = socket.getSession().getPeerHost();
                                if (host == null || host.isEmpty()) return;
                                boolean blocked = isBlocked(host);
                                report(host, "", "TLS-SNI", blocked, "https://" + host);
                                if (blocked) {
                                    param.setThrowable(new UnknownHostException(
                                            "Blocked by 广告拦截助手: " + host));
                                }
                            } catch (Exception ignored) {}
                        }
                    });
        } catch (Throwable t) {
            XposedBridge.log("[广告拦截助手] SNI hook 失败: " + t);
        }
    }

    private void hookHttpsUrlConnectionImpl() {
        String[] classes = {
                "com.android.okhttp.internal.huc.HttpsURLConnectionImpl",
                "com.android.okhttp.internal.huc.HttpURLConnectionImpl",
                "sun.net.www.protocol.https.HttpsURLConnectionImpl"};
        for (String name : classes) {
            try {
                Class<?> cls = Class.forName(name);
                XC_MethodHook hook = new XC_MethodHook() {
                    @Override
                    protected void beforeHookedMethod(MethodHookParam param) {
                        try {
                            URL url = (URL) param.thisObject.getClass()
                                    .getMethod("getURL").invoke(param.thisObject);
                            String host = url.getHost();
                            boolean blocked = isBlocked(host);
                            report(host, "", "HttpsURLConnection", blocked,
                                    url.toString());
                            if (blocked) {
                                param.setThrowable(new UnknownHostException(
                                        "Blocked by 广告拦截助手: " + host));
                            }
                        } catch (Exception ignored) {}
                    }
                };
                XposedBridge.hookAllMethods(cls, "connect", hook);
                XposedBridge.hookAllMethods(cls, "getInputStream",
                        new XC_MethodHook() {
                            @Override
                            protected void afterHookedMethod(MethodHookParam param) {
                                // v0.41: 原方法抛错时 getResponseCode 会再调
                                // getInputStream 递归爆栈崩目标应用，直接跳过
                                if (param.hasThrowable()) return;
                                try {
                                    Object conn = param.thisObject;
                                    URL url = (URL) conn.getClass()
                                            .getMethod("getURL").invoke(conn);
                                    int code = 0;
                                    try {
                                        code = (Integer) conn.getClass()
                                                .getMethod("getResponseCode")
                                                .invoke(conn);
                                    } catch (Exception ignored) {}
                                    StringBuilder respHeaders = new StringBuilder();
                                    try {
                                        Map<?, ?> fields = (Map<?, ?>) conn.getClass()
                                                .getMethod("getHeaderFields")
                                                .invoke(conn);
                                        for (Map.Entry<?, ?> e : fields.entrySet()) {
                                            respHeaders.append(e.getKey() == null
                                                    ? "Status" : e.getKey())
                                                    .append(": ")
                                                    .append(e.getValue())
                                                    .append('\n');
                                        }
                                    } catch (Exception ignored) {}
                                    StringBuilder reqHeaders = new StringBuilder();
                                    try {
                                        Map<?, ?> props = (Map<?, ?>) conn.getClass()
                                                .getMethod("getRequestProperties")
                                                .invoke(conn);
                                        for (Map.Entry<?, ?> e : props.entrySet()) {
                                            reqHeaders.append(e.getKey())
                                                    .append(": ")
                                                    .append(e.getValue())
                                                    .append('\n');
                                        }
                                    } catch (Exception ignored) {}
                                    long respSize = 0;
                                    try {
                                        respSize = (Long) conn.getClass()
                                                .getMethod("getContentLengthLong")
                                                .invoke(conn);
                                        if (respSize < 0) respSize = 0;
                                    } catch (Exception ignored) {}
                                    reportDetail(url.getHost(), "",
                                            "HttpsURLConnection", false,
                                            url.toString(),
                                            reqHeaders.toString(), "", code,
                                            respHeaders.toString(),
                                            "（URLConnection 响应体由应用读取，未抓取）",
                                            0, 0, respSize);
                                } catch (Exception ignored) {}
                            }
                        });
            } catch (Throwable ignored) {}
        }
    }



    private final Set<String> hookedOkPrefixes = ConcurrentHashMap.newKeySet();
    private String appSourceDir;
    private String[] appSplitDirs;

    /** 扫描目标应用 dex，找出被改名/混淆的 OkHttp 与 Cronet 前缀。 */
    private List<String> scanDexPrefixes(String suffix) {
        List<String> out = new ArrayList<>();
        List<String> paths = new ArrayList<>();
        if (appSourceDir != null) paths.add(appSourceDir);
        if (appSplitDirs != null) {
            for (String p : appSplitDirs) paths.add(p);
        }
        for (String path : paths) {
            try {
                dalvik.system.DexFile dex = new dalvik.system.DexFile(path);
                java.util.Enumeration<String> entries = dex.entries();
                while (entries.hasMoreElements()) {
                    String name = entries.nextElement();
                    if (name.endsWith(suffix)) {
                        String prefix = name.substring(
                                0, name.length() - suffix.length());
                        if (!out.contains(prefix)) out.add(prefix);
                    }
                }
                dex.close();
            } catch (Throwable ignored) {}
        }
        diag("dex 扫描 " + suffix + " -> "
                + (out.isEmpty() ? "未找到" : out.toString()));
        return out;
    }

    private Object realCallRequest(Object realCall) {
        for (String field : new String[]{"originalRequest", "request"}) {
            try {
                return XposedHelpers.getObjectField(realCall, field);
            } catch (Throwable ignored) {}
        }
        try {
            return realCall.getClass().getMethod("request").invoke(realCall);
        } catch (Exception e) {
            return null;
        }
    }

    /** OkHttp RealCall 全量抓取：不依赖 Builder，new OkHttpClient() 也能抓。 */
    private boolean hookOkHttpRealCallFull(String rawPrefix, final ClassLoader cl) {
        final String prefix = okBasePrefix(rawPrefix);
        try {
            Class<?> realCall = findRealCall(prefix, cl);
            final OkHttpHandler helper = new OkHttpHandler(prefix, cl);

            XposedBridge.hookAllMethods(realCall, "execute", new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) {
                    try {
                        Object request = realCallRequest(param.thisObject);
                        if (request == null) return;
                        String url = String.valueOf(request.getClass()
                                .getMethod("url").invoke(request));
                        String host = hostOf(url);
                        if (isBlocked(host)) {
                            reportDetail(host, "", "OkHttp", true, url,
                                    helper.headersToString(
                                            helper.safeCall(request, "headers")),
                                    helper.readRequestBody(request), 204, "",
                                    "（已被屏蔽）", 0, 0, 0);
                            param.setThrowable(new UnknownHostException(
                                    "Blocked by 广告拦截助手: " + host));
                        }
                    } catch (Exception ignored) {}
                }

                @Override
                protected void afterHookedMethod(MethodHookParam param) {
                    try {
                        if (param.getThrowable() != null
                                || param.getResult() == null) return;
                        captureOkResponse(prefix, cl, helper,
                                realCallRequest(param.thisObject),
                                param.getResult(), param);
                    } catch (Exception ignored) {}
                }
            });

            XposedBridge.hookAllMethods(realCall, "enqueue", new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) {
                    try {
                        final Object request = realCallRequest(param.thisObject);
                        if (request == null || param.args.length == 0) return;
                        String url = String.valueOf(request.getClass()
                                .getMethod("url").invoke(request));
                        String host = hostOf(url);
                        final Object originalCallback = param.args[0];
                        if (originalCallback == null) return;
                        Class<?> callbackClass = XposedHelpers.findClass(
                                prefix + ".Callback", cl);
                        Object wrapped = Proxy.newProxyInstance(cl,
                                new Class<?>[]{callbackClass},
                                (proxy, method, args) -> {
                                    if ("hashCode".equals(method.getName()))
                                        return System.identityHashCode(proxy);
                                    if ("equals".equals(method.getName()))
                                        return proxy == (args == null ? null : args[0]);
                                    if ("toString".equals(method.getName()))
                                        return "AdBlockCallback";
                                    if ("onResponse".equals(method.getName())
                                            && args != null && args.length == 2) {
                                        Object response = args[1];
                                        Object rewritten = captureOkResponse(
                                                prefix, cl, helper, request,
                                                response, null);
                                        if (rewritten != null) args[1] = rewritten;
                                    }
                                    try {
                                        return method.invoke(originalCallback, args);
                                    } catch (java.lang.reflect.InvocationTargetException e) {
                                        // v0.41: 解包，否则 IOException 变
                                        // UndeclaredThrowable 崩分发线程
                                        throw e.getCause() != null
                                                ? e.getCause() : e;
                                    }
                                });
                        param.args[0] = wrapped;
                        if (isBlocked(host)) {
                            // v0.42: 先排 onFailure 再记屏蔽日志，原先记后排，
                            // 排不上时请求照常发出却留一条假屏蔽记录
                            // 让回调走 onFailure，并阻止真实请求
                            boolean scheduled = false;
                            try {
                                Class<?> ioClass = java.io.IOException.class;
                                Method onFailure = callbackClass.getMethod(
                                        "onFailure",
                                        XposedHelpers.findClass(prefix + ".Call", cl),
                                        ioClass);
                                // M11: enqueue 异步约定，onFailure 不在调用线程同步回调
                                final Object cb = originalCallback;
                                final Object call = param.thisObject;
                                new Thread(() -> {
                                    try {
                                        onFailure.invoke(cb, call,
                                                new UnknownHostException(
                                                        "Blocked by 广告拦截助手: " + host));
                                    } catch (Exception ignored2) {}
                                }).start();
                                scheduled = true;
                            } catch (Exception ignored) {}
                            // v0.41: onFailure 没排上就不阻止原请求，
                            // 否则回调永不触发应用挂死
                            if (scheduled) {
                                report(host, "", "OkHttp", true, url);
                                param.setResult(null);
                            } else {
                                report(host, "", "OkHttp", false, url);
                                diag("enqueue 屏蔽回调未排上，放行原请求: " + host);
                            }
                        }
                    } catch (Exception ignored) {}
                }
            });
            diag("RealCall 全量抓取已挂: " + prefix);
            return true;
        } catch (Throwable t) {
            diag("RealCall Hook 失败 " + prefix + ": " + t);
            return false;
        }
    }

    /** 记录 OkHttp 响应详情并应用改写规则，返回改写后的响应或 null。 */
    private Object captureOkResponse(String prefix, ClassLoader cl,
                                     OkHttpHandler helper, Object request,
                                     Object response,
                                     XC_MethodHook.MethodHookParam param) {
        try {
            if (request == null || response == null) return null;
            String url = String.valueOf(
                    request.getClass().getMethod("url").invoke(request));
            String host = hostOf(url);
            String method = "";
            try {
                method = String.valueOf(
                        request.getClass().getMethod("method").invoke(request));
            } catch (Exception ignored) {}
            int code = 0;
            try {
                code = (Integer) response.getClass()
                        .getMethod("code").invoke(response);
            } catch (Exception ignored) {}
            String reqHeaders = helper.headersToString(
                    helper.safeCall(request, "headers"));
            String reqBody = helper.readRequestBody(request);
            long reqSize = helper.bodySize(
                    helper.safeCall(request, "body"), reqBody);
            String respHeaders = helper.headersToString(
                    helper.safeCall(response, "headers"));
            String respBody = helper.readResponseBody(response);
            long respSize = helper.bodySize(
                    helper.safeCall(response, "body"), respBody);
            Object rewritten = helper.applyRewrite(response, url, host, respBody);
            reportDetail(host, method, "OkHttp", false, url, reqHeaders, reqBody,
                    code, respHeaders,
                    respBody + (rewritten != null ? "\n（响应体已被改写）" : ""),
                    0, reqSize, respSize);
            if (rewritten != null && param != null) param.setResult(rewritten);
            return rewritten;
        } catch (Exception e) {
            return null;
        }
    }


    private final List<String> diagLines = new ArrayList<>();
    private boolean diagSent = false;

    private void diag(String line) {
        synchronized (diagLines) {
            diagLines.add(line);
            while (diagLines.size() > 200) diagLines.remove(0); // M2 环形限长
        }
        XposedBridge.log("[广告拦截助手] " + line);
    }

    /** 把诊断结果作为一条日志发回界面，用户能直接看到卡在哪。 */
    private void sendDiag() {
        try {
            StringBuilder sb = new StringBuilder();
            sb.append("进程: ").append(processName == null ? pkg : processName).append('\n');
            sb.append("日志队列(M2异步): 待发=").append(logQueue.pending())
              .append(" 已发送=").append(logQueue.deliveredCount()).append(" 发送失败=").append(logQueue.failedCount())
              .append(" 队列满丢弃=").append(logQueue.droppedCount()).append('\n');
            synchronized (diagLines) {
                for (String line : diagLines) sb.append(line).append('\n');
            }
            String body = sb.toString();
            if (body.length() > 16000) // M2: 保留最新尾部，不从头截掉新诊断
                body = "…（前部省略）\n" + body.substring(body.length() - 16000);
            diagSent = reportDetail("诊断信息", "", "诊断", false,
                    "diag://hook-status", "", "", 0, "", body, 0, 0, 0);
        } catch (Exception ignored) {}
    }

    /** 监听类加载：动态加载的 OkHttp/Cronet 出现时立刻挂 Hook。 */
    private void hookClassLoaderWatch(final ClassLoader appCl) {
        try {
            // v0.35: 只挂两参版，一参版转调两参，hookAll 会重复触发/重复 diag
            XposedHelpers.findAndHookMethod(ClassLoader.class, "loadClass",
                    String.class, boolean.class,
                    new XC_MethodHook() {
                        @Override
                        protected void afterHookedMethod(MethodHookParam param) {
                            try {
                                if (param.args.length == 0
                                        || !(param.args[0] instanceof String)) return;
                                String name = (String) param.args[0];
                                // M12: 廉价前缀过滤，每次类加载只做两次 indexOf
                                if (name.indexOf("RealCall") < 0
                                        && name.indexOf("Cronet") < 0) return;
                                if (name.endsWith(".RealCall")) {
                                    String prefix = okBasePrefix(name.substring(
                                            0, name.length() - ".RealCall".length()));
                                    if (!hookedOkPrefixes.contains(prefix)
                                            && hookingInProgress.add(prefix)) {
                                      try {
                                        diag("动态发现 OkHttp: " + prefix);
                                        // M12: 挂成功才记账，失败下次加载可重试
                                        if (hookOkHttpRealCallFull(prefix,
                                                (ClassLoader) param.thisObject)) {
                                            hookedOkPrefixes.add(prefix);
                                        }
                                        sendDiag();
                                      } finally { hookingInProgress.remove(prefix); }
                                    }
                                } else if (name.endsWith(".CronetEngine")
                                        || name.endsWith(".CronetEngineImpl")) {
                                    // M12: 动态 Cronet 真挂，挂不上 diag 明示未挂
                                    diag("动态发现 Cronet: " + name);
                                    Object cls = param.getResult();
                                    if (cls instanceof Class) {
                                        hookCronetClass((Class<?>) cls);
                                    } else {
                                        diag("Cronet 未挂（loadClass 无结果类）: "
                                                + name);
                                    }
                                    sendDiag();
                                }
                            } catch (Throwable ignored) {}
                        }
                    });
            diag("类加载监听已挂");
        } catch (Throwable t) {
            diag("类加载监听失败: " + t);
        }
    }

    /** TLS 明文层：Conscrypt 加密前/解密后的读写，HTTP/1.1 可直接解析。 */
    private void hookConscryptPlaintext(ClassLoader cl) {
        String[] outClasses = {
                "com.android.org.conscrypt.OpenSSLSocketImpl$SSLOutputStream",
                "org.conscrypt.OpenSSLSocketImpl$SSLOutputStream"};
        String[] inClasses = {
                "com.android.org.conscrypt.OpenSSLSocketImpl$SSLInputStream",
                "org.conscrypt.OpenSSLSocketImpl$SSLInputStream"};
        for (String name : outClasses) {
            try {
                Class<?> cls = XposedHelpers.findClass(name, cl);
                XposedBridge.hookAllMethods(cls, "write", new XC_MethodHook() {
                    @Override
                    protected void beforeHookedMethod(MethodHookParam param) {
                        try {
                            byte[] data = extractBytes(param.args);
                            if (data != null) parseHttpPlaintext(data, true, param.thisObject);
                        } catch (Exception ignored) {}
                    }
                });
                diag("TLS 明文发送通道已挂: " + name);
            } catch (Throwable t) {
                diag("TLS 发送通道未挂 " + name + ": " + t);
            }
        }
        for (String name : inClasses) {
            try {
                Class<?> cls = XposedHelpers.findClass(name, cl);
                XposedBridge.hookAllMethods(cls, "read", new XC_MethodHook() {
                    @Override
                    protected void afterHookedMethod(MethodHookParam param) {
                        try {
                            if (!(param.getResult() instanceof Integer)) return;
                            int n = (Integer) param.getResult();
                            if (n <= 0 || param.args.length == 0
                                    || !(param.args[0] instanceof byte[])) return;
                            byte[] buf = (byte[]) param.args[0];
                            int off = param.args.length > 1
                                    && param.args[1] instanceof Integer
                                    ? (Integer) param.args[1] : 0;
                            int len = Math.min(n, buf.length - off);
                            byte[] data = new byte[len];
                            System.arraycopy(buf, off, data, 0, len);
                            parseHttpPlaintext(data, false, param.thisObject);
                        } catch (Exception ignored) {}
                    }
                });
                diag("TLS 明文接收通道已挂: " + name);
            } catch (Throwable t) {
                diag("TLS 接收通道未挂 " + name + ": " + t);
            }
        }
    }

    private byte[] extractBytes(Object[] args) {
        if (args.length == 0 || !(args[0] instanceof byte[])) return null;
        byte[] buf = (byte[]) args[0];
        int off = args.length > 1 && args[1] instanceof Integer
                ? (Integer) args[1] : 0;
        if (off < 0 || off > buf.length) return null; // M13 参数钳制
        int len = args.length > 2 && args[2] instanceof Integer
                ? (Integer) args[2] : buf.length - off;
        if (len < 0) return null;
        len = Math.min(len, buf.length - off);
        if (len <= 0) return null;
        byte[] data = new byte[Math.min(len, 32768)];
        System.arraycopy(buf, off, data, 0, data.length);
        return data;
    }

    // M13: 按 stream 对象分连接缓冲拼头（WeakHashMap，连接关闭后自动回收）
    private final Map<Object, HttpHeadAssembler[]> headAssemblers =
            Collections.synchronizedMap(new java.util.WeakHashMap<>());
    private final HttpHeadAssembler nativeOutAssembler = new HttpHeadAssembler();
    private final HttpHeadAssembler nativeInAssembler = new HttpHeadAssembler();
    private volatile String lastRequestHost = "";
    private volatile long lastRequestAt = 0;

    private void parseHttpPlaintext(byte[] data, boolean outgoing, Object streamKey) {
        HttpHeadAssembler assembler;
        if (streamKey == null) {
            assembler = outgoing ? nativeOutAssembler : nativeInAssembler;
        } else {
            synchronized (headAssemblers) {
                HttpHeadAssembler[] pair = headAssemblers.get(streamKey);
                if (pair == null) {
                    pair = new HttpHeadAssembler[]{
                            new HttpHeadAssembler(), new HttpHeadAssembler()};
                    headAssemblers.put(streamKey, pair);
                }
                assembler = pair[outgoing ? 0 : 1];
            }
        }
        java.util.List<byte[]> messages;
        synchronized (assembler) {
            messages = assembler.feed(data); // M13 分片拼头，上限 16KB
        }
        for (byte[] msg : messages) reportParsedHttp(msg, outgoing);
    }

    private void reportParsedHttp(byte[] data, boolean outgoing) {
        String head = new String(data, 0, Math.min(data.length, 8192),
                StandardCharsets.ISO_8859_1);
        boolean isRequest = head.startsWith("GET ") || head.startsWith("POST ")
                || head.startsWith("PUT ") || head.startsWith("DELETE ")
                || head.startsWith("HEAD ") || head.startsWith("PATCH ")
                || head.startsWith("OPTIONS ");
        boolean isResponse = head.startsWith("HTTP/");
        if (!isRequest && !isResponse) return;
        String firstLine = head.split("\r\n")[0];
        String host = "";
        int code = 0;
        String method = "";
        String path = "";
        if (isRequest) {
            String[] parts = firstLine.split(" ");
            if (parts.length >= 2) {
                method = parts[0];
                path = parts[1];
                // v0.42: 首行 query 可能带 token，诊断/日志只留路径
                int q = path.indexOf('?');
                if (q >= 0) path = path.substring(0, q) + "?…";
                int f = path.indexOf('#');
                if (f >= 0) path = path.substring(0, f);
            }
            for (String line : head.split("\r\n")) {
                if (line.toLowerCase().startsWith("host:")) {
                    host = line.substring(5).trim();
                    break;
                }
            }
            if (host.isEmpty()) host = "未知主机";
            lastRequestHost = host; // M13: 供响应关联（近似，多连接并发可能串）
            lastRequestAt = System.currentTimeMillis();
        } else {
            String[] parts = firstLine.split(" ");
            if (parts.length >= 2) {
                try { code = Integer.parseInt(parts[1]); } catch (Exception ignored) {}
            }
            host = (!lastRequestHost.isEmpty()
                    && System.currentTimeMillis() - lastRequestAt < 10000)
                    ? lastRequestHost : "响应(见请求记录)";
        }
        int headerEnd = head.indexOf("\r\n\r\n");
        String headers = headerEnd > 0 ? head.substring(0, headerEnd) : head;
        String body = headerEnd > 0 && headerEnd + 4 < head.length()
                ? head.substring(headerEnd + 4) : "";
        reportDetail(host, method, outgoing ? "TLS发送" : "TLS接收", false,
                isRequest ? "https://" + host + path : firstLine,
                isRequest ? headers : "", isRequest ? body : "",
                code, isResponse ? headers : "", isResponse ? body : "",
                0, outgoing ? data.length : 0, outgoing ? 0 : data.length);
    }

    private String nativeLibDir;

    private void diagEnvironment(ClassLoader cl) {
        try {
            diag("ClassLoader: " + cl.getClass().getName());
        } catch (Exception ignored) {}
        try {
            if (nativeLibDir != null) {
                java.io.File dir = new java.io.File(nativeLibDir);
                String[] libs = dir.list();
                diag("native 库: " + (libs == null ? "无"
                        : java.util.Arrays.toString(libs)));
            }
        } catch (Exception ignored) {}
        try {
            Object pathList = XposedHelpers.getObjectField(cl, "pathList");
            Object[] elements = (Object[]) XposedHelpers.getObjectField(
                    pathList, "dexElements");
            StringBuilder sb = new StringBuilder("dex 路径: ");
            for (Object e : elements) {
                try {
                    Object file = XposedHelpers.getObjectField(e, "path");
                    sb.append(file).append("; ");
                } catch (Exception ignored) {}
            }
            diag(sb.toString());
        } catch (Exception e) {
            diag("dex 路径读取失败: " + e);
        }
    }

    /** 监听动态 dex 加载：加固/插件化应用的真实代码出现时扫描并补挂。 */
    private void hookDexLoaderWatch() {
        String[] loaderClasses = {
                "dalvik.system.DexClassLoader",
                "dalvik.system.PathClassLoader",
                "dalvik.system.InMemoryDexClassLoader"};
        for (String name : loaderClasses) {
            try {
                Class<?> cls = Class.forName(name);
                XposedBridge.hookAllConstructors(cls, new XC_MethodHook() {
                    @Override
                    protected void afterHookedMethod(MethodHookParam param) {
                        try {
                            final ClassLoader loader =
                                    (ClassLoader) param.thisObject;
                            String path = param.args.length > 0
                                    && param.args[0] instanceof String
                                    ? (String) param.args[0] : "(内存dex)";
                            diag("动态 dex 加载: " + path);
                            new Thread(() -> {
                                try {
                                    if (!"(内存dex)".equals(path)) {
                                        for (String p : path.split(":")) {
                                            scanDexFileForOkHttp(p, loader);
                                        }
                                    }
                                    sendDiag();
                                } catch (Exception ignored) {}
                            }).start();
                        } catch (Exception ignored) {}
                    }
                });
            } catch (Throwable ignored) {}
        }
        diag("动态 dex 监听已挂");
    }

    private void scanDexFileForOkHttp(String path, ClassLoader loader) {
        try {
            dalvik.system.DexFile dex = new dalvik.system.DexFile(path);
            java.util.Enumeration<String> entries = dex.entries();
            int total = 0;
            while (entries.hasMoreElements()) {
                String name = entries.nextElement();
                total++;
                if (name.endsWith(".RealCall")) {
                    String prefix = okBasePrefix(name.substring(
                            0, name.length() - ".RealCall".length()));
                    if (!hookedOkPrefixes.contains(prefix)) {
                        diag("动态 dex 发现 OkHttp: " + prefix);
                        if (hookOkHttpRealCallFull(prefix, loader)) {
                            hookedOkPrefixes.add(prefix);
                        }
                    }
                } else if (name.endsWith(".CronetEngine")
                        || name.endsWith(".CronetEngineImpl")) {
                    // M12: 动态 dex 里的 Cronet 真挂
                    try {
                        diag("动态 dex 发现 Cronet: " + name);
                        hookCronetClass(XposedHelpers.findClass(name, loader));
                    } catch (Throwable t2) {
                        diag("Cronet 未挂（类加载失败）: " + name + ": " + t2);
                    }
                }
            }
            dex.close();
            diag("动态 dex 扫描完成 类数=" + total + " 路径=" + path);
        } catch (Throwable t) {
            diag("动态 dex 扫描失败 " + path + ": " + t);
        }
    }

    /** Socket 明文：非 TLS 的 HTTP 请求/响应直接解析。 */
    private void hookSocketPlaintext() {
        try {
            Class<?> out = Class.forName("java.net.SocketOutputStream");
            XposedBridge.hookAllMethods(out, "write", new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) {
                    try {
                        byte[] data = extractBytes(param.args);
                        if (data != null) parseHttpPlaintext(data, true, param.thisObject);
                    } catch (Exception ignored) {}
                }
            });
            Class<?> in = Class.forName("java.net.SocketInputStream");
            XposedBridge.hookAllMethods(in, "read", new XC_MethodHook() {
                @Override
                protected void afterHookedMethod(MethodHookParam param) {
                    try {
                        if (!(param.getResult() instanceof Integer)) return;
                        int n = (Integer) param.getResult();
                        if (n <= 0 || param.args.length == 0
                                || !(param.args[0] instanceof byte[])) return;
                        byte[] buf = (byte[]) param.args[0];
                        int off = param.args.length > 1
                                && param.args[1] instanceof Integer
                                ? (Integer) param.args[1] : 0;
                        int len = Math.min(n, buf.length - off);
                        byte[] data = new byte[len];
                        System.arraycopy(buf, off, data, 0, len);
                        parseHttpPlaintext(data, false, param.thisObject);
                    } catch (Exception ignored) {}
                }
            });
            diag("Socket 明文通道已挂");
        } catch (Throwable t) {
            diag("Socket 明文通道失败: " + t);
        }
    }

    private final Set<String> hookedWebClients = ConcurrentHashMap.newKeySet();

    /** WebViewClient 子类的 shouldInterceptRequest：H5 应用的每个请求都经过这里。 */
    private void hookWebViewClients() {
        try {
            XposedBridge.hookAllMethods(WebView.class, "setWebViewClient",
                    new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam param) {
                            try {
                                if (param.args.length == 0
                                        || param.args[0] == null) return;
                                hookWebClientClass(param.args[0].getClass());
                            } catch (Exception ignored) {}
                        }
                    });
            diag("WebViewClient 监听已挂");
        } catch (Throwable t) {
            diag("WebViewClient 监听失败: " + t);
        }
    }

    private void hookWebClientClass(Class<?> cls) {
        String name = cls.getName();
        if (hookedWebClients.contains(name)) return;
        hookedWebClients.add(name);
        diag("发现 WebViewClient: " + name);
        try {
            XposedHelpers.findAndHookMethod(cls, "shouldInterceptRequest",
                    WebView.class, android.webkit.WebResourceRequest.class,
                    new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam param) {
                            try {
                                Object req = param.args[1];
                                Object uri = req.getClass()
                                        .getMethod("getUrl").invoke(req);
                                String url = String.valueOf(uri);
                                String host = hostOf(url);
                                String method = "";
                                try {
                                    method = String.valueOf(req.getClass()
                                            .getMethod("getMethod").invoke(req));
                                } catch (Exception ignored) {}
                                String headers = "";
                                try {
                                    headers = String.valueOf(req.getClass()
                                            .getMethod("getRequestHeaders")
                                            .invoke(req));
                                } catch (Exception ignored) {}
                                boolean blocked = isBlocked(host);
                                reportDetail(host, method, "WebView", blocked, url,
                                        headers, "", 0, "", "", 0, 0, 0);
                                if (blocked) {
                                    param.setResult(
                                            new android.webkit.WebResourceResponse(
                                                    "text/plain", "utf-8",
                                                    new ByteArrayInputStream(
                                                            new byte[0])));
                                }
                            } catch (Exception ignored) {}
                        }
                    });
        } catch (Throwable t) {
            diag("WebViewClient Hook 失败 " + name + ": " + t);
        }
        sendDiag();
    }


    private native String nativeRegister();

    /** Native 回调：域名解析，返回 true 表示屏蔽。 */
    public boolean onNativeHost(String host) {
        String h = normalizeHost(host);
        boolean blocked = isBlocked(h);
        report(h, "", "NativeDNS", blocked, h);
        return blocked;
    }

    /** Native 回调：SSL 明文。 */
    public void onNativePlaintext(byte[] data, boolean outgoing) {
        parseHttpPlaintext(data, outgoing, null);
    }

    /** Native 回调：诊断。 */
    private volatile long lastNativeDiagAt = 0;
    public void onNativeDiag(String msg) {
        diag(msg);
        long now = System.currentTimeMillis();
        if (now - lastNativeDiagAt < 2000) return; // M2 合并高频诊断重发
        lastNativeDiagAt = now;
        diagSent = false;
        sendDiag();
    }
}
