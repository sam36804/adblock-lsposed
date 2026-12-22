package com.lvmancang.adblock;

import android.app.Activity;
import android.content.Intent;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.os.Bundle;
import android.util.Base64;
import android.webkit.JavascriptInterface;
import android.webkit.WebSettings;
import android.app.AlertDialog;
import android.webkit.JsPromptResult;
import android.webkit.JsResult;
import android.webkit.WebChromeClient;
import android.webkit.WebView;
import android.content.SharedPreferences;

import org.json.JSONArray;
import org.json.JSONObject;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Iterator;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;

public class MainActivity extends Activity {

    public String selfTestNative() {
        try {
            // M14: 真测 loadLibrary（助手进程内），不再写死文案
            System.loadLibrary("adnative");
            return "Native 库 loadLibrary 成功（注入状态见诊断日志）";
        } catch (Throwable t) {
            return "自测打开失败：" + t;
        }
    }
    private WebView webView;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        webView = new WebView(this);
        setContentView(webView);
        WebSettings settings = webView.getSettings();
        settings.setJavaScriptEnabled(true);
        settings.setDomStorageEnabled(true);
        // WebView 默认不显示 JS 的 alert/confirm，必须自己接，否则按钮点了没反应
        webView.setWebChromeClient(new WebChromeClient() {
            @Override
            public boolean onJsAlert(WebView view, String url, String message,
                                     JsResult result) {
                new AlertDialog.Builder(MainActivity.this)
                        .setMessage(message)
                        .setPositiveButton("知道了", (d, w) -> result.confirm())
                        .setOnCancelListener(d -> result.cancel())
                        .show();
                return true;
            }

            @Override
            public boolean onJsConfirm(WebView view, String url, String message,
                                       JsResult result) {
                new AlertDialog.Builder(MainActivity.this)
                        .setMessage(message)
                        .setPositiveButton("确定", (d, w) -> result.confirm())
                        .setNegativeButton("取消", (d, w) -> result.cancel())
                        .setOnCancelListener(d -> result.cancel())
                        .show();
                return true;
            }

            @Override
            public boolean onJsPrompt(WebView view, String url, String message,
                                      String defaultValue, JsPromptResult result) {
                final android.widget.EditText input =
                        new android.widget.EditText(MainActivity.this);
                input.setText(defaultValue);
                new AlertDialog.Builder(MainActivity.this)
                        .setMessage(message)
                        .setView(input)
                        .setPositiveButton("确定",
                                (d, w) -> result.confirm(input.getText().toString()))
                        .setNegativeButton("取消", (d, w) -> result.cancel())
                        .setOnCancelListener(d -> result.cancel())
                        .show();
                return true;
            }
        });
        webView.addJavascriptInterface(new Bridge(), "AndroidBridge");
        webView.loadUrl("file:///android_asset/index.html");
    }

    // L7: 返回键先退 WebView 历史，无历史才退出
    @Override public void onBackPressed() {
        if (webView != null && webView.canGoBack()) {
            webView.goBack();
        } else {
            super.onBackPressed();
        }
    }

    @Override protected void onDestroy() {
        if (webView != null) {
            webView.stopLoading();
            webView.removeJavascriptInterface("AndroidBridge");
            webView.destroy();
            webView = null;
        }
        super.onDestroy();
    }
    public class Bridge {

        /** 可启动的应用列表 [{name,pkg}] */
        @JavascriptInterface
        public String selfTestNative() {
            return MainActivity.this.selfTestNative();
        }

        @JavascriptInterface
        public String vpnStatus() {
            try {
                android.net.ConnectivityManager cm =
                        (android.net.ConnectivityManager) getSystemService(CONNECTIVITY_SERVICE);
                if (cm == null) return "unknown";
                for (android.net.Network n : cm.getAllNetworks()) {
                    android.net.NetworkCapabilities caps = cm.getNetworkCapabilities(n);
                    if (caps != null && caps.hasTransport(
                            android.net.NetworkCapabilities.TRANSPORT_VPN)) return "on";
                }
                return "off";
            } catch (Throwable t) { return "unknown"; }
        }

        @JavascriptInterface
        public boolean copyText(String text) {
            // v0.40: 返回真值，剪贴板服务为空/异常时前端不再假报已复制
            try {
                android.content.ClipboardManager cm =
                    (android.content.ClipboardManager)
                    getSystemService(CLIPBOARD_SERVICE);
                if (cm == null || text == null) return false;
                cm.setPrimaryClip(android.content.ClipData.newPlainText(
                    "诊断报告", text));
                return true;
            } catch (Exception e) { return false; }
        }

        // L7: 应用列表缓存 120 秒，避免每次进页面在 JS 线程同步查 PackageManager
        private String appsCache;
        private long appsCacheAt;
        @JavascriptInterface
        public String getApps() {
            long now = System.currentTimeMillis();
            if (appsCache != null && now - appsCacheAt < 120_000) {
                return appsCache;
            }
            JSONArray arr = new JSONArray();
            try {
                PackageManager pm = getPackageManager();
                List<ApplicationInfo> apps = pm.getInstalledApplications(0);
                List<String[]> rows = new ArrayList<>();
                for (ApplicationInfo ai : apps) {
                    if (ai.packageName.equals(getPackageName())) continue;
                    if (pm.getLaunchIntentForPackage(ai.packageName) == null) continue;
                    String label = String.valueOf(pm.getApplicationLabel(ai));
                    rows.add(new String[]{label, ai.packageName});
                }
                Collections.sort(rows, (a, b) -> a[0].compareTo(b[0]));
                for (String[] r : rows) {
                    JSONObject o = new JSONObject();
                    o.put("name", r[0]);
                    o.put("pkg", r[1]);
                    arr.put(o);
                }
            } catch (Exception ignored) {}
            // v0.37: 查询失败/空结果不缓存，否则应用列表空 120 秒
            if (arr.length() > 0) {
                appsCache = arr.toString();
                appsCacheAt = now;
            }
            return arr.toString();
        }

        /** 某应用最近日志 [{time,host,method,source,blocked,url}] */
        @JavascriptInterface
        public String getLogs(String pkg) {
            JSONArray arr = new JSONArray();
            for (String line : Store.readLogs(MainActivity.this, pkg, 1500)) {
                String[] p = line.split("\t", -1);
                if (p.length < 7) continue;
                try {
                    JSONObject o = new JSONObject();
                    o.put("time", parseLongSafe(p[0]));
                    o.put("host", p[2]);
                    o.put("method", p[3]);
                    o.put("source", p[4]);
                    o.put("blocked", "1".equals(p[5]));
                    o.put("url", p[6]);
                    if (p.length >= 13) {
                        o.put("reqHeaders", unb64(p[7]));
                        o.put("reqBody", unb64(p[8]));
                        o.put("respCode", (int) parseLongSafe(p[9]));
                        o.put("respHeaders", unb64(p[10]));
                        o.put("respBody", unb64(p[11]));
                        o.put("duration", parseLongSafe(p[12]));
                    }
                    if (p.length >= 15) {
                        o.put("reqSize", parseLongSafe(p[13]));
                        o.put("respSize", parseLongSafe(p[14]));
                    }
                    arr.put(o);
                } catch (Exception ignored) {}
            }
            return arr.toString();
        }

        // ---- M9: 摘要 + 增量拉取，避免每 4 秒全量 1500 条含包体全量渲染 ----
        // 游标 = (cursorTime, cursorSkip)：最后一条日志的时间 + 该时间戳下
        // 已见条数（文件顺序），同毫秒多条不漏不重。旧 getLogs 保持兼容。

        private JSONObject logSummary(String[] p, int idxAtTime) throws Exception {
            JSONObject o = new JSONObject();
            o.put("time", parseLongSafe(p[0]));
            o.put("_i", idxAtTime);
            o.put("seq", p.length >= 16 ? parseLongSafe(p[15]) : 0);
            o.put("host", p[2]);
            o.put("method", p[3]);
            o.put("source", p[4]);
            o.put("blocked", "1".equals(p[5]));
            o.put("url", p[6]);
            o.put("_summary", true);
            if (p.length >= 13) {
                o.put("respCode", (int) parseLongSafe(p[9]));
                o.put("duration", parseLongSafe(p[12]));
                // 诊断条目保留全文（导出要用）；其余只给响应样本供 AI 参考
                String respBody = unb64(p[11]);
                if ("诊断".equals(p[4]) || "NativeDiag".equals(p[4]) || "__diag__".equals(p[4])) {
                    o.put("respBody", respBody);
                } else if (!respBody.isEmpty()) {
                    o.put("respSample", Store.cap(respBody, 400));
                }
            }
            if (p.length >= 15) {
                o.put("reqSize", parseLongSafe(p[13]));
                o.put("respSize", parseLongSafe(p[14]));
            }
            return o;
        }

        /** 全部匹配行 + 每行在同时间戳内的序号。 */
        private java.util.List<String[]> allLogRows(String pkg) {
            return rowsOf(Store.readLogs(MainActivity.this, pkg, 10000));
        }
        private java.util.List<String[]> rowsOf(java.util.List<String> lines) {
            java.util.List<String[]> rows = new ArrayList<>();
            for (String line : lines) {
                String[] p = line.split("\t", -1);
                if (p.length >= 7) rows.add(p);
            }
            return rows;
        }

        private int[] idxAtTime(java.util.List<String[]> rows) {
            int[] idx = new int[rows.size()];
            java.util.Map<String, Integer> seen = new java.util.HashMap<>();
            for (int i = 0; i < rows.size(); i++) {
                int n = seen.containsKey(rows.get(i)[0])
                        ? seen.get(rows.get(i)[0]) : 0;
                idx[i] = n;
                seen.put(rows.get(i)[0], n + 1);
            }
            return idx;
        }

        private String summaryPayload(java.util.List<String[]> rows,
                                      int from, int to, boolean reset) {
            return summaryPayload(rows, from, to, reset, 0);
        }
        private String summaryPayload(java.util.List<String[]> rows,
                                      int from, int to, boolean reset,
                                      long cursorSeqFallback) {
            return summaryPayloadGen(rows, from, to, reset, cursorSeqFallback, -1);
        }
        private String summaryPayloadGen(java.util.List<String[]> rows,
                                      int from, int to, boolean reset,
                                      long cursorSeqFallback, long genOverride) {
            try {
                int[] idx = idxAtTime(rows);
                JSONArray arr = new JSONArray();
                for (int i = from; i < to; i++) {
                    try { arr.put(logSummary(rows.get(i), idx[i])); }
                    catch (Exception ignored) {}
                }
                JSONObject o = new JSONObject();
                o.put("logs", arr);
                o.put("reset", reset);
                o.put("total", rows.size());
                o.put("gen", genOverride >= 0 ? genOverride : Store.logGen(MainActivity.this));
                // v0.38: 游标取本批最大 seq（旧广播行 seq=0 混排时不回退）
                long maxSeq = 0;
                for (int i = from; i < to; i++) maxSeq = Math.max(maxSeq, rowSeq(rows.get(i)));
                // 空批保留原游标，否则前端 seq 被清零、下一条新日志全量重投
                o.put("cursorSeq", maxSeq > 0 ? maxSeq : cursorSeqFallback);
                if (to > from) {
                    o.put("cursorTime", parseLongSafe(rows.get(to - 1)[0]));
                    o.put("cursorSkip", idx[to - 1] + 1);
                } else {
                    o.put("cursorTime", 0);
                    o.put("cursorSkip", 0);
                }
                return o.toString();
            } catch (Exception e) {
                return "{\"logs\":[],\"reset\":true,\"cursorTime\":0,\"cursorSkip\":0}";
            }
        }

        /** 首次加载：最近 1500 条摘要（无包体）+ 增量游标。 */
        @JavascriptInterface
        public String getLogsSummary(String pkg) {
            // v0.41: gen+rows 同锁快照，防清空/轮转竞态漏 reset
            Store.LogSnapshot snap = Store.readLogsSnapshot(
                    MainActivity.this, pkg, 10000);
            java.util.List<String[]> rows = rowsOf(snap.lines);
            int from = Math.max(0, rows.size() - 1500);
            return summaryPayloadGen(rows, from, rows.size(), true, 0, snap.gen);
        }

        /** 增量：只回游标之后的新日志（上限 1000 条）；游标失效回 reset+全量摘要。 */
        @JavascriptInterface
        public String getLogsSince(String pkg, long cursorTime, int cursorSkip) {
            java.util.List<String[]> rows = allLogRows(pkg);
            if (cursorTime <= 0) return getLogsSummary(pkg);
            int[] idx = idxAtTime(rows);
            int start = -1;
            long maxTime = 0;
            int atCursor = 0;
            for (int i = 0; i < rows.size(); i++) {
                long time;
                try { time = Long.parseLong(rows.get(i)[0]); }
                catch (Exception e) { continue; }
                if (time > maxTime) maxTime = time;
                if (time == cursorTime) atCursor++;
                if (start < 0 && (time > cursorTime
                        || (time == cursorTime && idx[i] >= cursorSkip))) {
                    start = i;
                }
            }
            // 清空/轮转后游标对不上：明示 reset，前端全量重载
            if (maxTime < cursorTime || atCursor < cursorSkip) {
                return getLogsSummary(pkg);
            }
            if (start < 0) {
                try {
                    JSONObject o = new JSONObject();
                    o.put("logs", new JSONArray());
                    o.put("reset", false);
                    o.put("total", rows.size());
                    o.put("gen", Store.logGen(MainActivity.this));
                    o.put("cursorSeq", rows.isEmpty() ? 0 : rowSeq(rows.get(rows.size()-1)));
                    o.put("cursorTime", cursorTime);
                    o.put("cursorSkip", cursorSkip);
                    return o.toString();
                } catch (Exception e) { return getLogsSummary(pkg); }
            }
            int to = Math.min(rows.size(), start + 1000);
            return summaryPayload(rows, start, to, false);
        }

        /** 点开详情时按需取全文（time+同毫秒序号+host 校验，轮转后对不上回 {}）。 */
        @JavascriptInterface
        public String getLogDetail(String pkg, long time, int idxAtTime,
                                   String host) {
            java.util.List<String[]> rows = allLogRows(pkg);
            int[] idx = idxAtTime(rows);
            for (int i = 0; i < rows.size(); i++) {
                String[] p = rows.get(i);
                if (idx[i] != idxAtTime) continue;
                try {
                    if (Long.parseLong(p[0]) != time) continue;
                } catch (Exception e) { continue; }
                if (host != null && !host.isEmpty() && !host.equals(p[2])) {
                    return "{}";
                }
                try {
                    JSONObject o = logSummary(p, idx[i]);
                    o.remove("_summary");
                    if (p.length >= 13) {
                        o.put("reqHeaders", unb64(p[7]));
                        o.put("reqBody", unb64(p[8]));
                        o.put("respHeaders", unb64(p[10]));
                        o.put("respBody", unb64(p[11]));
                    }
                    return o.toString();
                } catch (Exception e) {
                    return "{}";
                }
            }
            return "{}";
        }

        private long parseLongSafe(String v) {
            try { return Long.parseLong(v); } catch (Exception e) { return 0; }
        }
        private long rowSeq(String[] p) {
            return p.length >= 16 ? parseLongSafe(p[15]) : 0;
        }
        /** v0.35 增量：按落盘单调 seq+gen，乱序时间/清空不重复不漏。 */
        @JavascriptInterface
        public String getLogsSince2(String pkg, long cursorSeq, long gen) {
            // v0.41: 先同锁取 (gen,rows) 再比对，原先读 gen 后读 rows
            // 清空落在中间会 reset=false 携带新 gen 漏 reset
            Store.LogSnapshot snap = Store.readLogsSnapshot(
                    MainActivity.this, pkg, 10000);
            if (gen != snap.gen) return getLogsSummary(pkg);
            java.util.List<String[]> rows = rowsOf(snap.lines);
            // v0.38: 按 seq 过滤收集（不假设文件内 seq 严格递增/连续，
            // 旧 seq=0 广播行不重复投递），上限 1000 条
            java.util.List<String[]> fresh = new ArrayList<>();
            for (String[] p : rows) {
                if (rowSeq(p) > cursorSeq) {
                    fresh.add(p);
                    if (fresh.size() >= 1000) break;
                }
            }
            return summaryPayloadGen(fresh, 0, fresh.size(), false, cursorSeq, snap.gen);
        }
        @JavascriptInterface
        public String getLogDetailBySeq(String pkg, long seq, String host) {
            for (String[] p : allLogRows(pkg)) {
                if (rowSeq(p) != seq) continue;
                if (host != null && !host.isEmpty() && !host.equals(p[2]))
                    return "{}";
                try {
                    JSONObject o = logSummary(p, 0);
                    o.remove("_summary");
                    if (p.length >= 13) {
                        o.put("reqHeaders", unb64(p[7]));
                        o.put("reqBody", unb64(p[8]));
                        o.put("respHeaders", unb64(p[10]));
                        o.put("respBody", unb64(p[11]));
                    }
                    return o.toString();
                } catch (Exception e) { return "{}"; }
            }
            return "{}";
        }
        /** 某应用已屏蔽域名 ["a.com",...] */
        @JavascriptInterface
        public String getBlocked(String pkg) {
            JSONArray arr = new JSONArray();
            for (String[] r : Store.rulesFor(MainActivity.this, pkg)) {
                if ("true".equals(r[1])) arr.put(r[0]);
            }
            return arr.toString();
        }

        @JavascriptInterface
        public boolean toggleRule(String pkg, String host) {
            return Store.toggle(MainActivity.this, pkg, host);
        }

        @JavascriptInterface
        public boolean clearLogs(String pkg) {
            return Store.clearLogs(MainActivity.this, pkg);
        }

        private String unb64(String s) {
            if (s == null || s.isEmpty()) return "";
            try {
                return new String(Base64.decode(s, Base64.NO_WRAP),
                        StandardCharsets.UTF_8);
            } catch (Exception e) {
                return "";
            }
        }

        @JavascriptInterface
        public boolean setRule(String pkg, String host, boolean blocked) {
            // v0.39: 返回 commit 真值，前端失败不再假报已屏蔽
            return Store.setRule(MainActivity.this, pkg, host, blocked);
        }

        @JavascriptInterface
        public String getAiSettings() {
            SharedPreferences sp = getSharedPreferences("ai", MODE_PRIVATE);
            try {
                JSONObject o = new JSONObject();
                o.put("provider", sp.getString("provider", "deepseek"));
                o.put("format", sp.getString("format", "openai"));
                o.put("baseUrl", sp.getString("baseUrl", ""));
                o.put("model", sp.getString("model", ""));
                o.put("apiKey", sp.getString("apiKey", ""));
                return o.toString();
            } catch (Exception e) {
                return "{}";
            }
        }

        @JavascriptInterface
        public boolean saveAiSettings(String json) {
            try {
                JSONObject o = new JSONObject(json);
                // v0.39: commit 并返回真值，原 apply()+吞异常假报已保存
                return getSharedPreferences("ai", MODE_PRIVATE).edit()
                        .putString("provider", o.optString("provider"))
                        .putString("format", o.optString("format"))
                        .putString("baseUrl", o.optString("baseUrl"))
                        .putString("model", o.optString("model"))
                        .putString("apiKey", o.optString("apiKey"))
                        .commit();
            } catch (Exception ignored) { return false; }
        }

        /** AI 接口请求（原生层发送，绕开 WebView 跨域）。 */
        @JavascriptInterface
        public void httpPost(final String url, final String headersJson,
                             final String body, final String callbackId) {
            new Thread(() -> {
                boolean ok = false;
                int status = 0;
                String response = "";
                HttpURLConnection conn = null;
                try {
                    conn = (HttpURLConnection) new URL(url).openConnection();
                    conn.setRequestMethod("POST");
                    conn.setConnectTimeout(20000);
                    conn.setReadTimeout(90000);
                    conn.setDoOutput(true);
                    JSONObject headers = new JSONObject(
                            headersJson == null ? "{}" : headersJson);
                    Iterator<String> keys = headers.keys();
                    while (keys.hasNext()) {
                        String k = keys.next();
                        conn.setRequestProperty(k, headers.getString(k));
                    }
                    try (OutputStream out = conn.getOutputStream()) {
                        out.write((body == null ? "" : body)
                                .getBytes(StandardCharsets.UTF_8));
                    }
                    status = conn.getResponseCode();
                    ok = status >= 200 && status < 300;
                    java.io.InputStream stream = ok ? conn.getInputStream()
                            : conn.getErrorStream();
                    StringBuilder sb = new StringBuilder();
                    if (stream != null) {
                        BufferedReader br = new BufferedReader(
                                new InputStreamReader(stream, StandardCharsets.UTF_8));
                        char[] buf = new char[8192]; int n;
                        boolean truncated = false;
                        while ((n = br.read(buf)) > 0) {
                            if (sb.length() >= 2_000_000) { truncated = true; break; }
                            sb.append(buf, 0, Math.min(n, 2_000_000 - sb.length()));
                        }
                        // v0.40: 超 2MB 截断的 JSON 原样回前端只会报解析
                        // 错误看不懂；明示失败原因，不假装完整响应
                        if (truncated) {
                            ok = false;
                            response = "AI 响应超过 2MB 已截断，无法解析";
                        } else {
                            response = sb.toString();
                        }
                    } else {
                        response = sb.toString();
                    }
                } catch (Exception e) {
                    response = e.getMessage() == null ? e.toString() : e.getMessage();
                } finally {
                    if (conn != null) conn.disconnect();
                }
                final boolean fOk = ok;
                final int fStatus = status;
                final String fResp = response;
                runOnUiThread(() -> {
                    if (isDestroyed() || isFinishing()) return;
                    try {
                        webView.evaluateJavascript(
                                "window.__aiCallback(" + JSONObject.quote(callbackId) +
                                "," + fOk + "," + fStatus + "," +
                                JSONObject.quote(fResp) + ")", null);
                    } catch (Exception ignored) {}
                });
            }).start();
        }

        @JavascriptInterface
        public long getHookStatus(String pkg) {
            return Store.hookedAt(MainActivity.this, pkg);
        }

        @JavascriptInterface
        public String getRewriteRules(String pkg) {
            return Store.rewriteRules(MainActivity.this, pkg);
        }

        @JavascriptInterface
        public boolean saveRewriteRules(String pkg, String json) {
            return Store.saveRewriteRules(MainActivity.this, pkg, json);
        }

        @JavascriptInterface
        public boolean sendTestLog(String pkg) {
            // v0.40: 原 appendLog 不带 seq（seq=0），增量 getLogsSince2
            // 永远投递不了这条；pkg 未净化含 tab 还会错列。统一补 seq。
            if (pkg == null || pkg.isEmpty()) return false;
            String line = System.currentTimeMillis() + "\t" +
                    Store.safeCap(pkg, 256) +
                    "\ttest.example.com\tGET\t测试\t0\t" +
                    "https://test.example.com/ping";
            return Store.appendLineWithSeq(MainActivity.this, line);
        }

        @JavascriptInterface
        public boolean openApp(String pkg) {
            // v0.41: 返回真值，无启动入口/异常前端明示，不再点了没反应
            try {
                Intent intent = getPackageManager().getLaunchIntentForPackage(pkg);
                if (intent == null) return false;
                startActivity(intent);
                return true;
            } catch (Exception e) { return false; }
        }
    }
}
