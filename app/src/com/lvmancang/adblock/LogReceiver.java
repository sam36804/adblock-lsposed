package com.lvmancang.adblock;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.util.Base64;

import java.nio.charset.StandardCharsets;

/** 接收被 Hook 应用进程发来的请求日志。 */
public class LogReceiver extends BroadcastReceiver {
    @Override
    public void onReceive(Context context, Intent intent) {
        if (intent == null) return;
        String pkg = intent.getStringExtra("pkg");
        String host = intent.getStringExtra("host");
        if (pkg == null || pkg.isEmpty() || host == null || host.isEmpty()) return;
        if ("__hook__".equals(host)) {
            Store.markHooked(context, pkg);
            return;
        }
        // v0.39: 与 Provider 路径同口径字段上限+数值钳制（exported 广播）
        String line = Store.clampNonNeg(intent.getLongExtra("time", System.currentTimeMillis())) + "\t" +
                Store.safeCap(pkg, 256) + "\t" + Store.safeCap(host, 256) + "\t" +
                Store.safeCap(intent.getStringExtra("method"), 64) + "\t" +
                Store.safeCap(intent.getStringExtra("source"), 64) + "\t" +
                (intent.getBooleanExtra("blocked", false) ? "1" : "0") + "\t" +
                Store.safeCap(intent.getStringExtra("url"), 4096) + "\t" +
                b64(Store.cap(intent.getStringExtra("reqHeaders"), 20000)) + "\t" +
                b64(Store.cap(intent.getStringExtra("reqBody"), 20000)) + "\t" +
                Store.clampCode(intent.getIntExtra("respCode", 0)) + "\t" +
                b64(Store.cap(intent.getStringExtra("respHeaders"), 20000)) + "\t" +
                b64(Store.cap(intent.getStringExtra("respBody"), 20000)) + "\t" +
                Store.clampNonNeg(intent.getLongExtra("duration", 0)) + "\t" +
                Store.clampNonNeg(intent.getLongExtra("reqSize", 0)) + "\t" +
                Store.clampNonNeg(intent.getLongExtra("respSize", 0));
        // v0.38: 广播回退路径原来不带 seq，增量游标会漏/重；统一补 seq
        // v0.41: 主线程同步落盘遇轮转/等锁可致广播超时被杀，转后台
        final android.content.BroadcastReceiver.PendingResult pr = goAsync();
        final Context appCtx = context.getApplicationContext();
        new Thread(() -> {
            try { Store.appendLineWithSeq(appCtx, line); }
            finally { pr.finish(); }
        }, "adblock-log-recv").start();
    }

    private String b64(String s) {
        if (s == null || s.isEmpty()) return "";
        return Base64.encodeToString(
                s.getBytes(StandardCharsets.UTF_8), Base64.NO_WRAP);
    }

}
