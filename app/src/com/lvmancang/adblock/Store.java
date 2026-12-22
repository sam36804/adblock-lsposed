package com.lvmancang.adblock;

import android.content.Context;
import android.content.ContentValues;
import android.content.SharedPreferences;
import android.util.Base64;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.BufferedWriter;
import java.io.FileOutputStream;
import java.io.OutputStreamWriter;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/** 规则与日志存储（模块自己的私有目录）。 */
public class Store {
    public static final String ACTION_LOG = "com.lvmancang.adblock.LOG";
    public static final String AUTHORITY = "com.lvmancang.adblock.rules";

    private static SharedPreferences prefs(Context ctx) {
        return ctx.getSharedPreferences("rules", Context.MODE_PRIVATE);
    }

    /** 与 HookMain.normalizeHost 同口径：小写、去尾点、去端口。 */
    public static String normalizeHost(String host) {
        if (host == null) return "";
        String h = host.trim().toLowerCase(java.util.Locale.ROOT);
        if (h.startsWith("[")) {
            int end = h.indexOf(']');
            if (end > 0) h = h.substring(1, end);
        } else {
            int colon = h.lastIndexOf(':');
            if (colon > 0 && h.indexOf(':') == colon
                    && h.substring(colon + 1).matches("[0-9]+")) {
                h = h.substring(0, colon);
            }
        }
        while (h.endsWith(".")) h = h.substring(0, h.length() - 1);
        return h;
    }

    /** v0.41: host 形态校验，URL/路径/空白存进去永远匹配不到却显示已屏蔽 */
    public static boolean validHost(String host) {
        String h = normalizeHost(host);
        return !h.isEmpty() && h.length() <= 253
                && h.matches("[a-z0-9._-]+") && !h.startsWith(".")
                && !h.startsWith("-") && !h.contains("..");
    }

    public static boolean isBlocked(Context ctx, String pkg, String host) {
        return prefs(ctx).getBoolean(pkg + "|" + normalizeHost(host), false);
    }

    public static boolean toggle(Context ctx, String pkg, String host) {
        // v0.39: 空包名/空 host 不写 "pkg|" 垃圾规则，返回当前态不假装切换
        if (pkg == null || pkg.isEmpty() || !validHost(host))
            return isBlocked(ctx, pkg == null ? "" : pkg, host);
        boolean now = !isBlocked(ctx, pkg, host);
        boolean ok = prefs(ctx).edit()
                .putBoolean(pkg + "|" + normalizeHost(host), now).commit();
        return ok ? now : !now;
    }

    /** v0.39: 返回 commit 真值，调用方不再假报已屏蔽/已放行。 */
    public static boolean setRule(Context ctx, String pkg, String host, boolean blocked) {
        if (pkg == null || pkg.isEmpty() || !validHost(host)) return false;
        return prefs(ctx).edit()
                .putBoolean(pkg + "|" + normalizeHost(host), blocked).commit();
    }

    public static List<String[]> rulesFor(Context ctx, String pkg) {
        List<String[]> out = new ArrayList<>();
        for (Map.Entry<String, ?> e : prefs(ctx).getAll().entrySet()) {
            if (e.getKey().startsWith(pkg + "|")) {
                out.add(new String[]{e.getKey().substring(pkg.length() + 1),
                        String.valueOf(e.getValue())});
            }
        }
        return out;
    }

    public static String rewriteRules(Context ctx, String pkg) {
        return ctx.getSharedPreferences("rewrite", Context.MODE_PRIVATE)
                .getString(pkg, "[]");
    }

    public static boolean saveRewriteRules(Context ctx, String pkg, String json) {
        // v0.38: 返回 commit 结果，前端不再假报已保存
        // v0.39: 空包名/超大 JSON 明示拒绝，不写坏 prefs
        if (pkg == null || pkg.isEmpty() || json == null || json.length() > 262144)
            return false;
        // v0.41: 垃圾 JSON 原样保存报成功，Hook 侧解析失败静默不生效
        try { new org.json.JSONArray(json); }
        catch (Exception e) { return false; }
        return ctx.getSharedPreferences("rewrite", Context.MODE_PRIVATE)
                .edit().putString(pkg, json).commit();
    }

    public static void markHooked(Context ctx, String pkg) {
        ctx.getSharedPreferences("hook", Context.MODE_PRIVATE)
                .edit().putLong(pkg, System.currentTimeMillis()).apply();
    }

    public static long hookedAt(Context ctx, String pkg) {
        return ctx.getSharedPreferences("hook", Context.MODE_PRIVATE)
                .getLong(pkg, 0);
    }

    private static File logFile(Context ctx) {
        return new File(ctx.getFilesDir(), "logs.tsv");
    }

    // v0.36: 常开缓冲写，避免每条日志 open/write/close；每条 flush 保可见性，
    // 轮转/清空/原子重写前先关 writer，防旧 fd 写进已替换文件。
    private static BufferedWriter logWriter;
    private static File logWriterFile;
    private static void closeLogWriterLocked() {
        if (logWriter != null) {
            try { logWriter.close(); } catch (Exception ignored) {}
            logWriter = null; logWriterFile = null;
        }
    }
    public static synchronized boolean appendLog(Context ctx, String line) {
        try {
            File f = logFile(ctx);
            if (f.length() > 2 * 1024 * 1024) {
                closeLogWriterLocked();
                // v0.41: 按字节保留（上限1MB<触发2MB），原按2000条保留
                // 大行时轮转后仍>2MB，每条日志都全量重写+fsync抖动
                java.util.List<String> tail = readLogsLocked(ctx, null, 2000);
                long bytes = 0; int from = tail.size();
                while (from > 0) {
                    long n = tail.get(from - 1).length() + 1L;
                    if (bytes + n > 1024 * 1024 && from < tail.size()) break;
                    bytes += n; from--;
                }
                if (!writeLinesAtomic(ctx, tail.subList(from, tail.size())))
                    return false;
                // v0.39: 轮转丢旧行后 bump gen，前端增量游标失效走 reset，
                // 不再静默跳过被轮转掉的区间
                bumpGen(ctx);
            }
            if (logWriter == null || !f.equals(logWriterFile)) {
                closeLogWriterLocked();
                logWriter = new BufferedWriter(new OutputStreamWriter(
                        new FileOutputStream(f, true), StandardCharsets.UTF_8));
                logWriterFile = f;
            }
            logWriter.write(line);
            logWriter.write('\n');
            logWriter.flush();
            return true;
        } catch (Exception e) {
            closeLogWriterLocked();
            return false;
        }
    }
    // v0.35: 单调序号+代次，游标不再依赖发送方时间戳（乱序/未来时间不卡死）
    // v0.36: seq 分块分配（每 100 个 commit 一次高水位），进程重启只跳号不回退，
    // 游标按 > 比较，跳号无影响；原每条 commit 是日志热路径主要开销。
    private static long seqNext = 0;
    private static long seqBlockEnd = 0;
    public static synchronized long nextSeq(Context ctx) {
        if (seqNext >= seqBlockEnd) {
            SharedPreferences sp = ctx.getSharedPreferences("logseq", Context.MODE_PRIVATE);
            long base = Math.max(sp.getLong("seq", 0), seqBlockEnd);
            seqBlockEnd = base + 100;
            // v0.37: commit 失败不假装已持久化。重试一次；仍失败则
            // 把块缩到只发当前一个，下一条再重试持久化，缩小进程
            // 被杀后 seq 回退复用的窗口。
            if (!sp.edit().putLong("seq", seqBlockEnd).commit()
                    && !sp.edit().putLong("seq", seqBlockEnd).commit()) {
                seqBlockEnd = base + 1;
            }
            seqNext = base;
        }
        return ++seqNext;
    }
    public static long logGen(Context ctx) {
        return ctx.getSharedPreferences("logseq", Context.MODE_PRIVATE).getLong("gen", 0);
    }
    private static synchronized void bumpGen(Context ctx) {
        SharedPreferences sp = ctx.getSharedPreferences("logseq", Context.MODE_PRIVATE);
        sp.edit().putLong("gen", sp.getLong("gen", 0) + 1).commit();
    }
    static boolean pkgMatches(String line, String pkg) {
        String[] p = line.split("\t", -1);
        return p.length >= 2 && pkg.equals(p[1]);
    }

    /** 返回最近 max 条日志（可按包名过滤），旧→新。 */
    public static boolean appendValues(Context ctx, ContentValues v) {
        String pkg, host;
        try { pkg = v.getAsString("pkg"); host = v.getAsString("host"); }
        catch (Exception e) { return false; }
        // v0.41: 空包名/空 host 不写垃圾行；错类型字段拒绝不抛 IPC 异常
        if (pkg == null || pkg.isEmpty() || host == null || host.isEmpty())
            return false;
        if ("__hook__".equals(host)) {
            markHooked(ctx, pkg);
            return true;
        }
        long time = longVal(v, "time") == null ? System.currentTimeMillis()
                : longVal(v, "time");
        String line = clampNonNeg(time) + "\t" + safeCap(pkg, 256) + "\t" + safeCap(host, 256) + "\t" +
                safeCap(v.getAsString("method"), 64) + "\t" +
                safeCap(v.getAsString("source"), 64) + "\t" +
                (boolVal(v, "blocked") ? "1" : "0") + "\t" +
                safeCap(v.getAsString("url"), 4096) + "\t" +
                b64(cap(v.getAsString("reqHeaders"), 20000)) + "\t" +
                b64(cap(v.getAsString("reqBody"), 20000)) + "\t" +
                clampCode(intVal(v, "respCode") == null ? 0 : intVal(v, "respCode")) + "\t" +
                b64(cap(v.getAsString("respHeaders"), 20000)) + "\t" +
                b64(cap(v.getAsString("respBody"), 20000)) + "\t" +
                clampNonNeg(longVal(v, "duration") == null ? 0 : longVal(v, "duration")) + "\t" +
                clampNonNeg(longVal(v, "reqSize") == null ? 0 : longVal(v, "reqSize")) + "\t" +
                clampNonNeg(longVal(v, "respSize") == null ? 0 : longVal(v, "respSize"));
        // v0.38: seq 分配与落盘同一临界区，文件顺序与 seq 顺序一致，
        // 增量游标不会因并发乱序漏条/重条
        return appendLineWithSeq(ctx, line);
    }

    /** 给无 seq 的日志行（广播回退路径）补 seq 并落盘，与 appendValues 同锁。 */
    public static boolean appendLineWithSeq(Context ctx, String lineWithoutSeq) {
        synchronized (Store.class) {
            return appendLog(ctx, lineWithoutSeq + "\t" + nextSeq(ctx));
        }
    }

    private static Long longVal(ContentValues v, String k) {
        try { return v.getAsLong(k); } catch (Exception e) { return null; }
    }
    private static Integer intVal(ContentValues v, String k) {
        try { return v.getAsInteger(k); } catch (Exception e) { return null; }
    }
    private static boolean boolVal(ContentValues v, String k) {
        try { return Boolean.TRUE.equals(v.getAsBoolean(k)); }
        catch (Exception e) { return false; }
    }
    private static String safe(String s) {
        return s == null ? "" : s.replace('\t', ' ').replace('\n', ' ').replace('\r', ' ');
    }
    // v0.39: Provider/Receiver 都是 exported，任意应用可发日志；
    // 字段必须有上限，否则单条超大 body 就能撑爆日志文件/前端解析。
    // HookMain 本来就把头/体截到 16000 字符，这里 20000 不丢正常数据。
    public static String cap(String s, int max) {
        if (s == null) return "";
        if (s.length() <= max) return s;
        int end = max;
        // v0.40: 截断点落在代理对中间会产生孤立高代理，b64/前端解码出乱码
        if (end > 0 && Character.isHighSurrogate(s.charAt(end - 1))) end--;
        return s.substring(0, end);
    }
    public static String safeCap(String s, int max) { return safe(cap(s, max)); }
    public static long clampNonNeg(long v) { return v < 0 ? 0 : v; }
    public static int clampCode(int v) { return v < 0 ? 0 : Math.min(v, 999); }

    private static String b64(String s) {
        if (s == null || s.isEmpty()) return "";
        return Base64.encodeToString(
                s.getBytes(StandardCharsets.UTF_8), Base64.NO_WRAP);
    }

    /** v0.41: gen 与 rows 同锁快照，防清空/轮转竞态漏 reset */
    public static class LogSnapshot {
        public final long gen; public final List<String> lines;
        LogSnapshot(long g, List<String> l) { gen = g; lines = l; }
    }
    public static synchronized LogSnapshot readLogsSnapshot(
            Context ctx, String pkg, int max) {
        long gen = logGen(ctx);
        if (logWriter != null) {
            try { logWriter.flush(); } catch (Exception ignored) {}
        }
        return new LogSnapshot(gen, readLogsLocked(ctx, pkg, max));
    }

    public static synchronized List<String> readLogs(Context ctx, String pkg, int max) {
        if (logWriter != null) {
            try { logWriter.flush(); } catch (Exception ignored) {}
        }
        return readLogsLocked(ctx, pkg, max);
    }
    private static List<String> readLogsLocked(Context ctx, String pkg, int max) {
        // v0.38: 环形保留最近 max 条，不再把全文件读进内存再截尾
        java.util.ArrayDeque<String> tail = new java.util.ArrayDeque<>();
        try (BufferedReader br = new BufferedReader(new InputStreamReader(
                new FileInputStream(logFile(ctx)), StandardCharsets.UTF_8))) {
            String line;
            while ((line = br.readLine()) != null) {
                if (pkg == null || pkgMatches(line, pkg)) {
                    tail.addLast(line);
                    while (tail.size() > max) tail.pollFirst();
                }
            }
        } catch (Exception ignored) {}
        return new ArrayList<>(tail);
    }

    public static synchronized boolean clearLogs(Context ctx, String pkg) {
        closeLogWriterLocked();
        boolean ok;
        if (pkg == null) {
            try { ok = !logFile(ctx).exists() || logFile(ctx).delete(); }
            catch (Exception e) { ok = false; }
        } else {
            // v0.39: 流式过滤写 tmp，原 readLogsLocked(MAX_VALUE) 全文件进内存，
            // 与 v0.38 环形限长自相矛盾，大日志清空时可 OOM
            ok = filterLogsAtomic(ctx, pkg);
        }
        // v0.38: 清空真成功才 bump gen，失败不让前端误以为已清空重载
        if (ok) bumpGen(ctx);
        return ok;
    }
    private static boolean filterLogsAtomic(Context ctx, String pkg) {
        closeLogWriterLocked();
        // v0.41: 文件不存在即已清空，与清空全部口径一致（原报失败）
        if (!logFile(ctx).exists()) return true;
        File tmp = new File(ctx.getFilesDir(), "logs.tsv.tmp");
        try (BufferedReader br = new BufferedReader(new InputStreamReader(
                    new FileInputStream(logFile(ctx)), StandardCharsets.UTF_8));
             FileOutputStream out = new FileOutputStream(tmp)) {
            String line;
            while ((line = br.readLine()) != null) {
                if (!pkgMatches(line, pkg))
                    out.write((line + "\n").getBytes(StandardCharsets.UTF_8));
            }
            out.getFD().sync();
        } catch (Exception e) {
            tmp.delete();
            return false;
        }
        if (!tmp.renameTo(logFile(ctx))) { tmp.delete(); return false; }
        return true;
    }
    // M8: 临时文件+rename，崩溃不丢全部日志
    private static boolean writeLinesAtomic(Context ctx, List<String> lines) {
        closeLogWriterLocked();
        try {
            File tmp = new File(ctx.getFilesDir(), "logs.tsv.tmp");
            try (FileOutputStream out = new FileOutputStream(tmp)) {
                for (String l : lines)
                    out.write((l + "\n").getBytes(StandardCharsets.UTF_8));
                out.getFD().sync();
            }
            if (!tmp.renameTo(logFile(ctx))) { tmp.delete(); return false; }
            return true;
        } catch (Exception e) { return false; }
    }
}
