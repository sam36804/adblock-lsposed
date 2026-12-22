package com.lvmancang.adblock;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/**
 * M13: HTTP 头分片拼接。一次 read/write 不等于完整 HTTP 头，
 * 按连接（调用方以 stream 对象为键）缓冲，直到 \r\n\r\n 到齐才交出。
 * 上限 16KB，超限丢弃并计数，防无限缓冲。
 * 头交出后按 Content-Length 跳过包体；Transfer-Encoding: chunked
 * 用状态机逐块跳过（含 trailer），粘包的下一条消息继续解析（v0.36）。
 * 纯 Java 无 Android 依赖，可独立探针测试。非线程安全，调用方加锁。
 */
final class HttpHeadAssembler {

    static final int MAX_HEAD = 16384;
    private static final String[] PREFIXES = {
            "GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "PATCH ",
            "OPTIONS ", "HTTP/"};

    private final ByteArrayOutputStream buf = new ByteArrayOutputStream();
    private long bodySkip = 0;   // 还需跳过的包体字节数
    // chunked 状态机：chunkRemaining>0 读块数据，==0 读块尾 CRLF，
    // <0 读 size 行；inTrailers 读 trailer 到空行结束。
    private boolean chunked = false;
    private long chunkRemaining = -1;
    private int chunkCrlfLeft = 0;
    private boolean inTrailers = false;
    private final StringBuilder chunkLine = new StringBuilder();
    private int dropped = 0;     // 超限/放弃的头计数

    int droppedCount() { return dropped; }
    int buffered() { return buf.size(); }

    /**
     * 喂一段数据，返回本次拼完整的 HTTP 消息（头 + 已到达的包体开头，
     * 截到 MAX_HEAD）列表；未拼完返回空表。
     */
    List<byte[]> feed(byte[] data) {
        List<byte[]> out = new ArrayList<>();
        if (data == null || data.length == 0) return out;
        int off = 0;
        while (off < data.length) {
            if (chunked) {
                int consumed = consumeChunked(data, off, data.length - off);
                off += consumed;
                if (chunked) return out; // 本段全被 chunked 包体吃掉
                continue; // chunked 结束，剩余字节是下一条消息
            }
            if (bodySkip > 0) {
                int skip = (int) Math.min(bodySkip, data.length - off);
                bodySkip -= skip;
                off += skip;
                continue;
            }
            if (buf.size() == 0) {
                // 新消息必须以方法/响应行开头（含其前缀分片，如 "GE"）
                int avail = data.length - off;
                if (!startsWithPrefixOrPartial(data, off, avail)) {
                    return out; // 不是 HTTP 头（包体残段/二进制），整段放弃
                }
                if (avail < 5 && isPartialPrefix(data, off, avail)) {
                    buf.write(data, off, avail); // 方法名被切开，先缓冲
                    return out;
                }
            }
            int room = MAX_HEAD - buf.size();
            int take = Math.min(room, data.length - off);
            buf.write(data, off, take);
            off += take;
            byte[] cur = buf.toByteArray();
            if (cur.length >= 5 && !startsWithPrefixOrPartial(cur, 0, cur.length)) {
                buf.reset(); // 缓冲的前缀最终不是 HTTP 方法/响应行，放弃
                return out;
            }
            int headEnd = indexOfHeadEnd(cur);
            if (headEnd < 0) {
                if (buf.size() >= MAX_HEAD) {
                    // 头超上限仍未结束：放弃这一头，不无限缓冲
                    buf.reset();
                    dropped++;
                }
                return out;
            }
            // 头完整：交出头 + 本段已到达的包体开头（供预览），
            // 其余包体按 Content-Length 在后续 feed 中跳过。
            long contentLength = parseContentLength(cur, headEnd);
            int bodyInCur = cur.length - (headEnd + 4);
            out.add(cur);
            buf.reset();
            // v0.37: chunked 与 Content-Length 并存时只按 chunked 跳包体。
            // 原两套都执行：bodySkip 残留会在 chunked 结束后吞掉下一条
            // 消息开头，粘包尾部还会被递归 feed 误当新头。
            boolean chunkedHead = isChunked(cur, headEnd);
            if (!chunkedHead && contentLength > bodyInCur) {
                bodySkip = contentLength - bodyInCur;
            } else if (!chunkedHead && contentLength >= 0 && bodyInCur > contentLength) {
                // 本段尾部已含下一条消息（keep-alive 粘包）：把多出部分
                // 当作新数据继续处理。注意已交出的 cur 含这部分字节，
                // 调用方解析头时以 \r\n\r\n 为界，包体预览可能多带尾巴。
                int extra = (int) (bodyInCur - contentLength);
                byte[] rest = new byte[extra];
                System.arraycopy(cur, cur.length - extra, rest, 0, extra);
                out.addAll(feed(rest));
            }
            if (chunkedHead) {
                bodySkip = 0;
                chunked = true;
                chunkRemaining = -1;
                chunkCrlfLeft = 0;
                inTrailers = false;
                chunkLine.setLength(0);
                if (bodyInCur > 0) {
                    int consumed = consumeChunked(cur, headEnd + 4, bodyInCur);
                    if (!chunked && consumed < bodyInCur) {
                        int extra = bodyInCur - consumed;
                        byte[] rest = new byte[extra];
                        System.arraycopy(cur, cur.length - extra, rest, 0, extra);
                        out.addAll(feed(rest));
                    }
                }
            }
            // contentLength < 0 且非 chunked（无长度头）：靠前缀识别下一条
        }
        return out;
    }

    private static int indexOfHeadEnd(byte[] b) {
        for (int i = 0; i + 3 < b.length; i++) {
            if (b[i] == '\r' && b[i + 1] == '\n'
                    && b[i + 2] == '\r' && b[i + 3] == '\n') return i;
        }
        return -1;
    }


    private static boolean isChunked(byte[] head, int headEnd) {
        String s = new String(head, 0, headEnd, StandardCharsets.ISO_8859_1);
        for (String line : s.split("\r\n")) {
            int colon = line.indexOf(':');
            if (colon > 0 && line.substring(0, colon).trim()
                    .equalsIgnoreCase("transfer-encoding")
                    && line.substring(colon + 1).toLowerCase(
                            java.util.Locale.ROOT).contains("chunked")) {
                return true;
            }
        }
        return false;
    }

    /** 消费 chunked 包体字节；返回消费数，消息结束时 chunked 置 false。 */
    private int consumeChunked(byte[] d, int off, int len) {
        int i = off;
        int end = off + len;
        while (i < end && chunked) {
            if (inTrailers) {
                char c = (char) d[i++];
                if (c == '\n') {
                    if (chunkLine.length() == 0
                            || (chunkLine.length() == 1
                                && chunkLine.charAt(0) == '\r')) {
                        chunked = false;
                        chunkLine.setLength(0);
                    } else {
                        chunkLine.setLength(0);
                    }
                } else if (chunkLine.length() < 8192) {
                    chunkLine.append(c);
                }
            } else if (chunkRemaining > 0) {
                int take = (int) Math.min(chunkRemaining, end - i);
                chunkRemaining -= take;
                i += take;
                if (chunkRemaining == 0) chunkCrlfLeft = 2;
            } else if (chunkCrlfLeft > 0) {
                i++; // 块尾 \r\n，容错不校验具体字节
                if (--chunkCrlfLeft == 0) chunkRemaining = -1;
            } else {
                char c = (char) d[i++];
                if (c == '\n') {
                    String line = chunkLine.toString().trim();
                    chunkLine.setLength(0);
                    int semi = line.indexOf(';');
                    if (semi >= 0) line = line.substring(0, semi).trim();
                    long size;
                    try {
                        size = Long.parseLong(line, 16);
                    } catch (NumberFormatException e) {
                        // 坏 chunk size：放弃同步，后续靠前缀识别
                        chunked = false;
                        dropped++;
                        break;
                    }
                    // v0.37: 负数（如 -1）parseLong 不抛错，原会把
                    // chunkRemaining 置 -1 误入读 size 行状态且不计数；
                    // 超大 size 同样放弃同步。
                    if (size < 0 || size > 64L * 1024 * 1024) {
                        chunked = false;
                        dropped++;
                        break;
                    }
                    if (size == 0) {
                        inTrailers = true;
                    } else {
                        chunkRemaining = size;
                    }
                } else if (chunkLine.length() < 8192) {
                    chunkLine.append(c);
                } else {
                    // size 行超限：原静默截断后按残行解析，必然错位
                    chunked = false;
                    chunkLine.setLength(0);
                    dropped++;
                    break;
                }
            }
        }
        return i - off;
    }

    private static long parseContentLength(byte[] head, int headEnd) {
        String s = new String(head, 0, headEnd, StandardCharsets.ISO_8859_1);
        for (String line : s.split("\r\n")) {
            int colon = line.indexOf(':');
            if (colon > 0 && line.substring(0, colon).trim()
                    .equalsIgnoreCase("content-length")) {
                try {
                    return Long.parseLong(line.substring(colon + 1).trim());
                } catch (NumberFormatException e) {
                    return -1;
                }
            }
        }
        return -1;
    }

    private static boolean startsWithPrefixOrPartial(byte[] d, int off, int len) {
        for (String p : PREFIXES) {
            int n = Math.min(len, p.length());
            boolean ok = true;
            for (int i = 0; i < n; i++) {
                if (d[off + i] != (byte) p.charAt(i)) { ok = false; break; }
            }
            if (ok) return true;
        }
        return false;
    }

    private static boolean isPartialPrefix(byte[] d, int off, int len) {
        for (String p : PREFIXES) {
            if (len >= p.length()) continue;
            boolean ok = true;
            for (int i = 0; i < len; i++) {
                if (d[off + i] != (byte) p.charAt(i)) { ok = false; break; }
            }
            if (ok) return true;
        }
        return false;
    }
}
