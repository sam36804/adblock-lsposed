package com.lvmancang.adblock;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.atomic.AtomicLong;

/**
 * M2: 有界异步日志队列。目标应用的网络线程只 offer（非阻塞），
 * 单个后台线程批量取走再逐条 IPC 发送，绝不阻塞判定/网络路径。
 * 队列满时丢弃并计数（droppedCount），由诊断明示，不静默吞。
 * 纯 Java 无 Android 依赖，可独立探针测试。
 */
final class LogQueue<E> {

    interface Sink<E> {
        boolean deliver(E item);
    }

    private final ArrayBlockingQueue<E> queue;
    private final Sink<E> sink;
    private final int batchSize;
    private final AtomicLong dropped = new AtomicLong();
    private final AtomicLong delivered = new AtomicLong();
    private final AtomicLong failed = new AtomicLong();
    private volatile boolean started = false;

    LogQueue(int capacity, int batchSize, Sink<E> sink) {
        if (capacity <= 0) throw new IllegalArgumentException("capacity<=0");
        this.queue = new ArrayBlockingQueue<>(capacity);
        this.batchSize = Math.max(1, batchSize);
        this.sink = sink;
    }

    /** 非阻塞入队。满则丢弃并计数，返回 false。 */
    boolean offer(E item) {
        if (item == null) return false;
        ensureStarted();
        if (queue.offer(item)) return true;
        dropped.incrementAndGet();
        return false;
    }

    long droppedCount() { return dropped.get(); }
    long deliveredCount() { return delivered.get(); }
    long failedCount() { return failed.get(); }
    int pending() { return queue.size(); }

    private void ensureStarted() {
        if (started) return;
        synchronized (this) {
            if (started) return;
            // v0.41: 先启动成功再置 started，原启动抛异常后永久假活丢日志
            Thread t = new Thread(this::runLoop, "adblock-log-queue");
            t.setDaemon(true);
            try { t.start(); started = true; }
            catch (Throwable e) { started = false; }
        }
    }

    private void runLoop() {
        List<E> batch = new ArrayList<>(batchSize);
        while (true) {
            try {
                E first = queue.take();
                batch.add(first);
                // 批量取走已积压的，减少线程唤醒；IPC 仍逐条（provider 接口如此）
                queue.drainTo(batch, batchSize - 1);
                for (E item : batch) {
                    try {
                        if (sink.deliver(item)) delivered.incrementAndGet();
                        else failed.incrementAndGet();
                    } catch (Throwable ignored) {
                        failed.incrementAndGet();
                        // 单条发送失败不拖死队列线程
                    }
                }
                batch.clear();
            } catch (InterruptedException e) {
                // 守护线程不退出；中断只清状态继续等
            }
        }
    }
}
