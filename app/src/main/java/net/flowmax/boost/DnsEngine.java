package net.flowmax.boost;

import android.content.Context;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicLong;

/** محرك الـDNS: كاش + حجب إعلانات + اختيار أسرع سيرفر. */
final class DnsEngine {
    interface Protector { boolean protect(DatagramSocket s); }

    static final String[] UPSTREAMS = {"1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "208.67.222.222"};

    static final AtomicLong hits = new AtomicLong(), misses = new AtomicLong(), blockedCount = new AtomicLong(), failures = new AtomicLong();
    static volatile boolean blockEnabled = true;
    static volatile String bestServer = "—";
    static volatile int bestMs = -1;

    private static final int MAX_ENTRIES = 2000;
    private static DnsEngine instance;

    private final Set<String> blocked = new HashSet<>();
    private volatile String[] order = UPSTREAMS.clone();
    private volatile Protector protector;

    private static final class CacheEntry { final byte[] data; final long expires; CacheEntry(byte[] d, long e) { data = d; expires = e; } }
    private final Map<String, CacheEntry> cache = new LinkedHashMap<String, CacheEntry>(256, .75f, true) {
        @Override protected boolean removeEldestEntry(Map.Entry<String, CacheEntry> e) { return size() > MAX_ENTRIES; }
    };

    static synchronized DnsEngine get(Context c) {
        if (instance == null) instance = new DnsEngine(c.getApplicationContext());
        return instance;
    }

    private DnsEngine(Context c) {
        try (BufferedReader r = new BufferedReader(new InputStreamReader(c.getAssets().open("blocklist.txt"), "UTF-8"))) {
            String line;
            while ((line = r.readLine()) != null) { line = line.trim().toLowerCase(); if (!line.isEmpty()) blocked.add(line); }
        } catch (Exception ignored) { }
    }

    void setProtector(Protector p) { protector = p; }

    void clearCache() { synchronized (cache) { cache.clear(); } }

    // ---------- حل الاستعلام ----------
    byte[] resolve(byte[] q) {
        if (q.length < 17) return null;
        int qd = ((q[4] & 0xff) << 8) | (q[5] & 0xff);
        int opcode = (q[2] >> 3) & 0xf;
        if (qd != 1 || opcode != 0) return forward(q);
        StringBuilder name = new StringBuilder();
        int off = 12;
        while (off < q.length) {
            int len = q[off] & 0xff;
            if (len == 0) { off++; break; }
            if ((len & 0xC0) != 0 || off + len >= q.length) return forward(q);
            if (name.length() > 0) name.append('.');
            name.append(new String(q, off + 1, len).toLowerCase());
            off += len + 1;
        }
        if (off + 4 > q.length) return forward(q);
        int qtype = ((q[off] & 0xff) << 8) | (q[off + 1] & 0xff);
        String host = name.toString();

        if (blockEnabled && isBlocked(host)) {
            blockedCount.incrementAndGet();
            return nxdomain(q, off + 4);
        }
        String key = host + "/" + qtype;
        long now = System.currentTimeMillis();
        synchronized (cache) {
            CacheEntry e = cache.get(key);
            if (e != null) {
                if (e.expires > now) {
                    hits.incrementAndGet();
                    byte[] r = e.data.clone();
                    r[0] = q[0]; r[1] = q[1];
                    return r;
                }
                cache.remove(key);
            }
        }
        misses.incrementAndGet();
        byte[] resp = forward(q);
        if (resp == null) { failures.incrementAndGet(); return null; }
        int ttl = cacheTtl(resp);
        if (ttl > 0) synchronized (cache) { cache.put(key, new CacheEntry(resp, now + ttl * 1000L)); }
        return resp;
    }

    private boolean isBlocked(String host) {
        String h = host;
        while (true) {
            if (blocked.contains(h)) return true;
            int dot = h.indexOf('.');
            if (dot < 0) return false;
            h = h.substring(dot + 1);
        }
    }

    private static byte[] nxdomain(byte[] q, int qEnd) {
        byte[] r = Arrays.copyOf(q, qEnd);
        r[2] = (byte) 0x81; r[3] = (byte) 0x83;   // QR, RD, RA, RCODE=3
        r[6] = r[7] = r[8] = r[9] = r[10] = r[11] = 0;
        return r;
    }

    /** مدة الكاش بالثواني، أو 0 إذا ما نخزّن. */
    private static int cacheTtl(byte[] r) {
        if (r.length < 12) return 0;
        int rcode = r[3] & 0xf;
        int an = ((r[6] & 0xff) << 8) | (r[7] & 0xff);
        if (rcode == 3) return 60;
        if (rcode != 0 || an == 0) return 0;
        try {
            int off = skipName(r, 12) + 4;
            int min = Integer.MAX_VALUE;
            for (int i = 0; i < an; i++) {
                off = skipName(r, off);
                int ttl = ((r[off + 4] & 0xff) << 24) | ((r[off + 5] & 0xff) << 16) | ((r[off + 6] & 0xff) << 8) | (r[off + 7] & 0xff);
                int rdlen = ((r[off + 8] & 0xff) << 8) | (r[off + 9] & 0xff);
                if (ttl < min) min = ttl;
                off += 10 + rdlen;
            }
            if (min == Integer.MAX_VALUE || min < 0) return 0;
            return Math.max(30, Math.min(min, 3600));
        } catch (RuntimeException e) { return 0; }
    }

    private static int skipName(byte[] b, int off) {
        while (true) {
            int len = b[off] & 0xff;
            if (len == 0) return off + 1;
            if ((len & 0xC0) == 0xC0) return off + 2;
            off += len + 1;
        }
    }

    // ---------- الإرسال للسيرفرات ----------
    private byte[] forward(byte[] q) {
        for (String server : order) {
            byte[] r = ask(server, q, 1500);
            if (r != null) return r;
        }
        return null;
    }

    private byte[] ask(String server, byte[] q, int timeoutMs) {
        DatagramSocket s = null;
        try {
            s = new DatagramSocket();
            Protector p = protector;
            if (p != null) p.protect(s);
            s.setSoTimeout(timeoutMs);
            InetAddress a = InetAddress.getByName(server);
            s.send(new DatagramPacket(q, q.length, a, 53));
            byte[] buf = new byte[4096];
            DatagramPacket in = new DatagramPacket(buf, buf.length);
            while (true) {
                s.receive(in);
                if (in.getLength() >= 12 && buf[0] == q[0] && buf[1] == q[1]) return Arrays.copyOf(buf, in.getLength());
            }
        } catch (Exception e) {
            return null;
        } finally {
            if (s != null) s.close();
        }
    }

    // ---------- قياس السرعة ----------
    private static byte[] testQuery() {
        byte[] n = "example.com".getBytes();
        byte[] q = new byte[12 + 1 + 7 + 1 + 3 + 1 + 4];
        q[0] = 0x4e; q[1] = 0x42; q[2] = 0x01; q[5] = 1;
        int o = 12;
        q[o++] = 7; System.arraycopy(n, 0, q, o, 7); o += 7;
        q[o++] = 3; System.arraycopy(n, 8, q, o, 3); o += 3;
        q[o++] = 0; q[o++] = 0; q[o++] = 1; q[o++] = 0; q[o] = 1;
        return q;
    }

    /** يقيس كل سيرفر (أفضل من 3 محاولات) ويرتّبهم، ويرجع النتائج بالميلي ثانية (-1 = ما رد). */
    List<String> benchmark() {
        final byte[] q = testQuery();
        final int n = UPSTREAMS.length;
        final long[] best = new long[n];
        Thread[] ts = new Thread[n];
        for (int i = 0; i < n; i++) {
            final int idx = i;
            ts[i] = new Thread(() -> {
                long b = Long.MAX_VALUE;
                for (int k = 0; k < 3; k++) {
                    long t0 = System.nanoTime();
                    byte[] r = ask(UPSTREAMS[idx], q, 1500);
                    long ms = (System.nanoTime() - t0) / 1_000_000;
                    if (r != null && ms < b) b = ms;
                }
                best[idx] = b;
            });
            ts[i].start();
        }
        for (Thread t : ts) { try { t.join(); } catch (InterruptedException ignored) { } }
        Integer[] idx = new Integer[n];
        for (int i = 0; i < n; i++) idx[i] = i;
        Arrays.sort(idx, (x, y) -> Long.compare(best[x], best[y]));
        String[] newOrder = new String[n];
        List<String> report = new ArrayList<>();
        for (int i = 0; i < n; i++) {
            newOrder[i] = UPSTREAMS[idx[i]];
            long v = best[idx[i]];
            report.add(UPSTREAMS[idx[i]] + "  —  " + (v == Long.MAX_VALUE ? "ما رد" : v + " ms"));
        }
        order = newOrder;
        long top = best[idx[0]];
        bestServer = newOrder[0];
        bestMs = top == Long.MAX_VALUE ? -1 : (int) top;
        return report;
    }
}
