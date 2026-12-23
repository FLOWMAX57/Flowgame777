package net.flowmax.boost;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

/**
 * محرك الـDNS: كاش + حجب إعلانات + اختيار أسرع سيرفر.
 * سوكت واحد دائم لكل سيرفر (بدل سوكت لكل طلب) عشان نقلل المعالج والحرارة.
 * نطاقات قوقل ما بتتحجب أبداً، وبتُسأل عن طريق DNS شبكتك (ISP) أول عشان تجيب أقرب سيرفر فيديو.
 */
final class DnsEngine {
    interface Protector { boolean protect(DatagramSocket s); }

    static final String[] PUBLIC = {"1.1.1.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "1.0.0.1", "208.67.222.222"};
    private static final String[] GOOGLE = {"google.com", "googleapis.com", "gstatic.com", "googlevideo.com", "youtube.com",
            "youtube-nocookie.com", "ytimg.com", "ggpht.com", "googleusercontent.com", "gvt1.com", "gvt2.com", "android.com",
            "withgoogle.com", "gmail.com", "googlemail.com", "firebaseio.com", "firebase.com", "google.com.sd"};

    static final AtomicLong hits = new AtomicLong(), misses = new AtomicLong(), blockedCount = new AtomicLong(), failures = new AtomicLong();
    static volatile boolean blockEnabled = true;
    static volatile String bestServer = "—";
    static volatile int bestMs = -1;

    private static final int MAX_ENTRIES = 2000;
    private static DnsEngine instance;

    private static final class Upstream {
        final String label, ip; final boolean isp; final InetAddress addr;
        volatile DatagramSocket sock; volatile long bestNs = Long.MAX_VALUE;
        Upstream(String label, String ip, boolean isp) throws Exception { this.label = label; this.ip = ip; this.isp = isp; addr = InetAddress.getByName(ip); }
    }
    private static final class Pending { final CountDownLatch latch = new CountDownLatch(1); volatile byte[] resp; }
    private static final class CacheEntry { final byte[] data; final long expires; CacheEntry(byte[] d, long e) { data = d; expires = e; } }

    private final Context ctx;
    private final Set<String> blocked = new HashSet<>();
    private final Set<String> google = new HashSet<>(Arrays.asList(GOOGLE));
    private final Map<Integer, Pending> pending = new ConcurrentHashMap<>();
    private final AtomicInteger idGen = new AtomicInteger((int) (System.nanoTime() & 0xffff));
    private volatile List<Upstream> order = Collections.emptyList(), googleOrder = Collections.emptyList();
    private List<Upstream> all = new ArrayList<>();
    private boolean started = false;
    private final Map<String, CacheEntry> cache = new LinkedHashMap<String, CacheEntry>(256, .75f, true) {
        @Override protected boolean removeEldestEntry(Map.Entry<String, CacheEntry> e) { return size() > MAX_ENTRIES; }
    };

    static synchronized DnsEngine get(Context c) {
        if (instance == null) instance = new DnsEngine(c.getApplicationContext());
        return instance;
    }

    private DnsEngine(Context c) {
        ctx = c;
        try (BufferedReader r = new BufferedReader(new InputStreamReader(c.getAssets().open("blocklist.txt"), "UTF-8"))) {
            String line;
            while ((line = r.readLine()) != null) { line = line.trim().toLowerCase(); if (!line.isEmpty()) blocked.add(line); }
        } catch (Exception ignored) { }
    }

    // ---------- الشبكة الأصلية ----------
    static Network findUnderlying(ConnectivityManager cm) {
        Network best = null; int bestScore = -1;
        try {
            for (Network n : cm.getAllNetworks()) {
                NetworkCapabilities c = cm.getNetworkCapabilities(n);
                if (c == null || c.hasTransport(NetworkCapabilities.TRANSPORT_VPN) || !c.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) continue;
                int s = (c.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) ? 10 : 0)
                        + (c.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ? 5 : 0)
                        + (c.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) ? 4 : 0)
                        + (c.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) ? 2 : 0);
                if (s > bestScore) { best = n; bestScore = s; }
            }
        } catch (Exception ignored) { }
        return best;
    }

    /** سيرفرات الـDNS بتاعة شبكتك (الشركة/الواي فاي). */
    static List<String> ispDns(Context c) {
        List<String> out = new ArrayList<>();
        try {
            ConnectivityManager cm = (ConnectivityManager) c.getSystemService(Context.CONNECTIVITY_SERVICE);
            Network u = findUnderlying(cm);
            LinkProperties lp = u == null ? null : cm.getLinkProperties(u);
            if (lp != null) for (InetAddress a : lp.getDnsServers())
                if (a instanceof Inet4Address && !a.getHostAddress().startsWith("10.77.0.")) out.add(a.getHostAddress());
        } catch (Exception ignored) { }
        return out;
    }

    // ---------- تشغيل/إيقاف السوكتات ----------
    synchronized void start(Protector p, List<String> isp) {
        stop();
        List<Upstream> list = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        try {
            for (String ip : isp) if (seen.add(ip)) list.add(new Upstream("ISP " + ip, ip, true));
            for (String ip : PUBLIC) if (seen.add(ip)) list.add(new Upstream(ip, ip, false));
        } catch (Exception ignored) { }
        for (final Upstream u : list) {
            try {
                DatagramSocket s = new DatagramSocket();
                if (p != null) p.protect(s);
                u.sock = s;
                Thread t = new Thread(() -> rxLoop(u, s), "dns-rx-" + u.ip);
                t.setDaemon(true);
                t.start();
            } catch (Exception ignored) { }
        }
        all = list;
        order = new ArrayList<>(list);
        googleOrder = new ArrayList<>(list);
        started = true;
    }

    synchronized void stop() {
        for (Upstream u : all) { DatagramSocket s = u.sock; if (s != null) s.close(); }
        all = new ArrayList<>();
        order = googleOrder = Collections.emptyList();
        started = false;
    }

    synchronized boolean isStarted() { return started; }

    /** لو الخدمة واقفة (مثلاً وانت بتقيس السرعة بس) نشغّل السوكتات مؤقتاً. */
    synchronized boolean ensureStarted() {
        if (started) return false;
        start(null, ispDns(ctx));
        return true;
    }

    void clearCache() { synchronized (cache) { cache.clear(); } }

    private void rxLoop(Upstream u, DatagramSocket s) {
        byte[] buf = new byte[4096];
        DatagramPacket in = new DatagramPacket(buf, buf.length);
        while (!s.isClosed()) {
            try {
                in.setLength(buf.length);
                s.receive(in);
                int n = in.getLength();
                if (n < 12) continue;
                Pending p = pending.remove(((buf[0] & 0xff) << 8) | (buf[1] & 0xff));
                if (p != null) { p.resp = Arrays.copyOf(buf, n); p.latch.countDown(); }
            } catch (Exception e) {
                if (s.isClosed()) return;
            }
        }
    }

    private void send(Upstream u, byte[] q) {
        try { DatagramSocket s = u.sock; if (s != null) s.send(new DatagramPacket(q, q.length, u.addr, 53)); } catch (Exception ignored) { }
    }

    // ---------- حل الاستعلام ----------
    byte[] resolve(byte[] q) {
        if (q.length < 17) return null;
        int qd = ((q[4] & 0xff) << 8) | (q[5] & 0xff);
        int opcode = (q[2] >> 3) & 0xf;
        if (qd != 1 || opcode != 0) return forward(q, false);
        StringBuilder name = new StringBuilder();
        int off = 12;
        while (off < q.length) {
            int len = q[off] & 0xff;
            if (len == 0) { off++; break; }
            if ((len & 0xC0) != 0 || off + len >= q.length) return forward(q, false);
            if (name.length() > 0) name.append('.');
            name.append(new String(q, off + 1, len).toLowerCase());
            off += len + 1;
        }
        if (off + 4 > q.length) return forward(q, false);
        int qtype = ((q[off] & 0xff) << 8) | (q[off + 1] & 0xff);
        String host = name.toString();
        boolean isGoogle = inSet(host, google);

        if (blockEnabled && !isGoogle && inSet(host, blocked)) {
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
        byte[] resp = forward(q, isGoogle);
        if (resp == null) { failures.incrementAndGet(); return null; }
        int ttl = cacheTtl(resp);
        if (ttl > 0) synchronized (cache) { cache.put(key, new CacheEntry(resp, now + ttl * 1000L)); }
        return resp;
    }

    private static boolean inSet(String host, Set<String> set) {
        String h = host;
        while (true) {
            if (set.contains(h)) return true;
            int dot = h.indexOf('.');
            if (dot < 0) return false;
            h = h.substring(dot + 1);
        }
    }

    private static byte[] nxdomain(byte[] q, int qEnd) {
        byte[] r = Arrays.copyOf(q, qEnd);
        r[2] = (byte) 0x81; r[3] = (byte) 0x83;
        r[6] = r[7] = r[8] = r[9] = r[10] = r[11] = 0;
        return r;
    }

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

    // ---------- الإرسال: الأول يتسأل، ولو اتأخر نسأل التاني بالتوازي (hedging) ----------
    private int nextId() { return idGen.incrementAndGet() & 0xffff; }

    private byte[] forward(byte[] orig, boolean forGoogle) {
        List<Upstream> list = forGoogle ? googleOrder : order;
        if (list.isEmpty()) return null;
        int id = nextId();
        byte[] q = orig.clone();
        q[0] = (byte) (id >> 8); q[1] = (byte) id;
        Pending p = new Pending();
        pending.put(id, p);
        try {
            int[] waits = {500, 700, 1500};
            for (int i = 0; i < list.size() && i < 3; i++) {
                send(list.get(i), q);
                if (p.latch.await(waits[i], TimeUnit.MILLISECONDS)) break;
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } finally {
            pending.remove(id);
        }
        byte[] r = p.resp;
        if (r != null) { r[0] = orig[0]; r[1] = orig[1]; }
        return r;
    }

    private byte[] askOne(Upstream u, byte[] base, int timeoutMs) {
        int id = nextId();
        byte[] q = base.clone();
        q[0] = (byte) (id >> 8); q[1] = (byte) id;
        Pending p = new Pending();
        pending.put(id, p);
        try {
            send(u, q);
            p.latch.await(timeoutMs, TimeUnit.MILLISECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } finally {
            pending.remove(id);
        }
        return p.resp;
    }

    // ---------- قياس السرعة ----------
    private static byte[] testQuery() {
        byte[] n = "example.com".getBytes();
        byte[] q = new byte[12 + 1 + 7 + 1 + 3 + 1 + 4];
        q[2] = 0x01; q[5] = 1;
        int o = 12;
        q[o++] = 7; System.arraycopy(n, 0, q, o, 7); o += 7;
        q[o++] = 3; System.arraycopy(n, 8, q, o, 3); o += 3;
        q[o++] = 0; q[o++] = 0; q[o++] = 1; q[o++] = 0; q[o] = 1;
        return q;
    }

    /** يقيس كل سيرفر ويرتّبهم. بيرجع تقرير نصي (أسرع أولاً). */
    List<String> benchmark() {
        final List<Upstream> list;
        synchronized (this) { list = new ArrayList<>(all); }
        final byte[] q = testQuery();
        Thread[] ts = new Thread[list.size()];
        for (int i = 0; i < ts.length; i++) {
            final Upstream u = list.get(i);
            ts[i] = new Thread(() -> {
                long b = Long.MAX_VALUE;
                for (int k = 0; k < 3; k++) {
                    long t0 = System.nanoTime();
                    byte[] r = askOne(u, q, 1200);
                    long d = System.nanoTime() - t0;
                    if (r != null && d < b) b = d;
                }
                u.bestNs = b;
            });
            ts[i].start();
        }
        for (Thread t : ts) { try { t.join(); } catch (InterruptedException ignored) { } }

        List<Upstream> sorted = new ArrayList<>(list);
        Collections.sort(sorted, (a, b) -> Long.compare(a.bestNs, b.bestNs));
        // قوقل: DNS الشبكة أول (فيها سيرفرات الفيديو القريبة)، بعدين 8.8.8.8
        List<Upstream> g = new ArrayList<>();
        for (Upstream u : sorted) if (u.isp && u.bestNs != Long.MAX_VALUE) g.add(u);
        for (Upstream u : sorted) if (!g.contains(u) && (u.ip.equals("8.8.8.8") || u.ip.equals("8.8.4.4")) && u.bestNs != Long.MAX_VALUE) g.add(u);
        for (Upstream u : sorted) if (!g.contains(u)) g.add(u);
        order = sorted;
        googleOrder = g;

        List<String> report = new ArrayList<>();
        for (Upstream u : sorted) report.add(u.label + "  —  " + (u.bestNs == Long.MAX_VALUE ? "ما رد" : (u.bestNs / 1_000_000) + " ms"));
        if (!sorted.isEmpty()) {
            Upstream top = sorted.get(0);
            bestServer = top.label;
            bestMs = top.bestNs == Long.MAX_VALUE ? -1 : (int) (top.bestNs / 1_000_000);
        }
        return report;
    }
}
