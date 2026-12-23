package net.flowmax.boost;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Intent;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.net.VpnService;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.os.ParcelFileDescriptor;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * VPN محلي: بس طلبات الـDNS (10.77.0.1) بتدخل التطبيق، وباقي النت بيمشي طبيعي بدون مرور علينا.
 * بنعرّف النظام بالشبكة الأصلية (setUnderlyingNetworks) عشان تطبيقات قوقل وPlay Store تعتبر النت شغال.
 */
public class BoosterVpnService extends VpnService {
    static final String ACTION_STOP = "net.flowmax.boost.STOP";
    private static final String VIRTUAL_DNS = "10.77.0.1";
    private static final AtomicInteger IP_ID = new AtomicInteger();
    static volatile boolean running = false;

    private ParcelFileDescriptor tun;
    private Thread bench;
    private ExecutorService pool;
    private DnsEngine engine;
    private ConnectivityManager cm;
    private ConnectivityManager.NetworkCallback netCb;
    private final Handler handler = new Handler(Looper.getMainLooper());
    private final Runnable netChanged = this::onNetworkChanged;

    @Override public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent != null && ACTION_STOP.equals(intent.getAction())) { shutdown(); return START_NOT_STICKY; }
        if (!running) startVpn();
        return START_STICKY;
    }

    private void startVpn() {
        startForeground(1, buildNotification());
        cm = (ConnectivityManager) getSystemService(CONNECTIVITY_SERVICE);
        engine = DnsEngine.get(this);
        DnsEngine.blockEnabled = getSharedPreferences("boost", MODE_PRIVATE).getBoolean("block", true);
        List<String> isp = DnsEngine.ispDns(this);          // قبل ما نشغّل الـVPN
        Network under = DnsEngine.findUnderlying(cm);
        try {
            Builder b = new Builder().setSession("تسريع الشبكة").addAddress("10.77.0.2", 32)
                    .addDnsServer(VIRTUAL_DNS).addRoute(VIRTUAL_DNS, 32).setMtu(1500).setBlocking(true);
            tun = b.establish();
        } catch (Exception e) { tun = null; }
        if (tun == null) { shutdown(); return; }
        try { if (under != null) setUnderlyingNetworks(new Network[]{under}); } catch (Exception ignored) { }
        engine.start(this::protect, isp);
        running = true;
        pool = Executors.newFixedThreadPool(4);
        new Thread(this::readLoop, "dns-reader").start();
        bench = new Thread(() -> {
            while (running) {
                engine.benchmark();
                try { Thread.sleep(30 * 60 * 1000L); } catch (InterruptedException e) { return; }
            }
        }, "dns-bench");
        bench.start();
        try {
            netCb = new ConnectivityManager.NetworkCallback() {
                @Override public void onAvailable(Network n) { schedule(); }
                @Override public void onLost(Network n) { schedule(); }
            };
            cm.registerNetworkCallback(new NetworkRequest.Builder().addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET).build(), netCb);
        } catch (Exception ignored) { }
    }

    private void schedule() { handler.removeCallbacks(netChanged); handler.postDelayed(netChanged, 2000); }

    /** الشبكة اتغيرت (واي فاي ↔ بيانات): نعيد السوكتات والقياس. */
    private void onNetworkChanged() {
        if (!running) return;
        final Network under = DnsEngine.findUnderlying(cm);
        try { setUnderlyingNetworks(under == null ? null : new Network[]{under}); } catch (Exception ignored) { }
        engine.start(this::protect, DnsEngine.ispDns(this));
        engine.clearCache();
        new Thread(() -> engine.benchmark(), "dns-bench-net").start();
    }

    private void readLoop() {
        try (FileInputStream in = new FileInputStream(tun.getFileDescriptor());
             final FileOutputStream out = new FileOutputStream(tun.getFileDescriptor())) {
            byte[] buf = new byte[32767];
            int n;
            while (running && (n = in.read(buf)) >= 0) {
                if (n < 28 || (buf[0] >> 4) != 4 || (buf[9] & 0xff) != 17) continue;
                int ihl = (buf[0] & 0xf) * 4;
                if (n < ihl + 8) continue;
                int dport = ((buf[ihl + 2] & 0xff) << 8) | (buf[ihl + 3] & 0xff);
                if (dport != 53) continue;
                int udpLen = ((buf[ihl + 4] & 0xff) << 8) | (buf[ihl + 5] & 0xff);
                int plen = Math.min(udpLen - 8, n - ihl - 8);
                if (plen <= 0) continue;
                final byte[] payload = Arrays.copyOfRange(buf, ihl + 8, ihl + 8 + plen);
                final byte[] srcIp = Arrays.copyOfRange(buf, 12, 16);
                final byte[] dstIp = Arrays.copyOfRange(buf, 16, 20);
                final byte sp0 = buf[ihl], sp1 = buf[ihl + 1];
                try {
                    pool.execute(() -> {
                        byte[] resp = engine.resolve(payload);
                        if (resp == null) return;
                        List<byte[]> pkts = buildPackets(dstIp, srcIp, sp0, sp1, resp);
                        try { synchronized (out) { for (byte[] p : pkts) out.write(p); } } catch (Exception ignored) { }
                    });
                } catch (Exception rejected) { break; }
            }
        } catch (Exception ignored) {
        }
        if (running) shutdown();
    }

    /** حزمة (أو حزم متجزئة لو الرد أكبر من 1500) IPv4/UDP: المصدر = الـDNS الوهمي، الوجهة = التطبيق اللي سأل. */
    private static List<byte[]> buildPackets(byte[] src, byte[] dst, byte dp0, byte dp1, byte[] data) {
        int ulen = 8 + data.length;
        byte[] udp = new byte[ulen];
        udp[1] = 53; udp[2] = dp0; udp[3] = dp1;
        udp[4] = (byte) (ulen >> 8); udp[5] = (byte) ulen;
        System.arraycopy(data, 0, udp, 8, data.length);
        List<byte[]> out = new ArrayList<>();
        int id = IP_ID.incrementAndGet() & 0xffff;
        for (int off = 0; off < ulen; ) {
            int n = Math.min(1480, ulen - off);
            boolean more = off + n < ulen;
            byte[] p = new byte[20 + n];
            p[0] = 0x45; p[2] = (byte) (p.length >> 8); p[3] = (byte) p.length;
            p[4] = (byte) (id >> 8); p[5] = (byte) id;
            int fo = (off / 8) | (more ? 0x2000 : 0);
            p[6] = (byte) (fo >> 8); p[7] = (byte) fo;
            p[8] = 64; p[9] = 17;
            System.arraycopy(src, 0, p, 12, 4);
            System.arraycopy(dst, 0, p, 16, 4);
            int sum = 0;
            for (int i = 0; i < 20; i += 2) sum += ((p[i] & 0xff) << 8) | (p[i + 1] & 0xff);
            while ((sum >> 16) != 0) sum = (sum & 0xffff) + (sum >> 16);
            sum = ~sum & 0xffff;
            p[10] = (byte) (sum >> 8); p[11] = (byte) sum;
            System.arraycopy(udp, off, p, 20, n);
            out.add(p);
            off += n;
        }
        return out;
    }

    private Notification buildNotification() {
        NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
        Notification.Builder b;
        if (Build.VERSION.SDK_INT >= 26) {
            nm.createNotificationChannel(new NotificationChannel("boost", "تسريع الشبكة", NotificationManager.IMPORTANCE_LOW));
            b = new Notification.Builder(this, "boost");
        } else {
            b = new Notification.Builder(this);
        }
        PendingIntent pi = PendingIntent.getActivity(this, 0, new Intent(this, MainActivity.class), PendingIntent.FLAG_IMMUTABLE);
        return b.setContentTitle("تسريع الشبكة شغّال").setContentText("DNS سريع مع كاش")
                .setSmallIcon(android.R.drawable.ic_dialog_info).setContentIntent(pi).setOngoing(true).build();
    }

    private void shutdown() {
        running = false;
        handler.removeCallbacks(netChanged);
        try { if (netCb != null && cm != null) cm.unregisterNetworkCallback(netCb); } catch (Exception ignored) { }
        netCb = null;
        if (bench != null) bench.interrupt();
        if (pool != null) pool.shutdownNow();
        if (engine != null) engine.stop();
        try { if (tun != null) tun.close(); } catch (Exception ignored) { }
        tun = null;
        stopForeground(true);
        stopSelf();
    }

    @Override public void onRevoke() { shutdown(); super.onRevoke(); }
    @Override public void onDestroy() { running = false; super.onDestroy(); }
}
