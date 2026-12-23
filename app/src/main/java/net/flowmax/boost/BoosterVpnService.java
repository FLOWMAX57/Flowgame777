package net.flowmax.boost;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Intent;
import android.net.VpnService;
import android.os.Build;
import android.os.ParcelFileDescriptor;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.util.Arrays;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * VPN محلي: بس طلبات الـDNS (10.77.0.1) بتدخل التطبيق، وباقي النت بيمشي طبيعي بدون مرور علينا.
 */
public class BoosterVpnService extends VpnService {
    static final String ACTION_STOP = "net.flowmax.boost.STOP";
    private static final String VIRTUAL_DNS = "10.77.0.1";
    static volatile boolean running = false;

    private ParcelFileDescriptor tun;
    private Thread reader, bench;
    private ExecutorService pool;
    private DnsEngine engine;

    @Override public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent != null && ACTION_STOP.equals(intent.getAction())) { shutdown(); return START_NOT_STICKY; }
        if (!running) startVpn();
        return START_STICKY;
    }

    private void startVpn() {
        startForeground(1, buildNotification());
        engine = DnsEngine.get(this);
        engine.setProtector(this::protect);
        DnsEngine.blockEnabled = getSharedPreferences("boost", MODE_PRIVATE).getBoolean("block", true);
        try {
            tun = new Builder().setSession("تسريع الشبكة").addAddress("10.77.0.2", 32)
                    .addDnsServer(VIRTUAL_DNS).addRoute(VIRTUAL_DNS, 32).setMtu(1500).establish();
        } catch (Exception e) { tun = null; }
        if (tun == null) { shutdown(); return; }
        running = true;
        pool = Executors.newFixedThreadPool(6);
        reader = new Thread(this::readLoop, "dns-reader");
        reader.start();
        bench = new Thread(() -> {
            while (running) {
                engine.benchmark();
                try { Thread.sleep(10 * 60 * 1000L); } catch (InterruptedException e) { return; }
            }
        }, "dns-bench");
        bench.start();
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
                pool.execute(() -> {
                    byte[] resp = engine.resolve(payload);
                    if (resp == null) return;
                    byte[] pkt = buildPacket(dstIp, srcIp, sp0, sp1, resp);
                    try { synchronized (out) { out.write(pkt); } } catch (Exception ignored) { }
                });
            }
        } catch (Exception ignored) {
        }
        if (running) shutdown();
    }

    /** يبني حزمة IPv4/UDP رد: المصدر = سيرفر الـDNS الوهمي، الوجهة = التطبيق اللي سأل. */
    private static byte[] buildPacket(byte[] src, byte[] dst, byte dp0, byte dp1, byte[] data) {
        int total = 28 + data.length;
        byte[] p = new byte[total];
        p[0] = 0x45; p[2] = (byte) (total >> 8); p[3] = (byte) total;
        p[6] = 0x40; p[8] = 64; p[9] = 17;
        System.arraycopy(src, 0, p, 12, 4);
        System.arraycopy(dst, 0, p, 16, 4);
        int sum = 0;
        for (int i = 0; i < 20; i += 2) sum += ((p[i] & 0xff) << 8) | (p[i + 1] & 0xff);
        while ((sum >> 16) != 0) sum = (sum & 0xffff) + (sum >> 16);
        sum = ~sum & 0xffff;
        p[10] = (byte) (sum >> 8); p[11] = (byte) sum;
        p[20] = 0; p[21] = 53; p[22] = dp0; p[23] = dp1;
        int ulen = 8 + data.length;
        p[24] = (byte) (ulen >> 8); p[25] = (byte) ulen;
        System.arraycopy(data, 0, p, 28, data.length);
        return p;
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
        return b.setContentTitle("تسريع الشبكة شغّال").setContentText("DNS سريع مع كاش وحجب إعلانات")
                .setSmallIcon(android.R.drawable.ic_dialog_info).setContentIntent(pi).setOngoing(true).build();
    }

    private void shutdown() {
        running = false;
        if (bench != null) bench.interrupt();
        if (pool != null) pool.shutdownNow();
        try { if (tun != null) tun.close(); } catch (Exception ignored) { }
        tun = null;
        stopForeground(true);
        stopSelf();
    }

    @Override public void onRevoke() { shutdown(); super.onRevoke(); }
    @Override public void onDestroy() { running = false; super.onDestroy(); }
}
