package net.flowmax.boost;

import android.Manifest;
import android.app.Activity;
import android.content.Intent;
import android.content.SharedPreferences;
import android.graphics.Color;
import android.graphics.Typeface;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.Gravity;
import android.view.View;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import java.util.List;

public class MainActivity extends Activity {
    private static final int REQ_VPN = 1;
    private final Handler ui = new Handler(Looper.getMainLooper());
    private Button toggle, test;
    private TextView status, stats, speed;
    private final Runnable tick = new Runnable() {
        @Override public void run() { refresh(); ui.postDelayed(this, 1000); }
    };

    @Override protected void onCreate(Bundle b) {
        super.onCreate(b);
        getWindow().getDecorView().setLayoutDirection(View.LAYOUT_DIRECTION_RTL);
        getWindow().setStatusBarColor(Color.parseColor("#0d1117"));
        ScrollView sv = new ScrollView(this);
        sv.setBackgroundColor(Color.parseColor("#0d1117"));
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(dp(20), dp(36), dp(20), dp(24));
        sv.addView(root);

        TextView title = text("تسريع الشبكة", 26, "#ffffff", true);
        root.addView(title);
        root.addView(text("DNS أسرع وكاش. خدمات قوقل وPlay Store وYouTube ما بتتأثر. باقي النت ما بيمر علينا.", 14, "#8b949e", false));

        status = text("", 20, "#ffffff", true);
        status.setPadding(0, dp(28), 0, dp(12));
        root.addView(status);

        toggle = new Button(this);
        toggle.setTextSize(18);
        toggle.setOnClickListener(v -> onToggle());
        root.addView(toggle, new LinearLayout.LayoutParams(-1, dp(56)));

        stats = text("", 15, "#c9d1d9", false);
        stats.setPadding(0, dp(24), 0, 0);
        root.addView(stats);

        final SharedPreferences sp = getSharedPreferences("boost", MODE_PRIVATE);
        CheckBox block = new CheckBox(this);
        block.setText("حجب الإعلانات والمتتبعات (ما بيمس قوقل)");
        block.setTextColor(Color.parseColor("#c9d1d9"));
        block.setChecked(sp.getBoolean("block", true));
        block.setOnCheckedChangeListener((v, on) -> { sp.edit().putBoolean("block", on).apply(); DnsEngine.blockEnabled = on; });
        root.addView(block);

        test = new Button(this);
        test.setText("قياس سرعة السيرفرات");
        test.setOnClickListener(v -> runTest());
        LinearLayout.LayoutParams tl = new LinearLayout.LayoutParams(-1, dp(48));
        tl.topMargin = dp(20);
        root.addView(test, tl);

        speed = text("", 14, "#c9d1d9", false);
        speed.setPadding(0, dp(12), 0, 0);
        root.addView(speed);

        root.addView(text("ملاحظة: لو شغّال عندك «DNS الخاص» في إعدادات الشبكة، اجعله «تلقائي» أو «معطّل» عشان التسريع يشتغل. التطبيق بيحسّن فتح المواقع والتطبيقات، لكنه ما بيزيد سرعة التنزيل نفسها.", 12, "#6e7681", false));
        setContentView(sv);

        if (Build.VERSION.SDK_INT >= 33) requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, 2);
    }

    private TextView text(String s, int sp, String color, boolean bold) {
        TextView t = new TextView(this);
        t.setText(s); t.setTextSize(sp); t.setTextColor(Color.parseColor(color));
        if (bold) t.setTypeface(Typeface.DEFAULT_BOLD);
        t.setGravity(Gravity.START);
        return t;
    }

    private int dp(int v) { return Math.round(v * getResources().getDisplayMetrics().density); }

    private void onToggle() {
        if (BoosterVpnService.running) {
            startService(new Intent(this, BoosterVpnService.class).setAction(BoosterVpnService.ACTION_STOP));
        } else {
            Intent prep = VpnService.prepare(this);
            if (prep != null) startActivityForResult(prep, REQ_VPN); else startVpn();
        }
    }

    @Override protected void onActivityResult(int req, int res, Intent d) {
        if (req == REQ_VPN && res == RESULT_OK) startVpn();
    }

    private void startVpn() {
        Intent i = new Intent(this, BoosterVpnService.class);
        if (Build.VERSION.SDK_INT >= 26) startForegroundService(i); else startService(i);
    }

    private void runTest() {
        test.setEnabled(false);
        speed.setText("جاري القياس…");
        new Thread(() -> {
            DnsEngine eng = DnsEngine.get(this);
            boolean temp = eng.ensureStarted();
            final List<String> r = eng.benchmark();
            if (temp) eng.stop();
            ui.post(() -> {
                StringBuilder sb = new StringBuilder("الأسرع أولاً:\n");
                for (String s : r) sb.append(s).append('\n');
                speed.setText(sb.toString());
                test.setEnabled(true);
            });
        }).start();
    }

    private void refresh() {
        boolean on = BoosterVpnService.running;
        status.setText(on ? "● شغّال" : "○ متوقف");
        status.setTextColor(Color.parseColor(on ? "#3fb950" : "#8b949e"));
        toggle.setText(on ? "إيقاف" : "تشغيل");
        long h = DnsEngine.hits.get(), m = DnsEngine.misses.get();
        String best = DnsEngine.bestMs >= 0 ? DnsEngine.bestServer + " (" + DnsEngine.bestMs + " ms)" : "لسه ما اتقاس";
        stats.setText("أسرع سيرفر: " + best + "\n"
                + "من الكاش (أسرع): " + h + "\n"
                + "من السيرفر: " + m + "\n"
                + "إعلانات اتحجبت: " + DnsEngine.blockedCount.get() + "\n"
                + "طلبات فشلت: " + DnsEngine.failures.get());
    }

    @Override protected void onResume() { super.onResume(); ui.post(tick); }
    @Override protected void onPause() { super.onPause(); ui.removeCallbacks(tick); }
}
