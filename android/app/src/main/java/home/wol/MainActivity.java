package home.wol;

import android.app.*;
import android.os.Bundle;
import android.webkit.*;
import android.widget.EditText;

public class MainActivity extends Activity {
    private WebView web;

    @Override protected void onCreate(Bundle b) {
        super.onCreate(b);
        web = new WebView(this);
        web.getSettings().setJavaScriptEnabled(true);
        web.getSettings().setDomStorageEnabled(true);
        web.setWebChromeClient(new WebChromeClient());
        web.setWebViewClient(new WebViewClient() {
            @Override public void onReceivedError(WebView v, WebResourceRequest r, WebResourceError e) {
                if (r.isForMainFrame()) askAddress("连接失败，请检查地址或 VPN");
            }
        });
        setContentView(web);
        String url = getPreferences(MODE_PRIVATE).getString("url", "");
        if (url.isEmpty()) askAddress("连接你的群晖"); else web.loadUrl(url);
    }

    private void askAddress(String title) {
        EditText in = new EditText(this);
        in.setHint("http://192.168.1.10:8090");
        in.setText(getPreferences(MODE_PRIVATE).getString("url", ""));
        new AlertDialog.Builder(this).setTitle(title).setView(in)
            .setPositiveButton("连接", (d, w) -> {
                String u = in.getText().toString().trim();
                if (!u.startsWith("http")) u = "http://" + u;
                getPreferences(MODE_PRIVATE).edit().putString("url", u).apply();
                web.loadUrl(u);
            }).setNegativeButton("取消", null).show();
    }

    @Override public void onBackPressed() {
        new AlertDialog.Builder(this).setTitle("唤醒中心")
            .setPositiveButton("退出", (d, w) -> finish())
            .setNeutralButton("修改地址", (d, w) -> askAddress("修改群晖地址")).show();
    }
}
