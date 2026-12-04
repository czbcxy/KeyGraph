package com.keygraph.vault;

import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.DialogInterface;
import android.hardware.biometrics.BiometricManager;
import android.hardware.biometrics.BiometricPrompt;
import android.net.nsd.NsdManager;
import android.net.nsd.NsdServiceInfo;
import android.net.wifi.WifiManager;
import android.os.Build;
import android.os.Bundle;
import android.os.CancellationSignal;
import android.webkit.JavascriptInterface;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import java.net.InetAddress;

public class MainActivity extends Activity {
    private WebView webView;
    private LocalVaultServer server;
    private NsdManager nsdManager;
    private NsdManager.RegistrationListener regListener;
    private NsdManager.DiscoveryListener discListener;
    private WifiManager.MulticastLock multicastLock;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        server = new LocalVaultServer(this);
        try {
            server.start();
        } catch (Exception ignored) {}

        registerAndDiscoverNearby();

        webView = new WebView(this);
        WebSettings ws = webView.getSettings();
        ws.setJavaScriptEnabled(true);
        ws.setDomStorageEnabled(true);
        webView.setWebViewClient(new WebViewClient());
        webView.addJavascriptInterface(new AndroidBridge(this, server, webView), "KeyGraphNearby");
        setContentView(webView);
        webView.loadUrl("http://127.0.0.1:" + LocalVaultServer.PORT + "/");
    }

    private void registerAndDiscoverNearby() {
        try {
            WifiManager wm = (WifiManager) getApplicationContext().getSystemService(Context.WIFI_SERVICE);
            if (wm != null) {
                multicastLock = wm.createMulticastLock("keygraph_mdns");
                multicastLock.setReferenceCounted(true);
                multicastLock.acquire();
            }
        } catch (Exception ignored) {}
        try {
            nsdManager = (NsdManager) getSystemService(Context.NSD_SERVICE);
            if (nsdManager == null) return;
            NsdServiceInfo info = new NsdServiceInfo();
            info.setServiceName("KeyGraph-" + Build.MODEL);
            info.setServiceType("_keygraph._tcp.");
            info.setPort(LocalVaultServer.PORT);
            info.setAttribute("platform", "Android");
            info.setAttribute("id", server.getDeviceId());
            regListener = new QuietNsdListener();
            nsdManager.registerService(info, NsdManager.PROTOCOL_DNS_SD, regListener);

            discListener = new MacDiscoveryListener(nsdManager, server);
            nsdManager.discoverServices("_keygraph._tcp.", NsdManager.PROTOCOL_DNS_SD, discListener);
        } catch (Exception ignored) {}
    }

    @Override
    protected void onDestroy() {
        super.onDestroy();
        try {
            if (nsdManager != null && regListener != null) nsdManager.unregisterService(regListener);
            if (nsdManager != null && discListener != null) nsdManager.stopServiceDiscovery(discListener);
            if (multicastLock != null && multicastLock.isHeld()) multicastLock.release();
        } catch (Exception ignored) {}
        if (server != null) server.stop();
    }

    private static class QuietNsdListener implements NsdManager.RegistrationListener {
        @Override public void onServiceRegistered(NsdServiceInfo nsdServiceInfo) {}
        @Override public void onRegistrationFailed(NsdServiceInfo serviceInfo, int errorCode) {}
        @Override public void onServiceUnregistered(NsdServiceInfo arg0) {}
        @Override public void onUnregistrationFailed(NsdServiceInfo serviceInfo, int errorCode) {}
    }

    private static class MacDiscoveryListener implements NsdManager.DiscoveryListener {
        private final NsdManager nsd;
        private final LocalVaultServer srv;
        private final java.util.Queue<NsdServiceInfo> queue = new java.util.LinkedList<>();
        private boolean resolving = false;
        MacDiscoveryListener(NsdManager nsd, LocalVaultServer srv) {
            this.nsd = nsd;
            this.srv = srv;
        }
        private synchronized void enqueue(NsdServiceInfo svc) {
            queue.add(svc);
            if (!resolving) next();
        }
        private synchronized void next() {
            NsdServiceInfo svc = queue.poll();
            if (svc == null) { resolving = false; return; }
            resolving = true;
            try {
                nsd.resolveService(svc, new MacResolveListener(srv, this));
            } catch (Exception e) {
                next();
            }
        }
        synchronized void onResolveDone() { next(); }
        @Override public void onDiscoveryStarted(String regType) {}
        @Override public void onServiceFound(NsdServiceInfo service) {
            if (service.getServiceName() != null && service.getServiceName().contains(Build.MODEL)) return;
            enqueue(service);
        }
        @Override public void onServiceLost(NsdServiceInfo service) {}
        @Override public void onDiscoveryStopped(String serviceType) {}
        @Override public void onStartDiscoveryFailed(String serviceType, int errorCode) {}
        @Override public void onStopDiscoveryFailed(String serviceType, int errorCode) {}
    }

    private static class MacResolveListener implements NsdManager.ResolveListener {
        private final LocalVaultServer srv;
        private final MacDiscoveryListener parent;
        MacResolveListener(LocalVaultServer srv, MacDiscoveryListener parent) {
            this.srv = srv;
            this.parent = parent;
        }
        @Override public void onResolveFailed(NsdServiceInfo serviceInfo, int errorCode) {
            parent.onResolveDone();
        }
        @Override public void onServiceResolved(NsdServiceInfo info) {
            InetAddress host = info.getHost();
            if (host != null && info.getPort() > 0 && host instanceof java.net.Inet4Address) {
                srv.addDiscoveredMac(info.getServiceName(), host.getHostAddress(), info.getPort());
            }
            parent.onResolveDone();
        }
    }

    private static class CancelClickListener implements DialogInterface.OnClickListener {
        @Override public void onClick(DialogInterface dialog, int which) {}
    }

    private static class BioNotifyTask implements Runnable {
        private final WebView webView;
        private final String fn;
        private final boolean ok;
        BioNotifyTask(WebView webView, String fn, boolean ok) {
            this.webView = webView;
            this.fn = fn;
            this.ok = ok;
        }
        @Override public void run() {
            if (webView != null) {
                webView.evaluateJavascript("window." + fn + " && window." + fn + "(" + ok + ")", null);
            }
        }
    }

    private static class BioAuthCallback extends BiometricPrompt.AuthenticationCallback {
        private final Activity activity;
        private final WebView webView;
        private final String fn;
        BioAuthCallback(Activity activity, WebView webView, String fn) {
            this.activity = activity;
            this.webView = webView;
            this.fn = fn;
        }
        @Override public void onAuthenticationSucceeded(BiometricPrompt.AuthenticationResult result) {
            activity.runOnUiThread(new BioNotifyTask(webView, fn, true));
        }
        @Override public void onAuthenticationError(int errorCode, CharSequence errString) {
            activity.runOnUiThread(new BioNotifyTask(webView, fn, false));
        }
        @Override public void onAuthenticationFailed() {
            // 让用户继续重试或取消，不立即关闭
        }
    }

    private static class BioPromptTask implements Runnable {
        private final Activity activity;
        private final WebView webView;
        private final boolean deviceCredential;
        BioPromptTask(Activity activity, WebView webView, boolean deviceCredential) {
            this.activity = activity;
            this.webView = webView;
            this.deviceCredential = deviceCredential;
        }
        @Override public void run() {
            String fn = deviceCredential ? "onDeviceAuthResult" : "onAndroidBioResult";
            if (Build.VERSION.SDK_INT < 28) {
                webView.evaluateJavascript("window." + fn + " && window." + fn + "(" + deviceCredential + ")", null);
                return;
            }
            try {
                BiometricPrompt.Builder b = new BiometricPrompt.Builder(activity)
                        .setTitle("验证身份进入 KeyGraph")
                        .setSubtitle(deviceCredential ? "请验证手机指纹、人脸或锁屏密码" : "请验证您的指纹以解锁本地密码本");
                if (deviceCredential && Build.VERSION.SDK_INT >= 30) {
                    b.setAllowedAuthenticators(
                            BiometricManager.Authenticators.BIOMETRIC_STRONG
                                    | BiometricManager.Authenticators.BIOMETRIC_WEAK
                                    | BiometricManager.Authenticators.DEVICE_CREDENTIAL);
                } else if (deviceCredential && Build.VERSION.SDK_INT >= 29) {
                    b.setDeviceCredentialAllowed(true);
                } else {
                    b.setNegativeButton("取消", activity.getMainExecutor(), new CancelClickListener());
                }
                b.build().authenticate(new CancellationSignal(), activity.getMainExecutor(), new BioAuthCallback(activity, webView, fn));
            } catch (Exception e) {
                webView.evaluateJavascript("window." + fn + " && window." + fn + "(false)", null);
            }
        }
    }

    public static class AndroidBridge {
        private final Activity activity;
        private final Context ctx;
        private final LocalVaultServer server;
        private final WebView webView;
        AndroidBridge(Activity activity, LocalVaultServer server, WebView webView) {
            this.activity = activity;
            this.ctx = activity.getApplicationContext();
            this.server = server;
            this.webView = webView;
        }

        @JavascriptInterface
        public void setPairCode(String code) {
            if (server != null) server.setPairCode(code);
        }

        @JavascriptInterface
        public void copy(String text) {
            ClipboardManager cm = (ClipboardManager) ctx.getSystemService(Context.CLIPBOARD_SERVICE);
            if (cm != null) {
                cm.setPrimaryClip(ClipData.newPlainText("KeyGraph", text));
            }
        }

        @JavascriptInterface
        public boolean isBiometricSupported() {
            if (Build.VERSION.SDK_INT < 29) {
                return Build.VERSION.SDK_INT >= 28;
            }
            try {
                BiometricManager bm = (BiometricManager) ctx.getSystemService(Context.BIOMETRIC_SERVICE);
                if (bm == null) return false;
                if (Build.VERSION.SDK_INT >= 30) {
                    return bm.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_WEAK | BiometricManager.Authenticators.BIOMETRIC_STRONG) == BiometricManager.BIOMETRIC_SUCCESS;
                }
                return bm.canAuthenticate() == BiometricManager.BIOMETRIC_SUCCESS;
            } catch (Exception e) {
                return false;
            }
        }

        @JavascriptInterface
        public void promptBiometric() {
            if (activity != null && webView != null) {
                activity.runOnUiThread(new BioPromptTask(activity, webView, false));
            }
        }

        @JavascriptInterface
        public void promptDeviceAuth() {
            if (activity != null && webView != null) {
                activity.runOnUiThread(new BioPromptTask(activity, webView, true));
            }
        }
    }
}
