package com.alwahsh.dns

import android.annotation.SuppressLint
import android.app.Activity
import android.content.Intent
import android.graphics.Color
import android.net.VpnService
import android.os.Bundle
import android.webkit.JavascriptInterface
import android.webkit.WebChromeClient
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity

class MainActivity : AppCompatActivity() {

    private lateinit var webView: WebView
    private var pendingPrimaryDns: String = "1.1.1.1"
    private var pendingSecondaryDns: String = "1.0.0.1"
    private var pendingServerName: String = "Cloudflare"

    private val vpnPermissionLauncher =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
            if (result.resultCode == Activity.RESULT_OK) {
                launchVpnService(pendingPrimaryDns, pendingSecondaryDns, pendingServerName)
            } else {
                notifyJsState(false, "")
            }
        }

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        webView = WebView(this).apply {
            setBackgroundColor(Color.parseColor("#080d10"))
            settings.javaScriptEnabled = true
            settings.domStorageEnabled = true
            settings.databaseEnabled = true
            settings.cacheMode = WebSettings.LOAD_DEFAULT
            settings.mixedContentMode = WebSettings.MIXED_CONTENT_ALWAYS_ALLOW
            webViewClient = object : WebViewClient() {
                override fun onPageFinished(view: WebView?, url: String?) {
                    notifyJsState(AlWahshVpnService.isRunning, AlWahshVpnService.currentDnsIp)
                }
            }
            webChromeClient = WebChromeClient()
            addJavascriptInterface(AlWahshNativeBridge(), "AlWahshNative")
            loadUrl("file:///android_asset/index.html")
        }

        setContentView(webView)
    }

    private fun requestOrStartVpn(primaryIp: String, secondaryIp: String, serverName: String) {
        pendingPrimaryDns = primaryIp
        pendingSecondaryDns = secondaryIp
        pendingServerName = serverName

        val prepareIntent = VpnService.prepare(this)
        if (prepareIntent != null) {
            vpnPermissionLauncher.launch(prepareIntent)
        } else {
            launchVpnService(primaryIp, secondaryIp, serverName)
        }
    }

    private fun launchVpnService(primaryIp: String, secondaryIp: String, serverName: String) {
        val intent = Intent(this, AlWahshVpnService::class.java).apply {
            action = AlWahshVpnService.ACTION_START
            putExtra(AlWahshVpnService.EXTRA_PRIMARY_DNS, primaryIp)
            putExtra(AlWahshVpnService.EXTRA_SECONDARY_DNS, secondaryIp)
            putExtra(AlWahshVpnService.EXTRA_SERVER_NAME, serverName)
        }
        startService(intent)
        notifyJsState(true, primaryIp)
    }

    private fun switchActiveDns(primaryIp: String, secondaryIp: String, serverName: String) {
        val intent = Intent(this, AlWahshVpnService::class.java).apply {
            action = AlWahshVpnService.ACTION_SWITCH
            putExtra(AlWahshVpnService.EXTRA_PRIMARY_DNS, primaryIp)
            putExtra(AlWahshVpnService.EXTRA_SECONDARY_DNS, secondaryIp)
            putExtra(AlWahshVpnService.EXTRA_SERVER_NAME, serverName)
        }
        startService(intent)
        notifyJsState(AlWahshVpnService.isRunning, primaryIp)
    }

    private fun stopActiveVpn() {
        val intent = Intent(this, AlWahshVpnService::class.java).apply {
            action = AlWahshVpnService.ACTION_STOP
        }
        startService(intent)
        notifyJsState(false, "")
    }

    private fun notifyJsState(isConnected: Boolean, activeIp: String) {
        runOnUiThread {
            val safeIp = activeIp.replace("'", "\\'")
            webView.evaluateJavascript(
                "if (typeof window.onNativeVpnStateChanged === 'function') { window.onNativeVpnStateChanged($isConnected, '$safeIp'); }",
                null
            )
        }
    }

    inner class AlWahshNativeBridge {
        @JavascriptInterface
        fun startVpn(primaryIp: String, secondaryIp: String, serverName: String) {
            runOnUiThread {
                requestOrStartVpn(primaryIp, secondaryIp, serverName)
            }
        }

        @JavascriptInterface
        fun switchDns(primaryIp: String, secondaryIp: String, serverName: String) {
            runOnUiThread {
                switchActiveDns(primaryIp, secondaryIp, serverName)
            }
        }

        @JavascriptInterface
        fun stopVpn() {
            runOnUiThread {
                stopActiveVpn()
            }
        }
    }
}
