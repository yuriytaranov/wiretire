package com.wiretire.probe

import android.app.Activity
import android.content.Intent
import android.os.Bundle
import android.os.Process
import android.util.Log
import android.widget.TextView
import org.json.JSONObject
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.URI
import java.net.URL

class ProbeActivity : Activity() {
    private lateinit var tv: TextView

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        tv = TextView(this).apply {
            textSize = 14f
            setPadding(32, 64, 32, 32)
            text = "WireTire Probe (${packageName}, uid=${Process.myUid()})"
        }
        setContentView(tv)
        handleIntent(intent)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleIntent(intent)
    }

    private fun handleIntent(intent: Intent?) {
        val targetUrl = intent?.getStringExtra("url") ?: return
        val ipv6Host = intent.getStringExtra("ipv6_host")
        val tag = intent.getStringExtra("tag") ?: "probe"

        Thread {
            val out = JSONObject()
            out.put("tag", tag)
            out.put("package", packageName)
            out.put("uid", Process.myUid())
            out.put("url", targetUrl)
            try {
                val host = URI(targetUrl).host
                val addrs = InetAddress.getAllByName(host).map { it.hostAddress }
                out.put("dns_host", host)
                out.put("dns_ips", addrs.joinToString(","))

                val conn = (URL(targetUrl).openConnection() as HttpURLConnection).apply {
                    connectTimeout = 5000
                    readTimeout = 5000
                    instanceFollowRedirects = false
                }
                val code = conn.responseCode
                val stream = if (code in 200..399) conn.inputStream else conn.errorStream
                val body = stream?.let { BufferedReader(InputStreamReader(it)).readText() } ?: ""
                conn.disconnect()
                out.put("http_code", code)
                out.put("body", body.take(512))
                out.put("ok", true)
            } catch (t: Throwable) {
                out.put("ok", false)
                out.put("error", "${t.javaClass.simpleName}: ${t.message}")
            }

            if (!ipv6Host.isNullOrBlank()) {
                try {
                    val v6Conn = (URL("http://[$ipv6Host]:80/").openConnection() as HttpURLConnection).apply {
                        connectTimeout = 2500
                        readTimeout = 2500
                    }
                    out.put("ipv6_code", v6Conn.responseCode)
                    v6Conn.disconnect()
                } catch (t: Throwable) {
                    out.put("ipv6_error", "${t.javaClass.simpleName}: ${t.message}")
                }
            }

            val line = out.toString()
            Log.i("WIRETIR_PROBE_RESULT", line)
            runOnUiThread { tv.text = line }
        }.start()
    }
}
