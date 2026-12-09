package com.watchproxy

import android.app.Activity
import android.content.Intent
import android.graphics.Color
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.Gravity
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView

class MainActivity : Activity() {

    private val servers = listOf(
        "dns.malw.link",
        "dns.geohide.ru",
        "dns.comss.one",
        "xbox-dns.ru"
    )

    private var serverIndex = 0
    private lateinit var statusView: TextView
    private lateinit var infoView: TextView
    private lateinit var serverBtn: Button
    private lateinit var toggleBtn: Button

    private val handler = Handler(Looper.getMainLooper())
    private val uiUpdater = object : Runnable {
        override fun run() {
            refreshUi()
            handler.postDelayed(this, 1000)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val prefs = getSharedPreferences("cfg", MODE_PRIVATE)
        serverIndex = prefs.getInt("srv", 0).coerceIn(0, servers.lastIndex)

        val scroll = ScrollView(this).apply {
            setBackgroundColor(Color.BLACK)
        }

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER_HORIZONTAL
            setPadding(36, 48, 36, 56)
        }

        val title = TextView(this).apply {
            text = "WatchProxy"
            textSize = 16f
            setTextColor(Color.WHITE)
            gravity = Gravity.CENTER
        }

        statusView = TextView(this).apply {
            textSize = 13f
            gravity = Gravity.CENTER
            setPadding(0, 8, 0, 4)
        }

        infoView = TextView(this).apply {
            textSize = 11f
            setTextColor(Color.parseColor("#AAAAAA"))
            gravity = Gravity.CENTER
            setPadding(0, 0, 0, 12)
        }

        toggleBtn = Button(this).apply {
            textSize = 13f
            setOnClickListener { onToggle() }
        }

        serverBtn = Button(this).apply {
            textSize = 11f
            setOnClickListener {
                if (!ProxyService.isRunning) {
                    serverIndex = (serverIndex + 1) % servers.size
                    prefs.edit().putInt("srv", serverIndex).apply()
                    refreshUi()
                }
            }
        }

        root.addView(title)
        root.addView(statusView)
        root.addView(infoView)
        root.addView(toggleBtn)
        root.addView(serverBtn)
        scroll.addView(root)
        setContentView(scroll)
    }

    override fun onResume() {
        super.onResume()
        refreshUi()
        handler.post(uiUpdater)
    }

    override fun onPause() {
        super.onPause()
        handler.removeCallbacks(uiUpdater)
    }

    private fun onToggle() {
        if (ProxyService.isRunning) {
            stopService(Intent(this, ProxyService::class.java))
        } else {
            val intent = Intent(this, ProxyService::class.java).apply {
                putExtra(ProxyService.EXTRA_DOH, servers[serverIndex])
            }
            startForegroundService(intent)
        }
        handler.postDelayed({ refreshUi() }, 300)
    }

    private fun refreshUi() {
        val running = ProxyService.isRunning
        statusView.text = if (running) "● Подключён" else "● Выключен"
        statusView.setTextColor(
            Color.parseColor(if (running) "#4CAF50" else "#FF5252")
        )

        infoView.text = if (running) {
            "Запр: ${ProxyService.reqCount.get()} | Ош: ${ProxyService.errCount.get()}\n${ProxyService.lastInfo}"
        } else {
            ProxyService.lastInfo
        }

        toggleBtn.text = if (running) "ВЫКЛЮЧИТЬ" else "ВКЛЮЧИТЬ"
        serverBtn.text = "DNS: ${servers[serverIndex]}"
        serverBtn.isEnabled = !running
    }
}
