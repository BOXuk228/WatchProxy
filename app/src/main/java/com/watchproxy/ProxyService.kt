package com.watchproxy

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import android.provider.Settings
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.ServerSocket
import java.net.Socket
import java.net.URL
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger

class ProxyService : Service() {

    companion object {
        const val PORT = 8888
        const val EXTRA_DOH = "DOH"
        const val CHANNEL_ID = "watchproxy_ch"

        @Volatile var isRunning = false
        @Volatile var dohHost = "dns.malw.link"
        @Volatile var lastInfo = "Готов к запуску"
        val reqCount = AtomicInteger(0)
        val errCount = AtomicInteger(0)
    }

    private var serverSocket: ServerSocket? = null
    private var executor: ExecutorService? = null

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        dohHost = intent?.getStringExtra(EXTRA_DOH) ?: dohHost
        startForegroundSafe()
        if (!isRunning) {
            startProxy()
        }
        return START_STICKY
    }

    override fun onDestroy() {
        stopProxy()
        super.onDestroy()
    }

    private fun startForegroundSafe() {
        val nm = getSystemService(NotificationManager::class.java)
        val ch = NotificationChannel(CHANNEL_ID, "WatchProxy", NotificationManager.IMPORTANCE_LOW)
        nm.createNotificationChannel(ch)

        val notif = Notification.Builder(this, CHANNEL_ID)
            .setContentTitle("WatchProxy")
            .setContentText("DoH: $dohHost")
            .setSmallIcon(android.R.drawable.ic_menu_compass)
            .setOngoing(true)
            .build()

        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(1, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(1, notif)
        }
    }

    private fun startProxy() {
        try {
            val srv = ServerSocket(PORT, 64, InetAddress.getByName("127.0.0.1"))
            serverSocket = srv

            try {
                Settings.Global.putString(contentResolver, Settings.Global.HTTP_PROXY, "127.0.0.1:$PORT")
            } catch (se: SecurityException) {
                srv.close()
                serverSocket = null
                lastInfo = "Нет прав ADB (pm grant)"
                stopSelf()
                return
            }

            reqCount.set(0)
            errCount.set(0)
            DohResolver.clear()
            isRunning = true
            lastInfo = "Порт $PORT активен"

            val pool = Executors.newCachedThreadPool()
            executor = pool

            pool.execute {
                while (isRunning) {
                    try {
                        val client = srv.accept()
                        pool.execute { handleClient(client) }
                    } catch (_: Exception) {
                        if (!isRunning) break
                    }
                }
            }
        } catch (e: Exception) {
            lastInfo = "Ошибка старта: ${e.message}"
            stopProxy()
            stopSelf()
        }
    }

    private fun stopProxy() {
        isRunning = false
        try {
            Settings.Global.putString(contentResolver, Settings.Global.HTTP_PROXY, ":0")
            Settings.Global.putString(contentResolver, Settings.Global.HTTP_PROXY, null)
        } catch (_: Exception) {
        }
        try { serverSocket?.close() } catch (_: Exception) {}
        serverSocket = null
        executor?.shutdownNow()
        executor = null
        DohResolver.clear()
        if (!lastInfo.startsWith("Нет прав")) {
            lastInfo = "Остановлен (прокси сброшен)"
        }
    }

    private fun handleClient(client: Socket) {
        var remote: Socket? = null
        try {
            client.soTimeout = 15000
            val clientIn = BufferedInputStream(client.getInputStream(), 16384)
            val clientOut = client.getOutputStream()

            val firstLine = readAsciiLine(clientIn) ?: return
            val parts = firstLine.split(" ")
            if (parts.size < 2) return

            val method = parts[0]
            val target = parts[1]

            val headers = mutableListOf<String>()
            var hostHeader: String? = null
            var contentLength = 0L

            while (true) {
                val line = readAsciiLine(clientIn) ?: break
                if (line.isEmpty()) break
                headers.add(line)
                if (line.startsWith("Host:", ignoreCase = true)) {
                    hostHeader = line.substringAfter(":").trim()
                } else if (line.startsWith("Content-Length:", ignoreCase = true)) {
                    contentLength = line.substringAfter(":").trim().toLongOrNull() ?: 0L
                }
            }

            if (method.equals("CONNECT", ignoreCase = true)) {
                val (host, port) = parseHostPort(target, 443)
                val ip = DohResolver.resolve(host, dohHost)

                remote = Socket(Proxy.NO_PROXY)
                remote.connect(InetSocketAddress(ip, port), 10000)

                clientOut.write("HTTP/1.1 200 Connection Established\r\n\r\n".toByteArray())
                clientOut.flush()

                client.soTimeout = 0
                remote.soTimeout = 0
                reqCount.incrementAndGet()

                val rIn = remote.getInputStream()
                val rOut = remote.getOutputStream()

                val t = executor?.submit { pipe(clientIn, rOut) }
                pipe(rIn, clientOut)
                try { t?.get() } catch (_: Exception) {}
            } else {
                val url = if (target.startsWith("http://", true) || target.startsWith("https://", true)) {
                    URL(target)
                } else {
                    URL("http://${hostHeader ?: return}$target")
                }
                val host = url.host
                val port = if (url.port != -1) url.port else 80
                val path = url.file.ifEmpty { "/" }
                val ip = DohResolver.resolve(host, dohHost)

                remote = Socket(Proxy.NO_PROXY)
                remote.connect(InetSocketAddress(ip, port), 10000)
                remote.soTimeout = 15000

                val rOut = remote.getOutputStream()
                val req = StringBuilder()
                req.append("$method $path HTTP/1.1\r\n")
                for (h in headers) {
                    if (h.startsWith("Proxy-Connection:", true) || h.startsWith("Connection:", true)) continue
                    req.append(h).append("\r\n")
                }
                req.append("Connection: close\r\n\r\n")
                rOut.write(req.toString().toByteArray())

                if (contentLength > 0) {
                    copyFixed(clientIn, rOut, contentLength)
                }
                rOut.flush()

                reqCount.incrementAndGet()
                pipe(remote.getInputStream(), clientOut)
            }
        } catch (e: Exception) {
            errCount.incrementAndGet()
            lastInfo = "Err: ${e.javaClass.simpleName}"
        } finally {
            try { remote?.close() } catch (_: Exception) {}
            try { client.close() } catch (_: Exception) {}
        }
    }

    private fun parseHostPort(raw: String, defaultPort: Int): Pair<String, Int> {
        if (raw.startsWith("[")) {
            val end = raw.indexOf(']')
            val h = raw.substring(1, end)
            val p = raw.substring(end + 1).removePrefix(":").toIntOrNull() ?: defaultPort
            return h to p
        }
        val idx = raw.lastIndexOf(':')
        return if (idx != -1) {
            raw.substring(0, idx) to (raw.substring(idx + 1).toIntOrNull() ?: defaultPort)
        } else {
            raw to defaultPort
        }
    }

    private fun readAsciiLine(input: InputStream): String? {
        val out = ByteArrayOutputStream()
        var gotAny = false
        while (true) {
            val b = input.read()
            if (b == -1) return if (gotAny) out.toString("ISO-8859-1") else null
            gotAny = true
            if (b == '\n'.code) break
            if (b != '\r'.code) out.write(b)
            if (out.size() > 8192) break
        }
        return out.toString("ISO-8859-1")
    }

    private fun pipe(input: InputStream, output: OutputStream) {
        val buf = ByteArray(16384)
        try {
            while (true) {
                val n = input.read(buf)
                if (n <= 0) break
                output.write(buf, 0, n)
                output.flush()
            }
        } catch (_: Exception) {
        }
    }

    private fun copyFixed(input: InputStream, output: OutputStream, total: Long) {
        val buf = ByteArray(8192)
        var left = total
        while (left > 0) {
            val n = input.read(buf, 0, minOf(buf.size.toLong(), left).toInt())
            if (n <= 0) break
            output.write(buf, 0, n)
            left -= n
        }
    }
}

object DohResolver {
    private data class Entry(val ip: ByteArray, val expiresAt: Long)
    private val cache = ConcurrentHashMap<String, Entry>()
    private val ipv4Regex = Regex("^\\d{1,3}(\\.\\d{1,3}){3}$")

    fun clear() = cache.clear()

    fun resolve(host: String, dohHost: String): InetAddress {
        if (ipv4Regex.matches(host) || host.contains(':') || host.equals(dohHost, true) || host == "localhost") {
            return InetAddress.getByName(host)
        }

        val key = "$dohHost|$host"
        val now = System.currentTimeMillis()
        cache[key]?.let {
            if (now < it.expiresAt) return InetAddress.getByAddress(host, it.ip)
        }

        return try {
            val query = buildDnsQuery(host)
            val conn = URL("https://$dohHost/dns-query").openConnection(Proxy.NO_PROXY) as HttpURLConnection
            conn.requestMethod = "POST"
            conn.connectTimeout = 5000
            conn.readTimeout = 5000
            conn.doOutput = true
            conn.setRequestProperty("Content-Type", "application/dns-message")
            conn.setRequestProperty("Accept", "application/dns-message")
            conn.outputStream.use { it.write(query) }

            val code = conn.responseCode
            if (code != 200) throw IllegalStateException("DoH HTTP $code")
            val resp = conn.inputStream.use { it.readBytes() }
            conn.disconnect()

            val parsed = parseFirstA(resp)
            if (parsed != null) {
                val (ipBytes, ttlMs) = parsed
                cache[key] = Entry(ipBytes, now + ttlMs)
                InetAddress.getByAddress(host, ipBytes)
            } else {
                InetAddress.getByName(host)
            }
        } catch (_: Exception) {
            InetAddress.getByName(host)
        }
    }

    private fun buildDnsQuery(host: String): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(byteArrayOf(0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00))
        for (label in host.trimEnd('.').split('.')) {
            if (label.isEmpty()) continue
            val b = label.toByteArray(Charsets.US_ASCII)
            out.write(b.size)
            out.write(b)
        }
        out.write(0x00)
        out.write(byteArrayOf(0x00, 0x01, 0x00, 0x01))
        return out.toByteArray()
    }

    private fun parseFirstA(buf: ByteArray): Pair<ByteArray, Long>? {
        if (buf.size < 12) return null
        val qdCount = ((buf[4].toInt() and 0xFF) shl 8) or (buf[5].toInt() and 0xFF)
        val anCount = ((buf[6].toInt() and 0xFF) shl 8) or (buf[7].toInt() and 0xFF)
        var off = 12

        repeat(qdCount) {
            off = skipName(buf, off) + 4
        }
        repeat(anCount) {
            if (off >= buf.size) return null
            off = skipName(buf, off)
            if (off + 10 > buf.size) return null
            val type = ((buf[off].toInt() and 0xFF) shl 8) or (buf[off + 1].toInt() and 0xFF)
            val ttl = ((buf[off + 4].toInt() and 0xFF) shl 24) or
                ((buf[off + 5].toInt() and 0xFF) shl 16) or
                ((buf[off + 6].toInt() and 0xFF) shl 8) or
                (buf[off + 7].toInt() and 0xFF)
            val rdLen = ((buf[off + 8].toInt() and 0xFF) shl 8) or (buf[off + 9].toInt() and 0xFF)
            off += 10
            if (off + rdLen > buf.size) return null
            if (type == 1 && rdLen == 4) {
                val ip = buf.copyOfRange(off, off + 4)
                val ttlMs = ttl.coerceIn(30, 600).toLong() * 1000L
                return ip to ttlMs
            }
            off += rdLen
        }
        return null
    }

    private fun skipName(buf: ByteArray, start: Int): Int {
        var i = start
        while (i < buf.size) {
            val len = buf[i].toInt() and 0xFF
            if (len == 0) return i + 1
            if ((len and 0xC0) == 0xC0) return i + 2
            i += 1 + len
        }
        return buf.size
    }
}
