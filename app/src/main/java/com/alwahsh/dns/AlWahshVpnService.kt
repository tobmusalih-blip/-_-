package com.alwahsh.dns

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

class AlWahshVpnService : VpnService() {

    companion object {
        const val ACTION_START = "com.alwahsh.dns.START"
        const val ACTION_SWITCH = "com.alwahsh.dns.SWITCH"
        const val ACTION_STOP = "com.alwahsh.dns.STOP"
        const val EXTRA_PRIMARY_DNS = "primary_dns"
        const val EXTRA_SECONDARY_DNS = "secondary_dns"
        const val EXTRA_SERVER_NAME = "server_name"
        const val CHANNEL_ID = "al_wahsh_dns_channel"
        const val NOTIF_ID = 1001

        @Volatile
        var isRunning: Boolean = false
            private set

        @Volatile
        var currentDnsIp: String = "1.1.1.1"
            private set
    }

    private var vpnInterface: ParcelFileDescriptor? = null
    private val runningFlag = AtomicBoolean(false)
    private val activeDnsRef = AtomicReference("1.1.1.1")
    private var workerThread: Thread? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopVpnEngine()
                stopSelf()
                return START_NOT_STICKY
            }
            ACTION_SWITCH -> {
                val primary = intent.getStringExtra(EXTRA_PRIMARY_DNS)?.trim().orEmpty()
                val name = intent.getStringExtra(EXTRA_SERVER_NAME)?.trim().orEmpty()
                if (primary.isNotEmpty()) {
                    activeDnsRef.set(primary)
                    currentDnsIp = primary
                    if (runningFlag.get()) {
                        updateNotification("DNS نشط: $name ($primary)")
                    }
                }
                return START_STICKY
            }
            ACTION_START, null -> {
                val primary = intent?.getStringExtra(EXTRA_PRIMARY_DNS)?.trim().takeUnless { it.isNullOrEmpty() } ?: "1.1.1.1"
                val name = intent?.getStringExtra(EXTRA_SERVER_NAME)?.trim().takeUnless { it.isNullOrEmpty() } ?: "Al-Wahsh DNS"
                activeDnsRef.set(primary)
                currentDnsIp = primary
                startForegroundWithStatus("متصل — $name ($primary)")
                if (!runningFlag.get()) {
                    startVpnEngine(primary)
                }
                return START_STICKY
            }
        }
        return START_STICKY
    }

    private fun startVpnEngine(dnsIp: String) {
        stopVpnEngine()
        val builder = Builder()
            .setSession("الوحش DNS")
            .addAddress("10.215.0.2", 32)
            .addDnsServer(dnsIp)
            .addRoute(dnsIp, 32)
            .setMtu(1400)

        val pfd = builder.establish() ?: return
        vpnInterface = pfd
        runningFlag.set(true)
        isRunning = true

        workerThread = Thread({
            val input = FileInputStream(pfd.fileDescriptor)
            val output = FileOutputStream(pfd.fileDescriptor)
            val buffer = ByteArray(32767)

            while (runningFlag.get()) {
                try {
                    val length = input.read(buffer)
                    if (length <= 0) continue

                    val packet = buffer.copyOf(length)
                    val version = (packet[0].toInt() ushr 4) and 0x0F
                    if (version != 4) continue

                    val ihl = (packet[0].toInt() and 0x0F) * 4
                    val protocol = packet[9].toInt() and 0xFF
                    if (protocol != 17 || length < ihl + 8) continue // UDP only

                    val srcPort = ((packet[ihl].toInt() and 0xFF) shl 8) or (packet[ihl + 1].toInt() and 0xFF)
                    val dstPort = ((packet[ihl + 2].toInt() and 0xFF) shl 8) or (packet[ihl + 3].toInt() and 0xFF)
                    if (dstPort != 53) continue

                    val udpPayloadOffset = ihl + 8
                    val dnsQueryLen = length - udpPayloadOffset
                    if (dnsQueryLen <= 0) continue

                    val dnsQuery = packet.copyOfRange(udpPayloadOffset, length)
                    val targetIp = activeDnsRef.get()
                    val responsePayload = forwardDnsQuery(dnsQuery, targetIp) ?: continue

                    val replyPacket = buildIpv4UdpResponse(packet, ihl, srcPort, dstPort, responsePayload)
                    output.write(replyPacket)
                } catch (_: Exception) {
                    if (!runningFlag.get()) break
                }
            }
        }, "AlWahsh-DNS-Router").apply {
            isDaemon = true
            start()
        }
    }

    private fun forwardDnsQuery(query: ByteArray, dnsServerIp: String): ByteArray? {
        var socket: DatagramSocket? = null
        return try {
            socket = DatagramSocket()
            protect(socket)
            socket.soTimeout = 1800
            val address = InetAddress.getByName(dnsServerIp)
            val sendPacket = DatagramPacket(query, query.size, address, 53)
            socket.send(sendPacket)

            val recvBuf = ByteArray(4096)
            val recvPacket = DatagramPacket(recvBuf, recvBuf.size)
            socket.receive(recvPacket)
            recvPacket.data.copyOfRange(0, recvPacket.length)
        } catch (_: Exception) {
            null
        } finally {
            socket?.close()
        }
    }

    private fun buildIpv4UdpResponse(
        origPacket: ByteArray,
        ihl: Int,
        origSrcPort: Int,
        origDstPort: Int,
        payload: ByteArray
    ): ByteArray {
        val udpLen = 8 + payload.size
        val totalLen = ihl + udpLen
        val out = ByteArray(totalLen)

        System.arraycopy(origPacket, 0, out, 0, ihl)
        out[0] = ((4 shl 4) or (ihl / 4)).toByte()
        out[2] = ((totalLen ushr 8) and 0xFF).toByte()
        out[3] = (totalLen and 0xFF).toByte()
        out[8] = 64.toByte()
        out[9] = 17.toByte()

        // Swap source and destination IPv4 addresses (offsets 12..15 and 16..19)
        for (i in 0..3) {
            out[12 + i] = origPacket[16 + i]
            out[16 + i] = origPacket[12 + i]
        }

        // Zero IP header checksum before recalculating
        out[10] = 0
        out[11] = 0
        val ipChecksum = computeChecksum(out, 0, ihl)
        out[10] = ((ipChecksum ushr 8) and 0xFF).toByte()
        out[11] = (ipChecksum and 0xFF).toByte()

        // UDP header: srcPort = origDstPort (53), dstPort = origSrcPort
        out[ihl] = ((origDstPort ushr 8) and 0xFF).toByte()
        out[ihl + 1] = (origDstPort and 0xFF).toByte()
        out[ihl + 2] = ((origSrcPort ushr 8) and 0xFF).toByte()
        out[ihl + 3] = (origSrcPort and 0xFF).toByte()
        out[ihl + 4] = ((udpLen ushr 8) and 0xFF).toByte()
        out[ihl + 5] = (udpLen and 0xFF).toByte()
        out[ihl + 6] = 0
        out[ihl + 7] = 0

        System.arraycopy(payload, 0, out, ihl + 8, payload.size)
        return out
    }

    private fun computeChecksum(buf: ByteArray, offset: Int, length: Int): Int {
        var sum = 0
        var i = offset
        val end = offset + length
        while (i < end - 1) {
            val word = ((buf[i].toInt() and 0xFF) shl 8) or (buf[i + 1].toInt() and 0xFF)
            sum += word
            if ((sum and 0xFFFF0000.toInt()) != 0) {
                sum = (sum and 0xFFFF) + (sum ushr 16)
            }
            i += 2
        }
        if (i < end) {
            sum += ((buf[i].toInt() and 0xFF) shl 8)
            if ((sum and 0xFFFF0000.toInt()) != 0) {
                sum = (sum and 0xFFFF) + (sum ushr 16)
            }
        }
        while ((sum and 0xFFFF0000.toInt()) != 0) {
            sum = (sum and 0xFFFF) + (sum ushr 16)
        }
        return sum.inv() and 0xFFFF
    }

    private fun startForegroundWithStatus(text: String) {
        val manager = getSystemService(NotificationManager::class.java)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                "محرك الوحش DNS",
                NotificationManager.IMPORTANCE_LOW
            )
            manager.createNotificationChannel(channel)
        }
        val notification = buildNotification(text)
        startForeground(NOTIF_ID, notification)
    }

    private fun updateNotification(text: String) {
        val manager = getSystemService(NotificationManager::class.java)
        manager.notify(NOTIF_ID, buildNotification(text))
    }

    private fun buildNotification(text: String): Notification {
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle("الوحش — مدير DNS")
            .setContentText(text)
            .setSmallIcon(android.R.drawable.ic_lock_idle_lock)
            .setOngoing(true)
            .build()
    }

    private fun stopVpnEngine() {
        runningFlag.set(false)
        isRunning = false
        try {
            workerThread?.interrupt()
        } catch (_: Exception) {}
        workerThread = null
        try {
            vpnInterface?.close()
        } catch (_: Exception) {}
        vpnInterface = null
    }

    override fun onDestroy() {
        stopVpnEngine()
        super.onDestroy()
    }
}
