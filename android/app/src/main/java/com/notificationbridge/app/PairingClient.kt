package com.notificationbridge.app

import android.content.Context
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

// Runs a protocol v2 pairing (PairingExchange) against the PC described by a scanned QR code.
// Every connection is TLS-pinned to the QR code's certificate fingerprint: a server presenting any
// other certificate fails the TLS handshake before the pairing request (or anything else) is sent.
// Addresses are tried in order (an optional address typed by the user first, then the QR's).
object PairingClient {

    private const val TAG = "NotificationBridge"
    private const val CONNECT_TIMEOUT_SECONDS = 5L
    private const val EXCHANGE_TIMEOUT_SECONDS = 40L

    sealed class Result {
        data class Success(val pc: TrustedPc) : Result()
        data class Failure(val reason: String) : Result()
    }

    fun pair(context: Context, qr: PairingQr, hostOverride: String?, deviceName: String, onResult: (Result) -> Unit) {
        val appContext = context.applicationContext
        val hosts = (listOfNotNull(hostOverride?.trim()?.takeIf { it.isNotEmpty() }) + qr.hosts).distinct()
        val (socketFactory, trustManager) = TlsTrust.pinnedSocketFactory(qr.fingerprintHex)
        val client = OkHttpClient.Builder()
            .sslSocketFactory(socketFactory, trustManager)
            // Identity is the pinned fingerprint; the self-signed certificate has no SAN for LAN IPs.
            .hostnameVerifier { _, _ -> true }
            .connectTimeout(CONNECT_TIMEOUT_SECONDS, TimeUnit.SECONDS)
            .build()
        Attempt(appContext, client, qr, hosts, TrustedPcStore.deviceId(appContext), deviceName, onResult).next()
    }

    private class Attempt(
        private val context: Context,
        private val client: OkHttpClient,
        private val qr: PairingQr,
        private val hosts: List<String>,
        private val deviceId: String,
        private val deviceName: String,
        private val onResult: (Result) -> Unit,
    ) {
        private val finished = AtomicBoolean(false)
        private var index = 0
        private var sawPinMismatch = false

        fun next() {
            if (index >= hosts.size) {
                finish(Result.Failure(
                    if (sawPinMismatch) "a device answered but its certificate does not match the QR code; nothing was sent"
                    else "could not reach the PC at ${hosts.joinToString()}:${qr.port}"))
                return
            }
            val host = hosts[index++]
            val exchange = PairingExchange(qr, deviceId, deviceName)
            val opened = AtomicBoolean(false)
            val request = Request.Builder().url("wss://$host:${qr.port}/ws/").build()
            client.newWebSocket(request, object : WebSocketListener() {
                private val timeout = Thread {
                    try {
                        Thread.sleep(TimeUnit.SECONDS.toMillis(EXCHANGE_TIMEOUT_SECONDS))
                    } catch (e: InterruptedException) {
                        return@Thread
                    }
                    handle(listOfNotNull(exchange.onConnectionLost("timed out")))
                }

                private lateinit var socket: WebSocket

                override fun onOpen(webSocket: WebSocket, response: Response) {
                    socket = webSocket
                    opened.set(true)
                    timeout.isDaemon = true
                    timeout.start()
                    // The TLS handshake succeeded, so the server holds the QR's certificate.
                    handle(listOf(exchange.start()))
                }

                override fun onMessage(webSocket: WebSocket, text: String) {
                    // Never log messages here: PAIR_RESPONSE carries the new secret.
                    handle(exchange.onMessage(text))
                }

                override fun onClosing(webSocket: WebSocket, code: Int, reason: String) {
                    webSocket.close(1000, null)
                    handle(listOfNotNull(exchange.onConnectionLost("the PC closed the connection")))
                }

                override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) {
                    if (!opened.get()) {
                        // Never connected (or wrong certificate): nothing was sent; try the next address.
                        if (TransportLifecycle.isPinMismatch(t)) sawPinMismatch = true
                        BridgeLogger.w(TAG, "Pairing: ${hosts[index - 1]} unusable: ${t.javaClass.simpleName}")
                        if (!finished.get()) next()
                        return
                    }
                    handle(listOfNotNull(exchange.onConnectionLost("connection failed")))
                }

                // OkHttp's reader thread and the timeout thread both drive the exchange: serialize.
                @Synchronized
                private fun handle(steps: List<PairingExchange.Step>) {
                    if (finished.get()) return
                    for (step in steps) {
                        when (step) {
                            is PairingExchange.Step.Send -> socket.send(step.json)
                            is PairingExchange.Step.SavePending ->
                                // Durable before PAIR_CONFIRM goes out; if it can't be saved, don't confirm.
                                if (!TrustedPcStore.savePending(context, step.pc)) {
                                    end(Result.Failure("could not save the pairing on this phone"))
                                    return
                                }
                            is PairingExchange.Step.PromotePending ->
                                if (!TrustedPcStore.promotePending(context)) {
                                    end(Result.Failure("could not save the pairing on this phone"))
                                    return
                                }
                            is PairingExchange.Step.Succeeded ->
                                end(TrustedPcStore.load(context)?.let { Result.Success(it) }
                                    ?: Result.Failure("could not read back the saved pairing"))
                            is PairingExchange.Step.Fail -> {
                                if (step.discardPending) TrustedPcStore.discardPending(context)
                                end(Result.Failure(step.reason))
                            }
                        }
                    }
                }

                private fun end(result: Result) {
                    timeout.interrupt()
                    if (::socket.isInitialized) socket.close(1000, "pairing finished")
                    finish(result)
                }
            })
        }

        private fun finish(result: Result) {
            if (finished.compareAndSet(false, true)) onResult(result)
        }
    }
}
