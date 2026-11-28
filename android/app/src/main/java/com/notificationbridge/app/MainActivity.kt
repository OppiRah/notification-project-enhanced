package com.notificationbridge.app

import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.graphics.Color
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView

// Pairing/status screen plus the developer notification inspector.
class MainActivity : Activity() {

    private lateinit var listContainer: LinearLayout
    private lateinit var statusText: TextView
    private lateinit var pairingStatusText: TextView
    private lateinit var hostInput: EditText
    private val onNotificationsChanged = { runOnUiThread { renderNotifications() } }
    private val onTransportStateChanged = { _: TransportClient.State -> runOnUiThread { renderTransportStatus() } }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(32, 32, 32, 32)
        }

        root.addView(TextView(this).apply {
            text = "Notification Bridge"
            textSize = 20f
        })

        statusText = TextView(this).apply {
            setPadding(0, 8, 0, 8)
        }
        root.addView(statusText)

        root.addView(Button(this).apply {
            text = "Open notification access settings"
            setOnClickListener {
                startActivity(Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS))
            }
        })

        // Optional: tried before the addresses in the QR code (the certificate pin still applies).
        hostInput = EditText(this).apply { hint = "PC address (optional; the QR code includes it)" }
        root.addView(hostInput)

        root.addView(LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            addView(Button(this@MainActivity).apply {
                text = "Scan pairing QR code"
                setOnClickListener { startActivityForResult(Intent(this@MainActivity, QrScanActivity::class.java), REQUEST_SCAN) }
            })
            addView(Button(this@MainActivity).apply {
                text = "Unpair"
                setOnClickListener { onUnpairClicked() }
            })
        })

        pairingStatusText = TextView(this).apply { setPadding(0, 4, 0, 8) }
        root.addView(pairingStatusText)

        listContainer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
        }
        val scroll = ScrollView(this)
        scroll.addView(listContainer)
        root.addView(scroll)

        setContentView(root)
    }

    override fun onResume() {
        super.onResume()
        NotificationRepository.addListener(onNotificationsChanged)
        TransportClient.addStateListener(onTransportStateChanged)
        renderNotifications()
        renderTransportStatus()
    }

    override fun onPause() {
        super.onPause()
        NotificationRepository.removeListener(onNotificationsChanged)
        TransportClient.removeStateListener(onTransportStateChanged)
    }

    @Deprecated("Activity result API of android.app.Activity")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode != REQUEST_SCAN) return
        if (resultCode != RESULT_OK) {
            data?.getStringExtra(QrScanActivity.EXTRA_ERROR)?.let { pairingStatusText.text = it }
            return
        }
        when (val parsed = PairingQr.parse(data?.getStringExtra(QrScanActivity.EXTRA_QR))) {
            is PairingQr.Result.Invalid -> pairingStatusText.text = "Not a valid pairing code: ${parsed.reason}"
            is PairingQr.Result.Valid -> confirmPairing(parsed.qr)
        }
    }

    // Shows who the phone is about to pair with, before anything is sent. The fingerprint can be
    // compared with the one the PC shows next to its QR code.
    private fun confirmPairing(qr: PairingQr) {
        AlertDialog.Builder(this)
            .setTitle("Pair with ${qr.pcName}?")
            .setMessage(
                "Address: ${qr.hosts.joinToString()} (port ${qr.port})\n\n" +
                    "PC certificate fingerprint:\n${ProtocolV2.groupedFingerprint(qr.fingerprint)}\n\n" +
                    "It should match the fingerprint shown on the PC.",
            )
            .setPositiveButton("Pair") { _, _ -> startPairing(qr) }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun startPairing(qr: PairingQr) {
        pairingStatusText.text = "Pairing with ${qr.pcName}…"
        PairingClient.pair(this, qr, hostInput.text.toString(), Build.MODEL ?: "Android phone") { result ->
            runOnUiThread {
                when (result) {
                    is PairingClient.Result.Success -> {
                        pairingStatusText.text = "Paired with ${result.pc.pcName.ifBlank { result.pc.host }}"
                        TransportClient.start(applicationContext)
                    }
                    is PairingClient.Result.Failure -> pairingStatusText.text = "Pairing failed: ${result.reason}"
                }
            }
        }
    }

    private fun onUnpairClicked() {
        pairingStatusText.text = "Unpairing…"
        TransportClient.unpair(applicationContext) { outcome, error ->
            runOnUiThread { pairingStatusText.text = describe(outcome, error) }
        }
    }

    private fun describe(outcome: TransportClient.UnpairOutcome, error: String?): String = when (outcome) {
        TransportClient.UnpairOutcome.REMOVED_ON_PC -> "Unpaired: the PC removed this phone."
        TransportClient.UnpairOutcome.PC_COULD_NOT_SAVE ->
            "Unpaired on this phone, but the PC could not save the removal (${error ?: "unknown error"}). Remove this phone on the PC."
        TransportClient.UnpairOutcome.NOT_CONNECTED ->
            "Unpaired on this phone only: it was not connected, so the PC still lists it. Remove this phone on the PC."
        TransportClient.UnpairOutcome.NO_ANSWER ->
            "Unpaired on this phone only: the PC did not answer, so it may still list it. Remove this phone on the PC."
    }

    private fun renderTransportStatus() {
        statusText.text = when (TransportClient.state) {
            TransportClient.State.REPAIR_REQUIRED ->
                "Transport: pairing required (${describe(TransportClient.repairReason)}). Scan a new pairing code."
            TransportClient.State.AUTH_REJECTED ->
                "Transport: rejected by the PC; will retry in a few minutes."
            else -> "Transport: ${TransportClient.state}"
        }
    }

    private fun describe(reason: TransportLifecycle.RepairReason?): String = when (reason) {
        TransportLifecycle.RepairReason.UNKNOWN_DEVICE -> "the PC does not recognise this phone"
        TransportLifecycle.RepairReason.REVOKED -> "this phone was unpaired on the PC"
        TransportLifecycle.RepairReason.PC_IDENTITY_CHANGED -> "the PC's security certificate changed"
        TransportLifecycle.RepairReason.INVALID_STORED_CREDENTIAL -> "the saved pairing data is unreadable"
        TransportLifecycle.RepairReason.OUTDATED_PAIRING -> "this phone was paired with an older version"
        null -> "unknown reason"
    }

    private fun renderNotifications() {
        listContainer.removeAllViews()
        val snapshot = NotificationRepository.snapshot()
        if (snapshot.isEmpty()) {
            listContainer.addView(TextView(this).apply { text = "No notifications captured yet." })
            return
        }
        snapshot.forEach { notification ->
            listContainer.addView(TextView(this).apply {
                text = buildString {
                    appendLine("${notification.appName} (${notification.packageName})")
                    appendLine("title: ${notification.title}")
                    appendLine("body: ${notification.body}")
                    if (notification.expandedLines.isNotEmpty()) {
                        appendLine("expanded: ${notification.expandedLines}")
                    }
                    appendLine("category: ${notification.category}  key: ${notification.key}")
                }
                setPadding(0, 16, 0, 16)
                setTextColor(Color.BLACK)
            })
        }
    }

    companion object {
        private const val REQUEST_SCAN = 1
    }
}
