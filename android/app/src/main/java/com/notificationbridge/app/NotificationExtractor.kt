package com.notificationbridge.app

import android.app.Notification
import android.os.Build
import android.os.Bundle
import androidx.annotation.RequiresApi
import androidx.annotation.VisibleForTesting
import androidx.core.app.NotificationCompat

// App-agnostic: reads only generic Notification/extras fields, per ADR-003.
object NotificationExtractor {

    fun extract(
        key: String,
        packageName: String,
        appName: String,
        postTimeMillis: Long,
        notification: Notification,
    ): NormalizedNotification {
        val extras = notification.extras

        val expandedLines = mutableListOf<String>()
        extras.getCharSequenceArray(Notification.EXTRA_TEXT_LINES)?.forEach {
            expandedLines.add(it.toString())
        }
        expandedLines.addAll(extractMessagingLines(notification))

        return NormalizedNotification(
            key = key,
            packageName = packageName,
            appName = appName,
            title = extras.getCharSequence(Notification.EXTRA_TITLE)?.toString(),
            body = extras.getCharSequence(Notification.EXTRA_TEXT)?.toString(),
            bigText = extras.getCharSequence(Notification.EXTRA_BIG_TEXT)?.toString(),
            expandedLines = expandedLines,
            summary = extras.getCharSequence(Notification.EXTRA_SUMMARY_TEXT)?.toString(),
            subText = extras.getCharSequence(Notification.EXTRA_SUB_TEXT)?.toString(),
            timestamp = postTimeMillis,
            category = notification.category,
            hasIcon = notification.smallIcon != null,
            isOngoing = (notification.flags and Notification.FLAG_ONGOING_EVENT) != 0,
        )
    }

    // "Sender: text" lines from a MessagingStyle notification. The message data comes from another
    // app; if it is malformed, the conversation lines are skipped but the notification itself is
    // still forwarded.
    private fun extractMessagingLines(notification: Notification): List<String> = try {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            platformMessagingLines(notification.extras)
        } else {
            compatMessagingLines(notification)
        }
    } catch (e: RuntimeException) {
        emptyList()
    }

    // API 30+: Notification.MessagingStyle.Message.getMessagesFromBundleArray (added in API 30).
    @RequiresApi(Build.VERSION_CODES.R)
    @Suppress("DEPRECATION")
    private fun platformMessagingLines(extras: Bundle): List<String> {
        val bundleArray = extras.getParcelableArray(Notification.EXTRA_MESSAGES) ?: return emptyList()
        val messages = Notification.MessagingStyle.Message.getMessagesFromBundleArray(bundleArray)
        return messages.map { message -> line(message.senderPerson?.name, message.text) }
    }

    // API 29 (minSdk): the platform method above doesn't exist yet. AndroidX's NotificationCompat
    // reads the same EXTRA_MESSAGES data on every API level (null if the notification has none).
    @VisibleForTesting
    internal fun compatMessagingLines(notification: Notification): List<String> {
        val style = NotificationCompat.MessagingStyle.extractMessagingStyleFromNotification(notification)
            ?: return emptyList()
        return style.messages.map { message -> line(message.person?.name, message.text) }
    }

    // Same format on both paths (a message without text keeps the existing "null" rendering).
    private fun line(sender: CharSequence?, text: CharSequence?): String =
        if (sender != null) "$sender: $text" else text.toString()
}
