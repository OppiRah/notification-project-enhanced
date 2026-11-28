package com.notificationbridge.app

import android.app.Notification
import android.app.Person
import android.os.Build
import android.os.Bundle
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

// MessagingStyle extraction on API 29 (minSdk), where Notification.MessagingStyle.Message.
// getMessagesFromBundleArray does not exist yet, and on API 30+, where it does.
@RunWith(RobolectricTestRunner::class)
class NotificationExtractorApiLevelTest {

    private fun context() = RuntimeEnvironment.getApplication()

    private fun conversation(): Notification {
        val alex = Person.Builder().setName("Alex").build()
        val sam = Person.Builder().setName("Sam").build()
        return Notification.Builder(context(), "channel")
            .setContentTitle("Chat")
            .setStyle(
                Notification.MessagingStyle(alex)
                    .addMessage("hey there", 1000L, alex)
                    .addMessage("hi!", 2000L, sam),
            )
            .build()
    }

    private fun extract(notification: Notification) = NotificationExtractor.extract(
        key = "k", packageName = "com.example", appName = "Example", postTimeMillis = 1L, notification = notification,
    )

    @Test
    @Config(sdk = [29])
    fun `API 29 extracts conversation lines through the compat fallback`() {
        assertEquals(29, Build.VERSION.SDK_INT)

        val notification = conversation()
        val result = extract(notification)

        assertEquals(listOf("Alex: hey there", "Sam: hi!"), result.expandedLines)
        // On API 29 the framework itself sets the title extra of a MessagingStyle notification;
        // extraction must return whatever the notification carries.
        assertEquals(notification.extras.getCharSequence(Notification.EXTRA_TITLE)?.toString(), result.title)
    }

    @Test
    @Config(sdk = [30])
    fun `API 30 keeps the platform behaviour`() {
        assertEquals(listOf("Alex: hey there", "Sam: hi!"), extract(conversation()).expandedLines)
    }

    @Test
    @Config(sdk = [34])
    fun `the compat fallback produces the same lines as the platform path`() {
        val notification = conversation()

        assertEquals(extract(notification).expandedLines, NotificationExtractor.compatMessagingLines(notification))
    }

    // Another app's malformed message data must not stop the notification being extracted.
    @Test
    @Config(sdk = [29])
    fun `API 29 tolerates malformed message data`() {
        val notification = Notification.Builder(context(), "channel").setContentTitle("Odd").build()
        notification.extras.putParcelableArray(Notification.EXTRA_MESSAGES, arrayOf(Bundle().apply { putString("unexpected", "x") }))

        val result = extract(notification)

        assertEquals("Odd", result.title)
        assertEquals(emptyList<String>(), result.expandedLines)
    }

    @Test
    @Config(sdk = [30])
    fun `API 30 tolerates malformed message data`() {
        val notification = Notification.Builder(context(), "channel").setContentTitle("Odd").build()
        notification.extras.putParcelableArray(Notification.EXTRA_MESSAGES, arrayOf(Bundle().apply { putString("unexpected", "x") }))

        assertEquals("Odd", extract(notification).title)
    }

    @Test
    @Config(sdk = [29])
    fun `API 29 handles a notification without messages`() {
        val notification = Notification.Builder(context(), "channel").setContentTitle("Plain").build()

        assertEquals(emptyList<String>(), extract(notification).expandedLines)
    }
}
