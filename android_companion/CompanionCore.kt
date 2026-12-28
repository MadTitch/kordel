/*
 * Kordel Android device contract (API 31+). Reference, not an installed app.
 * The application provides hardware-backed key lookup, owner pairing, authenticated
 * networking, durable consume-before-act and an allowlisted conversation resolver.
 * All callbacks touching tickets run on the main thread. Network I/O runs off-main.
 */
package app.kordel.companion

import android.app.Notification
import android.app.RemoteInput
import android.content.Intent
import android.os.Bundle
import android.os.Looper
import android.os.SystemClock
import android.service.notification.NotificationListenerService
import android.service.notification.StatusBarNotification
import java.security.MessageDigest
import java.util.UUID
import javax.crypto.Mac
import javax.crypto.SecretKey

private fun ByteArray.hex() = joinToString("") { "%02x".format(it.toInt() and 255) }

fun signature(secret: SecretKey, verb: String, path: String, device: String, ts: String,
              nonce: String, slot: String, raw: ByteArray): String {
    val hash = MessageDigest.getInstance("SHA-256").digest(raw).hex()
    val data = listOf("KORDEL1", verb, path, device, ts, nonce, slot, hash)
        .joinToString("\n").toByteArray(Charsets.US_ASCII)
    return Mac.getInstance("HmacSHA256").run { init(secret); doFinal(data).hex() }
}

interface Pair {
    // Verify installed package signing certificate, user/profile & a stable shortcut/room
    // previously approved by the owner. Never match on notification title or sender name.
    fun trustedRoom(sbn: StatusBarNotification): String?
    fun enqueueSignedNotice(room: String, replyTo: String, text: String)
    fun isActiveAndUnlocked(): Boolean
}

abstract class CompanionCore : NotificationListenerService() {
    protected abstract val pair: Pair
    private data class Ticket(val key: String, val whenPosted: Long, val room: String,
                              val action: Notification.Action, val expires: Long)
    private val tickets = mutableMapOf<String, Ticket>()

    private fun replyAction(sbn: StatusBarNotification): Notification.Action? =
        sbn.notification.actions?.singleOrNull { action ->
            action.semanticAction == Notification.Action.SEMANTIC_ACTION_REPLY &&
            action.actionIntent?.creatorPackage == sbn.packageName &&
            action.actionIntent?.creatorUid == sbn.uid &&
            action.actionIntent?.isImmutable == false &&
            !action.isAuthenticationRequired &&
            action.remoteInputs?.singleOrNull()?.allowFreeFormInput == true
        }

    override fun onNotificationPosted(sbn: StatusBarNotification) {
        super.onNotificationPosted(sbn)
        tickets.entries.removeAll { it.value.key == sbn.key || it.value.expires <= SystemClock.elapsedRealtime() }
        if (!pair.isActiveAndUnlocked() || sbn.packageName != "com.kakao.talk") return
        if (sbn.notification.flags and Notification.FLAG_GROUP_SUMMARY != 0) return
        val room = pair.trustedRoom(sbn) ?: return
        val action = replyAction(sbn) ?: return
        val token = UUID.randomUUID().toString()
        val text = sbn.notification.extras.getCharSequence(Notification.EXTRA_TEXT)?.toString() ?: return
        if (text.isBlank() || text.length > 4096) return
        tickets[token] = Ticket(sbn.key, sbn.postTime, room, action, SystemClock.elapsedRealtime() + 60_000)
        pair.enqueueSignedNotice(room, token, text)
    }

    override fun onNotificationRemoved(sbn: StatusBarNotification) {
        tickets.entries.removeAll { it.value.key == sbn.key }
    }

    override fun onListenerDisconnected() { tickets.clear() }

    // Call only after body/MAC/freshness/device validation AND durable INSERT UNIQUE
    // (nonce, slot and replyTo individually unique) committed. Never retry an exception.
    internal fun submitConsumed(room: String, replyTo: String, text: String): String {
        check(Looper.myLooper() == Looper.getMainLooper())
        check(pair.isActiveAndUnlocked() && text.isNotBlank() && text.length <= 4096)
        val ticket = checkNotNull(tickets.remove(replyTo))
        check(ticket.room == room && ticket.expires > SystemClock.elapsedRealtime())
        val current = checkNotNull(getActiveNotifications(arrayOf(ticket.key)).singleOrNull())
        check(current.postTime == ticket.whenPosted && pair.trustedRoom(current) == room)
        val action = checkNotNull(replyAction(current))
        check(action.actionIntent == ticket.action.actionIntent)
        val input = action.remoteInputs.single()
        check(input.resultKey == ticket.action.remoteInputs.single().resultKey)
        val response = Intent()
        val answers = Bundle().apply { putCharSequence(input.resultKey, text) }
        RemoteInput.addResultsToIntent(arrayOf(input), response, answers)
        checkNotNull(action.actionIntent).send(this, 0, response)
        return "remote_input_submitted" // PendingIntent accepted; delivery is not proven.
    }
}
