package dev.protom.client.vpn

import android.os.ParcelFileDescriptor

/**
 * Minimal abstraction over ParcelFileDescriptor for strict single-owner FD
 * handoff between Kotlin (VpnService.Builder.establish) and Go (mobile.Controller.startVPN).
 */
interface TunDescriptor {
    fun detachFd(): Int
    fun close()
}

class ParcelTunDescriptor(private val pfd: ParcelFileDescriptor) : TunDescriptor {
    override fun detachFd(): Int = pfd.detachFd()
    override fun close() = pfd.close()
}

sealed class TunHandoffResult {
    data object EstablishNull : TunHandoffResult()
    data class Started(val fd: Int) : TunHandoffResult()
}

/**
 * Enforces the exact single-owner FD contract:
 *  - If establish() returns null, returns EstablishNull cleanly.
 *  - If any error occurs BEFORE detachFd(), finally closes the descriptor once.
 *  - Once detachFd() returns, Kotlin NEVER closes the descriptor; Go immediately
 *    adopts ownership inside StartVPN and guarantees closing it exactly once on
 *    any error or on Stop().
 */
object TunFdOwnership {
    fun handoffAndStart(
        establish: () -> TunDescriptor?,
        beforeDetach: () -> Unit = {},
        startWithDetachedFd: (fd: Int) -> Unit,
    ): TunHandoffResult {
        val descriptor = establish() ?: return TunHandoffResult.EstablishNull
        var detached = false
        try {
            beforeDetach()
            val fd = descriptor.detachFd()
            detached = true
            startWithDetachedFd(fd)
            return TunHandoffResult.Started(fd)
        } finally {
            if (!detached) {
                runCatching { descriptor.close() }
            }
        }
    }
}
