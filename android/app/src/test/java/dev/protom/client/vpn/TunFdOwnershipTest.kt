package dev.protom.client.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class TunFdOwnershipTest {

    private class FakeTunDescriptor(private val fd: Int) : TunDescriptor {
        var detachCalls = 0
        var closeCalls = 0

        override fun detachFd(): Int {
            detachCalls++
            return fd
        }

        override fun close() {
            closeCalls++
        }
    }

    @Test
    fun establishNullReturnsCleanlyWithoutStarting() {
        var startCalled = false
        val result = TunFdOwnership.handoffAndStart(
            establish = { null },
            startWithDetachedFd = { startCalled = true },
        )
        assertEquals(TunHandoffResult.EstablishNull, result)
        assertEquals(false, startCalled)
    }

    @Test
    fun preDetachExceptionClosesDescriptorOnceAndNeverCallsGo() {
        val desc = FakeTunDescriptor(42)
        var startCalled = false
        try {
            TunFdOwnership.handoffAndStart(
                establish = { desc },
                beforeDetach = { throw IllegalStateException("pre-transfer failure") },
                startWithDetachedFd = { startCalled = true },
            )
            fail("Expected exception")
        } catch (e: IllegalStateException) {
            assertEquals("pre-transfer failure", e.message)
        }
        assertEquals(0, desc.detachCalls)
        assertEquals(1, desc.closeCalls)
        assertEquals(false, startCalled)
    }

    @Test
    fun postDetachGoErrorNeverDoubleClosesInKotlin() {
        val desc = FakeTunDescriptor(77)
        var receivedFd = -1
        try {
            TunFdOwnership.handoffAndStart(
                establish = { desc },
                startWithDetachedFd = { fd ->
                    receivedFd = fd
                    throw RuntimeException("Go rejected config after adopting fd")
                },
            )
            fail("Expected exception")
        } catch (e: RuntimeException) {
            assertTrue(e.message!!.contains("Go rejected"))
        }
        assertEquals(77, receivedFd)
        assertEquals(1, desc.detachCalls)
        // Kotlin MUST NOT close after detachFd(); Go owns closing fd once.
        assertEquals(0, desc.closeCalls)
    }

    @Test
    fun successfulHandoffTransfersSingleOwnerToGo() {
        val desc = FakeTunDescriptor(99)
        var receivedFd = -1
        val result = TunFdOwnership.handoffAndStart(
            establish = { desc },
            startWithDetachedFd = { fd -> receivedFd = fd },
        )
        assertEquals(TunHandoffResult.Started(99), result)
        assertEquals(99, receivedFd)
        assertEquals(1, desc.detachCalls)
        assertEquals(0, desc.closeCalls)
    }
}
