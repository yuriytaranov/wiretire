package com.wiretire.android.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

class QrCodeRoundTripTest {

    @Test
    fun encodeAndDecodeFullInvitePayloadRoundTrip() {
        val sampleInvite = "wiretire-invite://v1/" +
            "eyJ2IjoxLCJuZXR3b3JrX2lkIjoid3QtcXItdGVzdCIsImludml0ZV9pZCI6Imludi0xMjM0NTYiLCJpbnZpdGVfdG9rZW4iOiIwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZiIsImtpbmQiOiJkZXZpY2UiLCJ0YXJnZXRfdXNlcl9pZCI6Im93bmVyIiwiZW5kcG9pbnQiOiIxOTguNTEuMTAwLjEwOjc0NDMiLCJzZXJ2ZXJfZmluZ2VycHJpbnQiOiJhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5IiwiZXhwaXJlc19hdCI6IjIwMjYtMTItMjZUMjE6MDA6MDBaIn0"

        val encoded = InviteQrCodec.encodeQrMatrix(sampleInvite, 640)
        assertNotNull("Expected non-null QR pixel matrix", encoded)
        val (dim, argb) = encoded!!

        // Convert ARGB pixels to planar Y luminance just like CameraX YUV_420_888 plane[0]
        val luma = ByteArray(dim * dim)
        for (i in argb.indices) {
            val rgb = argb[i] and 0x00FFFFFF
            luma[i] = if (rgb == 0) 16.toByte() else 235.toByte()
        }

        val decoded = InviteQrCodec.decodeLuma(luma, dim, dim)
        assertEquals(sampleInvite, decoded)
        assertEquals(sampleInvite, InviteQrCodec.extractInviteUri(decoded))
        assertNull(InviteQrCodec.extractInviteUri("https://example.test/unrelated"))
    }

    @Test
    fun decodeSmallQrEmbeddedInClutteredWideCameraFrame() {
        val sampleInvite = "wiretire-invite://v1/" +
            "eyJ2IjoxLCJuZXR3b3JrX2lkIjoid3QtcXItdGVzdCIsImludml0ZV9pZCI6Imludi05ODc2NTQiLCJpbnZpdGVfdG9rZW4iOiJhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OSIsImtpbmQiOiJkZXZpY2UiLCJ0YXJnZXRfdXNlcl9pZCI6InVzZXItMSIsImVuZHBvaW50IjoiMTk4LjUxLjEwMC4xMDo3NDQzIiwiZW5kcG9pbnRzIjpbIjE5OC41MS4xMDAuMTE6NzQ0MyIsIjIwMy4wLjExMy4xMjo3NDQzIl0sInNlcnZlcl9maW5nZXJwcmludCI6ImFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODkiLCJleHBpcmVzX2F0IjoiMjAyNi0xMi0yN1QyMTowMDowMFoifQ"

        val encoded = InviteQrCodec.encodeQrMatrix(sampleInvite, 320)!!
        val (qrDim, argb) = encoded
        val frameW = 1280
        val frameH = 960
        // Simulate cluttered dark/striped laptop background around a small centered QR code
        val frame = ByteArray(frameW * frameH) { idx ->
            if ((idx / frameW + idx % frameW) % 7 == 0) 210.toByte() else 28.toByte()
        }
        val offsetX = (frameW - qrDim) / 2
        val offsetY = (frameH - qrDim) / 2
        for (y in 0 until qrDim) {
            for (x in 0 until qrDim) {
                val rgb = argb[y * qrDim + x] and 0x00FFFFFF
                frame[(offsetY + y) * frameW + (offsetX + x)] =
                    if (rgb == 0) 24.toByte() else 232.toByte()
            }
        }

        val decoded = InviteQrCodec.decodeLuma(frame, frameW, frameH)
        assertEquals(sampleInvite, decoded)
    }
}
