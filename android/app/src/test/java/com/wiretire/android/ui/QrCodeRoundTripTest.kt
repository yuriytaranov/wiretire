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

        val encoded = InviteQrCodec.encodeQrMatrix(sampleInvite, 420)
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
}
