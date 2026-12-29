package de.trpriv.app.data

import android.app.Application
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.Config
import org.robolectric.annotation.ConscryptMode

@RunWith(AndroidJUnit4::class)
@Config(sdk = [34])
@ConscryptMode(ConscryptMode.Mode.OFF)
class NfcTagStoreTest {

    @Test
    fun capturePersistsAndDedupesRapidRescans() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Application>()
        val store = NfcTagStore(context)
        store.load()
        assertTrue(store.tags.value.isEmpty())

        val t1 = NfcTag(id = "n1", uid = "04AABBCCDD", techs = "android.nfc.tech.NfcA", timestamp = System.currentTimeMillis())
        store.capture(t1)
        assertEquals(1, store.tags.value.size)

        // Gleiche UID direkt danach → kein Duplikat
        store.capture(t1.copy(id = "n2"))
        assertEquals(1, store.tags.value.size)

        // Anderer Tag → wird gespeichert
        store.capture(NfcTag(id = "n3", uid = "0411223344", timestamp = System.currentTimeMillis()))
        assertEquals(2, store.tags.value.size)

        store.delete("n1")
        assertEquals(1, store.tags.value.size)
    }
}
