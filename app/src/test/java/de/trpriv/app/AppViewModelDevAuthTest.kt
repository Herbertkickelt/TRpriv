package de.trpriv.app

import android.app.Application
import android.os.Looper
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import de.trpriv.app.data.Authorization
import de.trpriv.app.data.Campaign
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.annotation.ConscryptMode
import java.io.File

/** Dev-Test-Freigabe: im Debug-Build (Unit-Tests laufen als debug-Variante) muss sie persistiert werden. */
@RunWith(AndroidJUnit4::class)
@Config(sdk = [34])
@ConscryptMode(ConscryptMode.Mode.OFF)
class AppViewModelDevAuthTest {

    private val json = Json { encodeDefaults = true }

    @Test
    fun setDevAuthorizationPersistsMarkedAuthorization() {
        assertTrue("Unit-Tests laufen als Debug-Variante", BuildConfig.DEBUG)
        val context = ApplicationProvider.getApplicationContext<Application>()
        val campaign = Campaign(id = "dev-1", name = "Dev-Test")
        // Bestand vorab ablegen, damit das asynchrone load() beobachtbar abgeschlossen ist.
        File(context.filesDir, "campaigns.json")
            .writeText(json.encodeToString(listOf(campaign)))

        val vm = AppViewModel(context)
        assertTrue("Store geladen", waitFor { vm.campaigns.value.any { it.id == "dev-1" } })
        assertFalse(vm.campaigns.value.first().authorization.isActive())

        vm.setDevAuthorization(campaign)
        assertTrue(
            "DEV-TEST-Freigabe persistiert",
            waitFor {
                vm.campaigns.value.any { it.id == "dev-1" && it.authorization.isDevTest() && it.authorization.isActive() }
            }
        )
    }

    /** Lässt den Main-Looper (PAUSED-Modus) abarbeiten, damit viewModelScope-Coroutines weiterlaufen. */
    private fun waitFor(timeoutMs: Long = 5000, cond: () -> Boolean): Boolean {
        val end = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < end) {
            shadowOf(Looper.getMainLooper()).idle()
            if (cond()) return true
            Thread.sleep(50)
        }
        return cond()
    }
}
