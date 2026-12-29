package de.trpriv.app

import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.Config
import org.robolectric.annotation.ConscryptMode

/**
 * Reproduziert den Startup-Crash: MainActivity muss ohne Exception starten und komponieren.
 * ConscryptMode OFF: Robolectric lädt sonst eine native Conscrypt-Lib, die es für
 * linux-aarch64 (Termux) nicht gibt.
 */
@RunWith(AndroidJUnit4::class)
@Config(sdk = [34])
@ConscryptMode(ConscryptMode.Mode.OFF)
class MainActivityLaunchTest {

    @Test
    fun activityStartsAndComposes() {
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            scenario.onActivity { }
            // Erste Frames abwarten, damit Lazy-Composition (NavHost, Liste) durchlaufen ist.
            Thread.sleep(1500)
        }
    }
}
