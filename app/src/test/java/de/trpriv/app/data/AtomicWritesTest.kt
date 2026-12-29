package de.trpriv.app.data

import java.io.File
import java.nio.file.Files
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test

/**
 * Atomarer Write: Inhalt wird ersetzt, es bleibt keine .tmp-Datei zurück
 * (Rename läuft im selben Verzeichnis), fehlende Datei wird angelegt.
 */
class AtomicWritesTest {

    @Test
    fun replacesContentAndLeavesNoTmpFile() {
        val dir = Files.createTempDirectory("atomic").toFile()
        val f = File(dir, "store.json")
        f.writeText("alt")

        f.writeTextAtomic("neu")

        assertEquals("neu", f.readText())
        assertFalse(File(dir, "store.json.tmp").exists())
    }

    @Test
    fun createsFileIfMissing() {
        val dir = Files.createTempDirectory("atomic").toFile()
        val f = File(dir, "neu.json")

        f.writeTextAtomic("inhalt")

        assertEquals("inhalt", f.readText())
        assertFalse(File(dir, "neu.json.tmp").exists())
    }
}
