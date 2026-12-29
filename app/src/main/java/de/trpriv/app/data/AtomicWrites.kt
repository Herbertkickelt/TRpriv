package de.trpriv.app.data

import java.io.File

/**
 * Atomarer Text-Write: erst in eine Temp-Datei im selben Verzeichnis schreiben,
 * dann per Rename ersetzen (auf POSIX atomar). Bricht der Prozess mitten im
 * Write ab, bleibt die bestehende Datei unverändert – der stille Totalverlust
 * über den load()-Fallback (leere Liste bei korruptem JSON) wird so verhindert.
 * Fallback, falls das Rename scheitert: direkter Überschreib-Write (wie bisher).
 */
internal fun File.writeTextAtomic(text: String) {
    val tmp = File(parentFile, "$name.tmp")
    tmp.writeText(text)
    if (!tmp.renameTo(this)) {
        tmp.copyTo(this, overwrite = true)
        tmp.delete()
    }
}
