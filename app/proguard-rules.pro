# TRpriv R8/ProGuard-Regeln für den Release-Build (Phase 0.3).

# --- kotlinx.serialization (offizielle Empfehlung des Projekts) -----------------
# Annotations + InnerClasses behalten (Serializer-Discovery über Companion/Instanzen).
-keepattributes *Annotation*, InnerClasses

# Notizen der Serialisierungsbibliothek unterdrücken (keine Android-spezifischen Klassen).
-dontnote kotlinx.serialization.**

# Json-Companion (JsonConfiguration-Konstanten) behalten.
-keepclassmembers class kotlinx.serialization.json.** {
    *** Companion;
}
-keepclasseswithmembers class kotlinx.serialization.json.** {
    kotlinx.serialization.KSerializer serializer(...);
}

# Alle @Serializable-Modelle (de.trpriv.app.data: Campaign, Authorization, Finding, …)
# mitsamt Companion/INSTANCE und serializer()-Zugang behalten.
-keep @kotlinx.serialization.Serializable class *** {
    *** Companion;
    *** INSTANCE;
    kotlinx.serialization.KSerializer serializer(...);
}

# Generierte $$serializer-Klassen der App vollständig behalten
# (offizielles Muster der kotlinx.serialization, auf unser Paket begrenzt).
-keep,includedescriptorclasses class de.trpriv.app.**$$serializer { *; }
-keepclassmembers class de.trpriv.app.** {
    *** Companion;
    *** INSTANCE;
    kotlinx.serialization.KSerializer serializer(...);
}
