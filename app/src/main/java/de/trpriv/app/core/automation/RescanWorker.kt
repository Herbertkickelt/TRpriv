package de.trpriv.app.core.automation

import android.content.Context
import androidx.work.CoroutineWorker
import androidx.work.WorkerParameters
import de.trpriv.app.data.CampaignStore

/**
 * Periodischer Rescan (WorkManager): lädt die Kampagne, läuft die volle
 * Audit-Pipeline (Recon, Vuln-Sonden, TLS, Web, SQLi) und persistiert neue Findings.
 * Scheduling über [AppViewModel.setAutoRescan] bzw. [companion.rescanWorkName].
 */
class RescanWorker(
    appContext: Context,
    params: WorkerParameters
) : CoroutineWorker(appContext, params) {

    override suspend fun doWork(): Result {
        val campaignId = inputData.getString(KEY_CAMPAIGN_ID)
            ?: return Result.failure()
        val store = CampaignStore(applicationContext)
        store.load()
        val campaign = store.campaigns.value.firstOrNull { it.id == campaignId }
            ?: return Result.failure() // Kampagne gelöscht → Periodik beenden

        return try {
            AuditPipeline.run(campaign, store, full = true) { }
            Result.success()
        } catch (e: Exception) {
            Result.retry()
        }
    }

    companion object {
        const val KEY_CAMPAIGN_ID = "campaignId"

        fun rescanWorkName(campaignId: String) = "trpriv-rescan-$campaignId"
    }
}
