package de.trpriv.app.ui

import android.content.Context
import android.content.Intent
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Share
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import de.trpriv.app.AppViewModel
import de.trpriv.app.core.report.ReportGenerator
import de.trpriv.app.data.Campaign
import de.trpriv.app.data.CampaignStatus

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ReportScreen(vm: AppViewModel, id: String, onBack: () -> Unit) {
    val campaigns by vm.campaigns.collectAsStateWithLifecycle()
    val campaign = campaigns.firstOrNull { it.id == id }
    if (campaign == null) {
        Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
            Text("Engagement nicht gefunden.")
        }
        return
    }

    val report = remember(campaign) { ReportGenerator.generate(campaign) }
    val context = LocalContext.current

    // Beim Betrachten des Reports wird der Engagement-Status auf „Berichtet“ gesetzt.
    LaunchedEffect(campaign.id, campaign.status) {
        if (campaign.status != CampaignStatus.REPORTED.name) {
            vm.save(campaign.copy(status = CampaignStatus.REPORTED.name))
        }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Report · ${campaign.name.ifBlank { "Engagement" }}") },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Zurück")
                    }
                },
                actions = {
                    IconButton(onClick = { shareReport(context, report, campaign) }) {
                        Icon(Icons.Filled.Share, contentDescription = "Teilen")
                    }
                }
            )
        }
    ) { padding ->
        Column(
            Modifier
                .fillMaxSize().padding(padding)
                .verticalScroll(rememberScrollState())
                .padding(16.dp)
        ) {
            Text(
                report,
                fontFamily = FontFamily.Monospace,
                fontSize = 11.sp,
                lineHeight = 16.sp,
                color = MaterialTheme.colorScheme.onBackground
            )
        }
    }
}

private fun shareReport(context: Context, report: String, campaign: Campaign) {
    val intent = Intent(Intent.ACTION_SEND).apply {
        type = "text/plain"
        putExtra(Intent.EXTRA_SUBJECT, "Red-Team-Report: ${campaign.name}")
        putExtra(Intent.EXTRA_TEXT, report)
    }
    context.startActivity(Intent.createChooser(intent, "Report teilen"))
}
