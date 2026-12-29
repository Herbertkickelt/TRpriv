package de.trpriv.app

import android.content.Intent
import android.nfc.NfcAdapter
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.lifecycle.viewmodel.compose.viewModel
import de.trpriv.app.ui.AppNav
import de.trpriv.app.ui.theme.TRprivTheme

class MainActivity : ComponentActivity() {

    private var vmRef: AppViewModel? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            TRprivTheme {
                val vm: AppViewModel = viewModel()
                vmRef = vm
                vm.handleNfcIntent(intent)
                AppNav(vm)
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        if (intent.action == NfcAdapter.ACTION_TAG_DISCOVERED ||
            intent.action == NfcAdapter.ACTION_TECH_DISCOVERED ||
            intent.action == NfcAdapter.ACTION_NDEF_DISCOVERED
        ) {
            vmRef?.handleNfcIntent(intent)
        }
    }
}
