package de.trpriv.app

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.lifecycle.viewmodel.compose.viewModel
import de.trpriv.app.ui.AppNav
import de.trpriv.app.ui.theme.TRprivTheme

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            TRprivTheme {
                val vm: AppViewModel = viewModel()
                AppNav(vm)
            }
        }
    }
}
