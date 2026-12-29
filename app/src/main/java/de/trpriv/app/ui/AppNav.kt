package de.trpriv.app.ui

import androidx.compose.runtime.Composable
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.rememberNavController
import de.trpriv.app.AppViewModel

object Routes {
    const val LIST = "campaigns"
    const val EDIT = "edit/{id}"
    const val DETAIL = "detail/{id}"
    const val REPORT = "report/{id}"
    const val TOOLS = "tools"
    const val WIFI = "wifi"
    const val NETWORK = "network"
    const val FLEET = "fleet"
    const val SQLI = "sqli"
    const val EXPLOITDB = "exploitdb"
    const val TLS = "tls"
    const val WEBPROBE = "webprobe"
    const val BLUETOOTH = "bluetooth"
    const val NFC = "nfc"
    const val WEBAUDIT = "webaudit"
}

@Composable
fun AppNav(vm: AppViewModel) {
    val nav = rememberNavController()
    NavHost(navController = nav, startDestination = Routes.LIST) {
        composable(Routes.LIST) {
            CampaignListScreen(
                vm,
                onNew = { nav.navigate("edit/new") },
                onOpen = { nav.navigate("detail/$it") },
                onEdit = { nav.navigate("edit/$it") },
                onTools = { nav.navigate(Routes.TOOLS) }
            )
        }
        composable(Routes.EDIT) { entry ->
            val id = entry.arguments?.getString("id") ?: "new"
            CampaignEditScreen(
                vm, id,
                onDone = { nav.popBackStack() },
                onCancel = { nav.popBackStack() }
            )
        }
        composable(Routes.DETAIL) { entry ->
            val id = entry.arguments?.getString("id") ?: ""
            CampaignDetailScreen(
                vm, id,
                onEdit = { nav.navigate("edit/$id") },
                onReport = { nav.navigate("report/$id") }
            )
        }
        composable(Routes.REPORT) { entry ->
            val id = entry.arguments?.getString("id") ?: ""
            ReportScreen(vm, id, onBack = { nav.popBackStack() })
        }
        composable(Routes.TOOLS) {
            ToolsScreen(
                vm,
                onBack = { nav.popBackStack() },
                onWifi = { nav.navigate(Routes.WIFI) },
                onNetwork = { nav.navigate(Routes.NETWORK) },
                onSqli = { nav.navigate(Routes.SQLI) },
                onExploits = { nav.navigate(Routes.EXPLOITDB) },
                onFleet = { nav.navigate(Routes.FLEET) },
                onTls = { nav.navigate(Routes.TLS) },
                onWebProbe = { nav.navigate(Routes.WEBPROBE) },
                onBluetooth = { nav.navigate(Routes.BLUETOOTH) },
                onNfc = { nav.navigate(Routes.NFC) },
                onWebAudit = { nav.navigate(Routes.WEBAUDIT) },
                onSelftest = {
                    vm.runSelftest { id ->
                        nav.navigate("detail/$id")
                    }
                }
            )
        }
        composable(Routes.WIFI) { WifiScreen(vm, onBack = { nav.popBackStack() }) }
        composable(Routes.NETWORK) { NetworkScreen(vm, onBack = { nav.popBackStack() }) }
        composable(Routes.SQLI) { SqlIScreen(vm, onBack = { nav.popBackStack() }) }
        composable(Routes.EXPLOITDB) { ExploitDbScreen(onBack = { nav.popBackStack() }) }
        composable(Routes.FLEET) { FleetScreen(vm, onBack = { nav.popBackStack() }) }
        composable(Routes.TLS) { TlsScreen(vm, onBack = { nav.popBackStack() }) }
        composable(Routes.WEBPROBE) { WebProbeScreen(vm, onBack = { nav.popBackStack() }) }
        composable(Routes.BLUETOOTH) { BluetoothScreen(vm, onBack = { nav.popBackStack() }) }
        composable(Routes.NFC) { NfcScreen(vm, onBack = { nav.popBackStack() }) }
        composable(Routes.WEBAUDIT) { WebAuditScreen(vm, onBack = { nav.popBackStack() }) }
    }
}
