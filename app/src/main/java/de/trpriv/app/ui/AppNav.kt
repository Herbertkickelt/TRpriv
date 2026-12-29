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
                onEdit = { nav.navigate("edit/$it") }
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
    }
}
