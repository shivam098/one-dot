package io.github.shivam098.onedot.vpn

import android.content.Intent
import android.net.VpnService
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import io.github.shivam098.onedot.MainActivity
import io.github.shivam098.onedot.net.BypassMode
import io.github.shivam098.onedot.net.FamilyMode

class OneDotTileService : TileService() {

    override fun onStartListening() {
        super.onStartListening()
        syncTile()
    }

    override fun onClick() {
        super.onClick()
        val current = OneDotVpnService.state.value
        if (current.connected) {
            val stopIntent = Intent(this, OneDotVpnService::class.java).apply {
                action = OneDotVpnService.ACTION_DISCONNECT
            }
            startService(stopIntent)
        } else {
            if (VpnService.prepare(this) != null) {
                val launch = Intent(this, MainActivity::class.java).apply {
                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                }
                startActivityAndCollapse(launch)
                return
            }
            val startIntent = Intent(this, OneDotVpnService::class.java).apply {
                action = OneDotVpnService.ACTION_CONNECT
                putExtra(OneDotVpnService.EXTRA_MODE, BypassMode.WARP.id)
                putExtra(OneDotVpnService.EXTRA_FAMILY, FamilyMode.OFF.id)
            }
            startForegroundService(startIntent)
        }
        syncTile()
    }

    private fun syncTile() {
        val tile = qsTile ?: return
        val current = OneDotVpnService.state.value
        tile.state = if (current.connected) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        tile.label = if (current.connected) "1.1.1.1 ON" else "1.1.1.1 OFF"
        tile.updateTile()
    }
}
