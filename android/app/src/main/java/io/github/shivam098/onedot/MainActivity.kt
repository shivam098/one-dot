package io.github.shivam098.onedot

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.animateColorAsState
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.github.shivam098.onedot.net.BypassMode
import io.github.shivam098.onedot.net.CloudflareClient
import io.github.shivam098.onedot.net.FamilyMode
import io.github.shivam098.onedot.net.TraceInfo
import io.github.shivam098.onedot.vpn.OneDotVpnService
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            MaterialTheme(colorScheme = darkColorScheme()) {
                OneDotScreen(
                    onStartVpn = { mode, family ->
                        val intent = Intent(this, OneDotVpnService::class.java).apply {
                            action = OneDotVpnService.ACTION_CONNECT
                            putExtra(OneDotVpnService.EXTRA_MODE, mode.id)
                            putExtra(OneDotVpnService.EXTRA_FAMILY, family.id)
                        }
                        startForegroundService(intent)
                    },
                    onStopVpn = {
                        val intent = Intent(this, OneDotVpnService::class.java).apply {
                            action = OneDotVpnService.ACTION_DISCONNECT
                        }
                        startService(intent)
                    },
                    prepareVpn = { VpnService.prepare(this) }
                )
            }
        }
    }
}

@Composable
private fun OneDotScreen(
    onStartVpn: (BypassMode, FamilyMode) -> Unit,
    onStopVpn: () -> Unit,
    prepareVpn: () -> Intent?
) {
    val vpnState by OneDotVpnService.state.collectAsState()
    var selectedMode by remember { mutableStateOf(BypassMode.WARP) }
    var selectedFamily by remember { mutableStateOf(FamilyMode.OFF) }
    var trace by remember { mutableStateOf(TraceInfo()) }
    val scope = rememberCoroutineScope()

    val vpnPermLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            onStartVpn(selectedMode, selectedFamily)
        }
    }

    fun refreshTrace() {
        scope.launch {
            val fetched = withContext(Dispatchers.IO) {
                runCatching { CloudflareClient.fetchTrace() }.getOrDefault(TraceInfo())
            }
            if (fetched.publicIp.isNotEmpty()) {
                trace = fetched
            }
        }
    }

    LaunchedEffect(vpnState.connected) {
        delay(800)
        refreshTrace()
    }

    val accentColor by animateColorAsState(
        targetValue = if (vpnState.connected) Color(0xFFFF6624) else Color(0xFF475569),
        label = "accent"
    )

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(
                Brush.verticalGradient(
                    listOf(Color(0xFF0F111A), Color(0xFF1A1424))
                )
            )
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 24.dp, vertical = 36.dp),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        // Brand Header
        Text(
            text = "1.1.1.1",
            fontSize = 42.sp,
            fontWeight = FontWeight.Black,
            fontFamily = FontFamily.Monospace,
            color = Color(0xFFFF6624)
        )
        Spacer(Modifier.height(4.dp))
        Surface(
            color = accentColor.copy(alpha = 0.22f),
            shape = CircleShape
        ) {
            Text(
                text = "by OneDot  •  ${selectedMode.badge}",
                color = Color.White,
                fontSize = 12.sp,
                fontWeight = FontWeight.Bold,
                modifier = Modifier.padding(horizontal = 14.dp, vertical = 5.dp)
            )
        }

        Spacer(Modifier.height(30.dp))

        // Giant 1-Switch Pill
        Box(
            modifier = Modifier
                .width(190.dp)
                .height(104.dp)
                .clip(CircleShape)
                .background(
                    if (vpnState.connected) {
                        Brush.horizontalGradient(listOf(Color(0xFFFF5924), Color(0xFFFF9429)))
                    } else {
                        Brush.horizontalGradient(listOf(Color(0xFF282C3A), Color(0xFF1E222E)))
                    }
                )
                .border(2.dp, Color.White.copy(alpha = 0.14f), CircleShape)
                .clickable(enabled = !vpnState.connecting) {
                    if (vpnState.connected) {
                        onStopVpn()
                    } else {
                        val permIntent = prepareVpn()
                        if (permIntent != null) {
                            vpnPermLauncher.launch(permIntent)
                        } else {
                            onStartVpn(selectedMode, selectedFamily)
                        }
                    }
                }
                .padding(10.dp),
            contentAlignment = if (vpnState.connected) Alignment.CenterEnd else Alignment.CenterStart
        ) {
            Box(
                modifier = Modifier
                    .size(84.dp)
                    .clip(CircleShape)
                    .background(Color.White),
                contentAlignment = Alignment.Center
            ) {
                if (vpnState.connecting) {
                    CircularProgressIndicator(
                        color = Color(0xFFFF5924),
                        strokeWidth = 3.dp,
                        modifier = Modifier.size(28.dp)
                    )
                } else {
                    Text(
                        text = if (vpnState.connected) "ON" else "OFF",
                        color = if (vpnState.connected) Color(0xFFFF5924) else Color(0xFF334155),
                        fontWeight = FontWeight.Black,
                        fontSize = 18.sp
                    )
                }
            }
        }

        Spacer(Modifier.height(18.dp))

        Text(
            text = when {
                vpnState.connecting -> "CONNECTING..."
                vpnState.connected -> "CONNECTED"
                else -> "DISCONNECTED"
            },
            color = if (vpnState.connected) Color(0xFFFF7A33) else Color.White.copy(alpha = 0.7f),
            fontWeight = FontWeight.ExtraBold,
            letterSpacing = 1.5.sp,
            fontSize = 17.sp
        )
        Spacer(Modifier.height(6.dp))
        Text(
            text = if (vpnState.connected) {
                "Your Internet is private and ISP blocks are bypassed."
            } else {
                "Your Internet is exposed to ISP DNS & SNI censorship."
            },
            color = Color.White.copy(alpha = 0.65f),
            fontSize = 13.sp,
            textAlign = TextAlign.Center
        )

        if (vpnState.lastError.isNotEmpty()) {
            Spacer(Modifier.height(12.dp))
            Text(
                text = vpnState.lastError,
                color = Color(0xFFFF6B6B),
                fontSize = 12.sp,
                textAlign = TextAlign.Center
            )
        }

        Spacer(Modifier.height(26.dp))

        // Mode Selector
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(18.dp))
                .background(Color.White.copy(alpha = 0.05f))
                .padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Text(
                text = "BYPASS ENGINE",
                color = Color.White.copy(alpha = 0.5f),
                fontSize = 11.sp,
                fontWeight = FontWeight.Bold
            )
            BypassMode.entries.forEach { mode ->
                val active = selectedMode == mode
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(12.dp))
                        .background(if (active) Color(0xFFFF6624).copy(alpha = 0.18f) else Color.Transparent)
                        .border(
                            width = 1.dp,
                            color = if (active) Color(0xFFFF6624) else Color.White.copy(alpha = 0.08f),
                            shape = RoundedCornerShape(12.dp)
                        )
                        .clickable {
                            selectedMode = mode
                            if (vpnState.connected) {
                                onStartVpn(mode, selectedFamily)
                            }
                        }
                        .padding(12.dp)
                ) {
                    Text(mode.title, color = Color.White, fontWeight = FontWeight.Bold, fontSize = 14.sp)
                    Text(mode.subtitle, color = Color.White.copy(alpha = 0.65f), fontSize = 11.sp)
                }
            }

            Spacer(Modifier.height(4.dp))
            Text(
                text = "1.1.1.1 FOR FAMILIES",
                color = Color.White.copy(alpha = 0.5f),
                fontSize = 11.sp,
                fontWeight = FontWeight.Bold
            )
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                FamilyMode.entries.forEach { fam ->
                    val chosen = selectedFamily == fam
                    FilterChip(
                        selected = chosen,
                        onClick = {
                            selectedFamily = fam
                            if (vpnState.connected) {
                                onStartVpn(selectedMode, fam)
                            }
                        },
                        label = {
                            Text(fam.primaryIp, fontSize = 11.sp)
                        }
                    )
                }
            }
        }

        Spacer(Modifier.height(18.dp))

        // Telemetry Card
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(18.dp))
                .background(Color.White.copy(alpha = 0.05f))
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = "LIVE EDGE TELEMETRY",
                    color = Color.White.copy(alpha = 0.5f),
                    fontSize = 11.sp,
                    fontWeight = FontWeight.Bold
                )
                TextButton(onClick = { refreshTrace() }) {
                    Text("Verify", color = Color(0xFFFF7A33), fontSize = 12.sp)
                }
            }
            TelemetryRow("Cloudflare Edge", if (trace.colo.isEmpty()) "—" else "${trace.colo} (${trace.country})")
            TelemetryRow("WARP Tunnel", trace.warpState.uppercase())
            TelemetryRow("Public Exit IP", trace.publicIp.ifEmpty { "—" })
            TelemetryRow("Edge Latency", if (trace.latencyMs > 0) "${trace.latencyMs} ms" else "—")
            if (vpnState.warpEndpoint.isNotEmpty()) {
                TelemetryRow("WG Endpoint", vpnState.warpEndpoint)
            }
            if (vpnState.localProxyAddr.isNotEmpty()) {
                TelemetryRow("Local DPI Proxy", vpnState.localProxyAddr)
            }
        }
    }
}

@Composable
private fun TelemetryRow(label: String, value: String) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Text(label, color = Color.White.copy(alpha = 0.6f), fontSize = 12.sp)
        Text(value, color = Color.White, fontFamily = FontFamily.Monospace, fontSize = 12.sp)
    }
}
