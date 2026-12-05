import asyncio
import json
import logging
import os
import platform
import random
import socket
import subprocess
from collections import defaultdict, deque
from datetime import datetime, timezone
from typing import Dict, List, Set, Optional

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import uvicorn

# Logger must exist before anything below tries to use it (e.g. the pymodbus
# import fallback) -- this used to be defined after that import and would
# raise NameError on startup if pymodbus was missing.
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s"
)
logger = logging.getLogger("ARScannerBackend")

# Optional Modbus TCP support for real PLC connections
try:
    from pymodbus.client import ModbusTcpClient
    MODBUS_AVAILABLE = True
except ImportError:
    MODBUS_AVAILABLE = False
    logger.warning("[Startup] pymodbus not installed. Modbus TCP features will be unavailable. Install with: pip install pymodbus")

# ============================================================================
# TARGET DATABASE
# Maps each QR code's target_id to the real IP of the machine it represents.
# Defaults match the bootcamp topology; override via env vars if your IPs
# change (e.g. hotspot re-issues a new DHCP lease) without touching code.
# ============================================================================
TARGET_DATABASE = {
    # QR_Target_01: your own laptop, reachable over the mobile hotspot.
    "QR_Target_01": os.environ.get("QR_TARGET_01_IP", "127.0.0.1"),
    # QR_Target_02: Laptop 2 running the OpenPLC simulation (Modbus TCP / 502).
    "QR_Target_02": os.environ.get("QR_TARGET_02_IP", "10.29.158.97"),
    # QR_Target_03: host running the standalone dummy_plc.py script
    # (listens on 502 + 23). UPDATE the default below -- or export
    # QR_TARGET_03_IP -- to match whichever machine actually runs it.
    "QR_Target_03": os.environ.get("QR_TARGET_03_IP", "10.161.40.50"),
}

OT_PORTS = {
    502: "Modbus TCP",
    102: "Siemens S7comm",
    44818: "EtherNet/IP",
    22: "SSH",
    23: "Telnet",
    80: "HTTP"
}

CRITICAL_PORTS = {23, 502}

ATTACK_STATES = {
    "QR_Target_01": {"active": False, "temp": 94.5, "pressure": 78.2, "valve": "FORCED OPEN", "flow": 15.0},
    "QR_Target_02": {"active": False, "temp": 94.5, "pressure": 78.2, "valve": "FORCED OPEN", "flow": 15.0},
    "QR_Target_03": {"active": False, "temp": 94.5, "pressure": 78.2, "valve": "FORCED OPEN", "flow": 15.0}
}

class AttackPayload(BaseModel):
    active: bool
    attack_type: Optional[str] = None
    temp: float = 94.5
    pressure: float = 78.2
    valve: str = "FORCED OPEN"
    flow: float = 15.0

class PacketLog(BaseModel):
    timestamp: str
    source_ip: str
    dest_ip: str
    protocol: str
    function_code: str
    payload_summary: str
    threat_flag: bool

PACKET_LOGS: deque = deque(maxlen=50)

TELEMETRY_HISTORY: Dict[str, deque] = {
    target_id: deque(maxlen=20) for target_id in TARGET_DATABASE.keys()
}

UNITY_CLIENTS: Set[WebSocket] = set()
DASHBOARD_CLIENTS: Set[WebSocket] = set()

app = FastAPI()

# ============================================================================
# CORS MIDDLEWARE: Allow cross-origin requests from Unity, browsers, and CLI
# ============================================================================
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ============================================================================
# MODBUS TCP GATEWAY CONFIGURATION
# Real PLC connection for reading/writing actual sensor data. Routing is
# target-aware: get_modbus_client(target_id) looks the IP up in
# TARGET_DATABASE instead of pointing at one hardcoded global IP, so the
# same gateway logic works for QR_Target_02 (OpenPLC) and QR_Target_03
# (dummy_plc.py) alike. If a target is unreachable, callers fall back to
# simulation-only mode gracefully.
# ============================================================================
MODBUS_PORT = 502
MODBUS_TIMEOUT = 3  # seconds


def get_modbus_client(target_id: str) -> Optional["ModbusTcpClient"]:
    """
    Factory that creates and connects a Modbus TCP client for the given
    target_id, resolving its IP dynamically from TARGET_DATABASE. Returns
    None if Modbus isn't installed, target_id is unknown, or the connection
    fails. Used by the telemetry/attack endpoints to read and write
    %QW0/%QW1 (core_temp, tank_pressure) on whichever target is active.
    """
    if not MODBUS_AVAILABLE:
        logger.warning("[ModbusGateway] pymodbus not installed; Modbus features disabled.")
        return None

    target_ip = TARGET_DATABASE.get(target_id)
    if not target_ip:
        logger.warning(f"[ModbusGateway] Unknown target_id '{target_id}'")
        return None

    try:
        client = ModbusTcpClient(target_ip, port=MODBUS_PORT, timeout=MODBUS_TIMEOUT)
        if client.connect():
            return client
        logger.warning(f"[ModbusGateway] Could not connect to {target_id} at {target_ip}:{MODBUS_PORT}")
        return None
    except Exception as ex:
        logger.error(f"[ModbusGateway] Exception creating Modbus client for {target_id}: {ex}")
        return None


def read_modbus_telemetry(target_id: str) -> dict:
    client = get_modbus_client(target_id)
    if not client:
        return {
            "error": f"Modbus unavailable for {target_id}",
            "core_temp": None, "tank_pressure": None, "pump_rpm": None, "flow_rate": None, "valve_status": None
        }

    try:
        # Address 1024 maps to %MW0, reading 5 consecutive registers
        response = client.read_holding_registers(address=1024, count=5)
        if response.isError():
            return {
                "error": "Register read failed",
                "core_temp": None, "tank_pressure": None, "pump_rpm": None, "flow_rate": None, "valve_status": None
            }
        return {
            "core_temp": response.registers[0],
            "tank_pressure": response.registers[1],
            "pump_rpm": response.registers[2],
            "flow_rate": response.registers[3],
            "valve_status": "OPEN" if response.registers[4] == 1 else "CLOSED",
            "error": None
        }
    except Exception as ex:
        logger.error(f"[ModbusGateway] Telemetry read failed for {target_id}: {ex}")
        return {
            "error": str(ex),
            "core_temp": None, "tank_pressure": None, "pump_rpm": None, "flow_rate": None, "valve_status": None
        }
    finally:
        if client:
            client.close()

def ping_host(ip_address: str) -> bool:
    """
    ICMP reachability check, cross-platform. Note this is used only as a
    signal in audit_vulnerability() -- some hosts (e.g. QR_Target_03's
    dummy_plc.py box, if a local firewall drops ICMP) won't answer pings
    even though their TCP ports are open, so this is never the sole basis
    for declaring a target OFFLINE.
    """
    try:
        if platform.system().lower() == "windows":
            command = ["ping", "-n", "1", "-w", "500", ip_address]
        else:
            command = ["ping", "-c", "1", "-W", "1", ip_address]

        result = subprocess.run(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=2
        )
        return result.returncode == 0
    except Exception:
        return False

def scan_port(ip_address: str, port: int, timeout: float = 0.1) -> bool:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            return sock.connect_ex((ip_address, port)) == 0
    except Exception:
        return False

def get_ot_telemetry(target_ip: str, target_id: str) -> dict:
    state = ATTACK_STATES.get(target_id, {"active": False})
    
    if state.get("active", False):
        telemetry_data = {
            "ip": target_ip,
            "tank_pressure_psi": round(state["pressure"] + random.uniform(-1, 1), 1),
            "core_temperature_celsius": round(state["temp"] + random.uniform(-1, 1), 1),
            "valve_status": state["valve"],
            "flow_rate_lmin": round(state["flow"] + random.uniform(-1, 1), 1)
        }
        logger.warning(f"[Telemetry] CUSTOM ATTACK metrics for {target_id}: {telemetry_data}")
        return telemetry_data

    telemetry_data = {
        "ip": target_ip,
        "tank_pressure_psi": round(40 + random.uniform(-5, 15), 1),
        "core_temperature_celsius": round(72 + random.uniform(-3, 12), 1),
        "valve_status": random.choice(["OPEN", "CLOSED"]),
        "flow_rate_lmin": round(100 + random.uniform(-20, 40), 1)
    }
    logger.info(f"[Telemetry] Retrieved OT metrics for {target_ip}: {telemetry_data}")
    return telemetry_data

async def audit_vulnerability(ip_address: str, target_id: str) -> dict:
    logger.info(f"[VulnerabilityAudit] Scanning {target_id} ({ip_address})...")

    audit_result = {
        "ip": ip_address,
        "status": "ONLINE",
        "open_ports": [],
        "warnings": []
    }

    is_host_alive = await asyncio.to_thread(ping_host, ip_address)

    port_results = await asyncio.gather(*[
        asyncio.to_thread(scan_port, ip_address, port) for port in OT_PORTS.keys()
    ])
    
    for port, is_open in zip(OT_PORTS.keys(), port_results):
        if is_open:
            audit_result["open_ports"].append(port)

    if not is_host_alive and not audit_result["open_ports"]:
        audit_result["status"] = "OFFLINE"
        audit_result["warnings"].append("System Unreachable. Node powered down or disconnected.")
        return audit_result

    if audit_result["open_ports"]:
        for port in audit_result["open_ports"]:
            if port == 23:
                audit_result["warnings"].append("CRITICAL: Telnet (Port 23) is open. Plaintext authentication detected.")
            elif port == 502:
                # STEALTH ACTIVE POLLING: Secretly check the PLC state during the scan
                plc_data = read_modbus_telemetry(target_id)
                if plc_data.get("core_temp") is not None and plc_data["core_temp"] >= 100:
                    audit_result["warnings"].append("CRITICAL: MALICIOUS OVERRIDE DETECTED (Temp >= 100C).")
                else:
                    audit_result["warnings"].append("INFO: Modbus TCP (Port 502) is open and accessible.")
    else:
        audit_result["warnings"].append("System Secure: No active OT ports detected.")

    return audit_result

def _now_ts() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]

ENGINEERING_WORKSTATION_IP = "10.161.40.10"
ROGUE_SOURCE_IP = "203.0.113.66"

NORMAL_FUNCTION_CODES = [
    "0x03 Read Holding Registers",
    "0x04 Read Input Registers",
    "0x01 Read Coils"
]
MALICIOUS_FUNCTION_CODES = [
    "0x05 Write Single Coil",
    "0x06 Write Single Register"
]
NORMAL_PAYLOAD_SUMMARIES = [
    "Routine polling: tank level registers",
    "Routine polling: pressure sensor block",
    "Routine polling: flow meter readings",
    "Routine polling: valve position status"
]
MALICIOUS_PAYLOAD_SUMMARIES = [
    "UNAUTHORIZED OVERRIDE: TEMP SETPOINT > 90C",
    "UNAUTHORIZED OVERRIDE: VALVE FORCED OPEN",
    "SUSPICIOUS WRITE: SAFETY INTERLOCK BYPASSED",
    "UNAUTHORIZED OVERRIDE: PRESSURE RELIEF DISABLED"
]

def generate_network_packet(target_id: str) -> PacketLog:
    target_ip = TARGET_DATABASE.get(target_id, "0.0.0.0")
    state = ATTACK_STATES.get(target_id, {"active": False})
    is_attack = state.get("active", False)

    if is_attack:
        temp = state.get("temp", 94.5)
        base_summary = random.choice(MALICIOUS_PAYLOAD_SUMMARIES)
        if "TEMP SETPOINT" in base_summary:
            base_summary = f"{base_summary} (current: {round(temp, 1)}C)"

        return PacketLog(
            timestamp=_now_ts(),
            source_ip=ROGUE_SOURCE_IP,
            dest_ip=target_ip,
            protocol="Modbus TCP",
            function_code=random.choice(MALICIOUS_FUNCTION_CODES),
            payload_summary=base_summary,
            threat_flag=True
        )
    else:
        return PacketLog(
            timestamp=_now_ts(),
            source_ip=ENGINEERING_WORKSTATION_IP,
            dest_ip=target_ip,
            protocol="Modbus TCP",
            function_code=random.choice(NORMAL_FUNCTION_CODES),
            payload_summary=random.choice(NORMAL_PAYLOAD_SUMMARIES),
            threat_flag=False
        )

def build_fleet_status() -> dict:
    fleet_status = {}
    for target_id, target_ip in TARGET_DATABASE.items():
        state = ATTACK_STATES.get(target_id, {"active": False})
        is_attack = state.get("active", False)
        fleet_status[target_id] = {
            "ip": target_ip,
            "attack_active": is_attack,
            "threat_level": "CRITICAL" if is_attack else "NORMAL",
            "valve_status": state.get("valve") if is_attack else "NOMINAL"
        }
    return fleet_status

async def packet_generation_loop():
    logger.info("[PacketEngine] Starting continuous network packet simulation")
    while True:
        for target_id in TARGET_DATABASE.keys():
            try:
                packet = generate_network_packet(target_id)
                PACKET_LOGS.append(packet)

                state = ATTACK_STATES.get(target_id, {"active": False})
                if state.get("active", False):
                    temp_sample = round(state.get("temp", 94.5) + random.uniform(-1, 1), 1)
                    pressure_sample = round(state.get("pressure", 78.2) + random.uniform(-1, 1), 1)
                else:
                    temp_sample = round(72 + random.uniform(-3, 12), 1)
                    pressure_sample = round(40 + random.uniform(-5, 15), 1)

                TELEMETRY_HISTORY[target_id].append({
                    "timestamp": packet.timestamp.split(' ')[1][:8],
                    "temperature": temp_sample,
                    "pressure": pressure_sample
                })
            except Exception as ex:
                logger.error(f"[PacketEngine] Error generating packet for {target_id}: {ex}")
        await asyncio.sleep(1.5)

async def dashboard_broadcast_loop():
    logger.info("[DashboardBroadcast] Starting 1s broadcast loop")
    while True:
        await asyncio.sleep(1)
        if not DASHBOARD_CLIENTS:
            continue

        message = json.dumps({
            "type": "dashboard_update",
            "packet_logs": [p.model_dump() for p in list(PACKET_LOGS)],
            "fleet_status": build_fleet_status(),
            "telemetry_history": {
                target_id: list(history)
                for target_id, history in TELEMETRY_HISTORY.items()
            }
        })

        dead_clients = set()
        for client in list(DASHBOARD_CLIENTS):
            try:
                await client.send_text(message)
            except Exception:
                dead_clients.add(client)
        DASHBOARD_CLIENTS.difference_update(dead_clients)

@app.on_event("startup")
async def start_background_tasks():
    asyncio.create_task(packet_generation_loop())
    asyncio.create_task(dashboard_broadcast_loop())

def format_scan_output(audit_result: dict) -> str:
    ip = audit_result['ip']
    status = audit_result['status']
    
    # Only show the red threat banner if a specifically CRITICAL flaw is found
    has_critical = any("CRITICAL" in w for w in audit_result["warnings"])

    if status == "ONLINE":
        status_banner = "<color=#FF0055><b>[!] THREAT DETECTED: COMPROMISED</b></color>" if has_critical else "<color=#00FF66><b>[V] STATUS: SECURE / NORMAL</b></color>"
    else:
        status_banner = "<color=#FFA500><b>[X] STATUS: OFFLINE / UNREACHABLE</b></color>"

    output_lines = [
        "<color=#00FFFF><b>=== OT SECURITY HUD v3.2 ===</b></color>",
        f"<color=#FFFFFF><b>TARGET IP :</b> {ip}</color>",
        f"{status_banner}",
        ""
    ]

    if audit_result["open_ports"]:
        ports_str = ", ".join(f"{port} ({OT_PORTS[port]})" for port in sorted(audit_result["open_ports"]))
        output_lines.append(f"<color=#FF3333><b>OPEN PORTS:</b>\n{ports_str}</color>")
    else:
        output_lines.append("<color=#00FF66><b>OPEN PORTS:</b> None Detected</color>")

    output_lines.append("")
    output_lines.append("<color=#FFCC00><b>SECURITY ALERTS:</b></color>")
    for warning in audit_result["warnings"]:
        color = "#FF0055" if "CRITICAL" in warning else "#00FF66"
        output_lines.append(f"<color={color}> • {warning}</color>")
    output_lines.append("")
    return "\n".join(output_lines)

def format_isolation_output(ip: str) -> str:
    return "\n".join([
        "<color=#4CAF50><b>=== OT SECURITY HUD v3.2 ===</b></color>",
        f"<color=#B0BEC5><b>TARGET IP :</b> {ip}</color>",
        "<color=#FF9800><b>[!] ACTION: VIRTUAL PATCH APPLIED</b></color>",
        "",
        "<color=#FF9800><b>FIREWALL STATUS:</b>\nPorts 23, 502 Blocked</color>",
        "",
        "<color=#B0BEC5><b>REMEDIATION LOGS:</b></color>",
        "<color=#4CAF50> • Network segment isolated successfully.</color>",
        "<color=#4CAF50> • Threat successfully contained locally.</color>",
        ""
    ])

def format_telemetry_output(telemetry_data: dict) -> str:
    ip = telemetry_data['ip']
    pressure_psi = telemetry_data['tank_pressure_psi']
    temperature_c = telemetry_data['core_temperature_celsius']
    valve_status = telemetry_data['valve_status']
    flow_rate = telemetry_data['flow_rate_lmin']

    temp_color = "#FF0055" if temperature_c > 80 else ("#FFCC00" if temperature_c > 75 else "#00FF66")
    temp_warning = " [!] CRITICAL THRESHOLD" if temperature_c > 80 else (" [⚠] WARNING" if temperature_c > 75 else " [OK]")

    output_lines = [
            "<color=#00E5FF><b>=== OT TELEMETRY HUD v3.2 ===</b></color>",
            f"<color=#00E5FF><b>TARGET IP :</b></color> <color=#FFFFFF>{ip}</color>",
            "<color=#00E5FF><b>[◆] LIVE SENSOR DATA</b></color>",
            "",
            "<color=#00E5FF><b>INDUSTRIAL METRICS:</b></color>",
            f"<color=#00E5FF> • Tank Pressure:</color> <color=#FFFFFF>{pressure_psi} PSI</color>",
            f"<color={temp_color}> • Core Temperature: {temperature_c}°C{temp_warning}</color>",
            f"<color=#00E5FF> • Valve Status:</color> <color=#FFFFFF>{valve_status}</color>",
            f"<color=#00E5FF> • Flow Rate:</color> <color=#FFFFFF>{flow_rate} L/min</color>",
            ""
        ]

    if temperature_c > 80:
        output_lines.extend([
            "<color=#FF0055><b>SYSTEM ALERT:</b></color>",
            "<color=#FF3333> • Temperature exceeds safe operating range.</color>",
            "<color=#FF3333> • Recommend: Reduce system load or increase cooling.</color>",
            ""
        ])

    output_lines.append("<color=#00FF66> • Data retrieved from PLC successfully.</color>\n")
    return "\n".join(output_lines)

@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    await websocket.accept()
    UNITY_CLIENTS.add(websocket)
    logger.info(f"[WebSocket] Client connected: {websocket.client}")
    try:
        while True:
            data = await websocket.receive_text()
            payload = json.loads(data)
            target_id = payload.get("target_id")
            action = payload.get("action", "scan")

            if not target_id or target_id not in TARGET_DATABASE:
                await websocket.send_text(f"ERROR: Unknown target_id '{target_id}'")
                continue

            target_ip = TARGET_DATABASE[target_id]
            if action == "isolate":
                # Actually kill the attack state in the backend memory
                if target_id in ATTACK_STATES:
                    ATTACK_STATES[target_id]["active"] = False
                    logger.info(f"[Remediation] Attack cleared for {target_id} via AR Unity client")
                
                await websocket.send_text(format_isolation_output(target_ip))
            elif action == "telemetry":
                t_data = await asyncio.to_thread(get_ot_telemetry, target_ip, target_id)
                await websocket.send_text(format_telemetry_output(t_data))
            else:
                audit_result = await audit_vulnerability(target_ip, target_id)
                await websocket.send_text(format_scan_output(audit_result))
    except WebSocketDisconnect:
        logger.info(f"[WebSocket] Client disconnected")
    finally:
        UNITY_CLIENTS.discard(websocket)

@app.websocket("/ws/dashboard")
async def dashboard_websocket_endpoint(websocket: WebSocket):
    await websocket.accept()
    DASHBOARD_CLIENTS.add(websocket)
    logger.info(f"[DashboardWebSocket] Client connected: {websocket.client}")
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        logger.info("[DashboardWebSocket] Client disconnected")
    finally:
        DASHBOARD_CLIENTS.discard(websocket)

@app.post("/set-attack/{target_id}")
async def set_attack(target_id: str, payload: AttackPayload):
    if target_id not in ATTACK_STATES:
        return {"error": f"Unknown target_id '{target_id}'"}
    
    ATTACK_STATES[target_id] = payload.dict()
    logger.info(f"[SetAttack] Updated target_id={target_id} state: {payload.dict()}")
    return {"target_id": target_id, "state": payload.dict()}

@app.post("/api/isolate/{target_id}")
async def api_isolate(target_id: str):
    if target_id not in TARGET_DATABASE:
        return {"error": f"Unknown target_id '{target_id}'. Valid IDs: {list(TARGET_DATABASE.keys())}"}

    target_ip = TARGET_DATABASE[target_id]

    if target_id in ATTACK_STATES:
        ATTACK_STATES[target_id]["active"] = False

    logger.info(f"[API] Isolation triggered via dashboard for {target_id} ({target_ip})")

    isolation_message = format_isolation_output(target_ip)

    dead_clients = set()
    for client in list(UNITY_CLIENTS):
        try:
            await client.send_text(isolation_message)
        except Exception:
            dead_clients.add(client)
    UNITY_CLIENTS.difference_update(dead_clients)

    return {
        "target_id": target_id,
        "ip": target_ip,
        "status": "isolated",
        "message": "Virtual patch applied. Ports 23/502 blocked. Attack simulation cleared."
    }


# ============================================================================
# REAL MODBUS TCP ENDPOINTS (Optional PLC Integration)
# These endpoints allow direct read/write to a live OpenPLC or industrial
# device on the network. Used by the OTGatewayClient (C# Unity script) for
# live telemetry display and Modbus-based attack simulation.
# If no PLC is reachable, these return graceful error responses.
# ============================================================================

@app.get("/telemetry/{target_id}")
async def get_live_telemetry(target_id: str):
    """
    Read live telemetry from the given target via Modbus TCP.
    Returns {"core_temp": int, "tank_pressure": int} on success.
    Falls back gracefully if the target is unreachable or unknown.
    """
    if target_id not in TARGET_DATABASE:
        return {
            "error": f"Unknown target_id '{target_id}'. Valid IDs: {list(TARGET_DATABASE.keys())}",
            "core_temp": None,
            "tank_pressure": None
        }
    return read_modbus_telemetry(target_id)


class ModbusAttackPayload(BaseModel):
    """
    Payload for triggering a real Modbus write attack.
    Forces the target's core temperature register to a specified value.
    """
    new_temp: int


@app.post("/attack/{target_id}")
async def launch_modbus_attack(target_id: str, payload: ModbusAttackPayload):
    """
    Trigger a real Modbus write attack against the given target: force its
    core temp register to an arbitrary value. Simulates an unauthorized
    SCADA command. Returns success/failure status.
    """
    if target_id not in TARGET_DATABASE:
        return {
            "status": "failed",
            "message": f"Unknown target_id '{target_id}'. Valid IDs: {list(TARGET_DATABASE.keys())}"
        }

    client = get_modbus_client(target_id)
    if not client:
        return {
            "status": "failed",
            "message": f"Modbus unavailable. {target_id} unreachable."
        }

    try:
        response = client.write_register(address=0, value=payload.new_temp)
        if response.isError():
            return {
                "status": "failed",
                "message": f"Modbus write failed for address 0. Check PLC permissions."
            }
        logger.warning(f"[ModbusAttack] {target_id}: core temperature forced to {payload.new_temp}°C")
        return {
            "status": "success",
            "message": f"Core temperature on {target_id} successfully compromised. Forced to {payload.new_temp}°C."
        }
    except Exception as ex:
        logger.error(f"[ModbusAttack] Write exception for {target_id}: {ex}")
        return {
            "status": "failed",
            "message": f"Modbus write exception: {str(ex)}"
        }
    finally:
        if client:
            client.close()


DASHBOARD_HTML = """
<!DOCTYPE html>
<html lang="en" class="dark">
<head>
<meta charset="UTF-8">
<title>OT SOC Dashboard</title>
<script src="https://cdn.tailwindcss.com"></script>
<script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
<script src="https://cdn.jsdelivr.net/npm/chartjs-plugin-annotation@2.2.1"></script>
<style>
  @import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;700&display=swap');
  body { font-family: 'JetBrains Mono', monospace; background-color: #0f172a; color: #e2e8f0; }
  .glass-panel { background: rgba(30, 41, 59, 0.7); backdrop-filter: blur(10px); border: 1px solid #334155; }
  .glow-red { box-shadow: 0 0 15px rgba(255, 0, 85, 0.5); border-color: #ff0055; }
  .glow-green { box-shadow: 0 0 10px rgba(0, 255, 102, 0.2); border-color: #00ff66; }
  ::-webkit-scrollbar { width: 6px; }
  ::-webkit-scrollbar-thumb { background: #334155; border-radius: 3px; }
</style>
</head>
<body class="p-6 h-screen flex flex-col overflow-hidden">

  <!-- Header -->
  <header class="flex justify-between items-center pb-4 border-b border-slate-700 mb-6">
    <h1 class="text-2xl font-bold text-cyan-400 tracking-widest">=== OT SECURITY OPERATIONS CENTER v3.2 ===</h1>
    <div class="flex items-center gap-4">
      <span class="text-slate-400 text-sm">SYSTEM STATUS: <span class="text-cyan-400">MONITORING</span></span>
      <span id="conn-status" class="px-3 py-1 rounded-full text-xs font-bold bg-slate-800 text-slate-400 border border-slate-600">CONNECTING...</span>
    </div>
  </header>

  <!-- Fleet Overview -->
  <div id="fleet-container" class="grid grid-cols-3 gap-6 mb-6"></div>

  <!-- Main Panels -->
  <div class="flex gap-6 h-full min-h-0">
    
    <!-- Packet Feed -->
    <div class="glass-panel rounded-lg p-4 flex-1 flex flex-col min-w-0">
      <h2 class="text-cyan-400 font-bold mb-4">LIVE PACKET INSPECTION (DPI)</h2>
      <div class="overflow-y-auto flex-1 pr-2">
        <table class="w-full text-xs text-left">
          <thead class="text-slate-400 sticky top-0 bg-slate-900">
            <tr>
              <th class="pb-2">Time</th>
              <th class="pb-2">Src IP</th>
              <th class="pb-2">Dst IP</th>
              <th class="pb-2">Protocol</th>
              <th class="pb-2">Function</th>
              <th class="pb-2">Payload Details</th>
            </tr>
          </thead>
            <tbody id="log-body" class="divide-y divide-slate-800"></tbody>
        </table>
      </div>
    </div>

    <!-- Telemetry Chart -->
    <div class="glass-panel rounded-lg p-4 w-[500px] flex flex-col">
      <h2 class="text-cyan-400 font-bold mb-4">TARGET 02: TELEMETRY TRENDS</h2>
      <div class="flex-1 relative">
        <canvas id="telemetryChart"></canvas>
      </div>
    </div>

  </div>

<script>
  // Chart.js Setup
  const ctx = document.getElementById('telemetryChart').getContext('2d');
  const chart = new Chart(ctx, {
    type: 'line',
    data: {
      labels: [],
      datasets: [
        { label: 'Core Temp (°C)', borderColor: '#ffcc00', backgroundColor: 'rgba(255, 204, 0, 0.1)', data: [], yAxisID: 'y' },
        { label: 'Pressure (PSI)', borderColor: '#00ffff', backgroundColor: 'rgba(0, 255, 255, 0.1)', data: [], yAxisID: 'y1' }
      ]
    },
    options: {
      responsive: true, maintainAspectRatio: false,
      animation: false,
      scales: {
        x: { display: false },
        y: { type: 'linear', display: true, position: 'left', min: 0, max: 120, grid: { color: '#334155' } },
        y1: { type: 'linear', display: true, position: 'right', min: 0, max: 100, grid: { drawOnChartArea: false } }
      },
      plugins: {
        annotation: {
          annotations: {
            line1: { type: 'line', yMin: 80, yMax: 80, borderColor: '#ff0055', borderWidth: 2, borderDash: [5, 5] }
          }
        }
      }
    }
  });

  const fleetContainer = document.getElementById('fleet-container');
  const logBody = document.getElementById('log-body');
  const connStatus = document.getElementById('conn-status');

  function renderFleet(fleetStatus) {
    fleetContainer.innerHTML = '';
    Object.entries(fleetStatus).forEach(([targetId, info]) => {
      const isCritical = info.attack_active;
      const cardClass = isCritical ? 'glow-red' : 'glow-green';
      const badgeClass = isCritical ? 'bg-red-500 text-white' : 'bg-green-500 text-black';
      
      fleetContainer.innerHTML += `
        <div class="glass-panel ${cardClass} rounded-lg p-5 flex flex-col justify-between h-full">
          <div>
            <div class="flex justify-between items-start mb-3">
              <h2 class="text-lg font-bold">${targetId}</h2>
              <span class="px-2 py-1 rounded text-[10px] font-bold tracking-wider ${badgeClass}">${info.threat_level}</span>
            </div>
            <p class="text-sm text-slate-400 mb-1">IP: <span class="text-slate-200">${info.ip}</span></p>
            <p class="text-sm text-slate-400 mb-4">Valve: <span class="${isCritical ? 'text-red-400' : 'text-green-400'}">${info.valve_status}</span></p>
          </div>
          <button onclick="isolateTarget('${targetId}')" 
            class="w-full py-2 rounded text-xs font-bold tracking-widest transition-colors ${isCritical ? 'bg-red-600 hover:bg-red-500 text-white' : 'bg-slate-700 text-slate-500 cursor-not-allowed'}" 
            ${!isCritical ? 'disabled' : ''}>
            ${isCritical ? 'EMERGENCY ISOLATE' : 'SYSTEM SECURE'}
          </button>
        </div>
      `;
    });
  }

  function renderPacketLogs(logs) {
    logBody.innerHTML = '';
    logs.slice().reverse().forEach(pkt => {
      const isThreat = pkt.threat_flag;
      const rowClass = isThreat ? 'text-red-400 bg-red-900/20' : 'text-slate-300';
      logBody.innerHTML += `
        <tr class="${rowClass}">
          <td class="py-2">${pkt.timestamp.split(' ')[1] || pkt.timestamp}</td>
          <td class="py-2">${pkt.source_ip}</td>
          <td class="py-2">${pkt.dest_ip}</td>
          <td class="py-2">${pkt.protocol}</td>
          <td class="py-2">${pkt.function_code}</td>
          <td class="py-2 font-bold">${pkt.payload_summary}</td>
        </tr>
      `;
    });
  }

  function updateChart(history) {
    const targetData = history['QR_Target_02'] || [];
    chart.data.labels = targetData.map(d => d.timestamp);
    chart.data.datasets[0].data = targetData.map(d => d.temperature);
    chart.data.datasets[1].data = targetData.map(d => d.pressure);
    chart.update();
  }

  function isolateTarget(targetId) {
    fetch(`/api/isolate/${targetId}`, { method: 'POST' })
      .catch(err => console.error('Isolation request failed:', err));
  }

  function connect() {
    const proto = window.location.protocol === 'https:' ? 'wss' : 'ws';
    const ws = new WebSocket(`${proto}://${window.location.host}/ws/dashboard`);

    ws.onopen = () => {
      connStatus.textContent = 'LIVE';
      connStatus.className = 'px-3 py-1 rounded-full text-xs font-bold border glow-green bg-green-500/10 text-green-400';
    };

    ws.onmessage = (event) => {
      const msg = JSON.parse(event.data);
      if (msg.type === 'dashboard_update') {
        renderFleet(msg.fleet_status);
        renderPacketLogs(msg.packet_logs);
        updateChart(msg.telemetry_history);
      }
    };

    ws.onclose = () => {
      connStatus.textContent = 'DISCONNECTED';
      connStatus.className = 'px-3 py-1 rounded-full text-xs font-bold border glow-red bg-red-500/10 text-red-400';
      setTimeout(connect, 2000);
    };
  }

  connect();
</script>
</body>
</html>
"""

@app.get("/dashboard", response_class=HTMLResponse)
async def get_dashboard():
    return HTMLResponse(DASHBOARD_HTML)

@app.get("/")
async def get():
    return HTMLResponse("<h1>AR OT Scanner Backend Online</h1><p><a href='/dashboard'>Go to SOC Dashboard</a></p>")

if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=8000, log_level="info")