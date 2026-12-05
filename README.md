# AR Digital Twin for OT Security

## Architecture Overview
This project bridges physical industrial simulations with Augmented Reality to provide active cybersecurity countermeasures. It exposes spoofed Modbus network data by overlaying localized, real-time machine telemetry onto an AR HUD.

The Three-Tier Pipeline:
1. **Tier 1 (Simulation):** OpenPLC engine running Structured Text logic for an industrial pump, mapped to Modbus TCP.
2. **Tier 2 (Middleware):** Python (FastAPI/pymodbus) backend that polls the PLC and hosts a WebSocket connection. It also executes a "Virtual Patch" to isolate compromised nodes.
3. **Tier 3 (Frontend):** Unity AR application acting as the HMI. It spatially anchors critical alerts over physical machinery, bypassing compromised control room data.

## How to Run the Project
1. **PLC:** Open the `PLC_Logic` folder in OpenPLC Editor, compile the `.st` file, and run it on the OpenPLC web runtime (Port 502).
2. **Middleware:** Navigate to the `Middleware` folder and run `python server.py` to start the translation pipeline (Port 8000).
3. **Attacker:** Run `python modbus_attack.py` to simulate a malicious Modbus write command overriding the critical temperature registers.
4. **AR Client:** Open `AR_Frontend` in Unity, configure the `HTTP_BASE_URL` in `UnifiedOTClient.cs` to your local IP, and press Play.
