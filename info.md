# Aiper Pool Cleaner & Water Quality Monitor

Bring your Aiper pool cleaner and water quality monitor into Home Assistant. This integration automatically detects and connects to your Aiper cloud account to expose real-time telemetry and safe controls.

## Features
- **Pool Cleaners (Scuba S1, Scuba S3, Scuba X1, Scuba V3 / V3 Ultra, Scuba P1 Pro, Surfer S2, Shark):** Live state, battery, estimated cleaning duration (Scuba S1), cleaning mode controls, clean path preferences, Surfer S2 start/stop, and supported consumable tracking.
- **Water Quality Monitors (HydroComm, W2 Series):** Live pH, ORP (mV), EC (µS/cm), TDS (ppm), Free Chlorine (mg/L), overall Water Quality Score, and bitmask-decoded alarm warnings.
- **Cloud connection health:** An "Aiper Cloud" device with Cloud Connected, Connection State, and Last Cloud Update entities so automations can react when the cloud link drops.
- **Guided recovery:** A Repairs prompt for an unrecognized device model or rejected credentials (at startup or later), instead of the integration failing silently. Region and password can be changed with **Reconfigure**.
- **Dynamic Device Discovery:** New devices added to your account after setup are automatically discovered without reloading.
- **Platinum Quality Scale:** Meets Home Assistant's Platinum quality tier with strict typing, async dependencies, translated entity names, icons, and error handling in 9 languages.

Requires Home Assistant 2024.12 or newer.

## Configuration

To add the integration to Home Assistant, click the button below:

[![Open your Home Assistant instance and start setting up a new integration.](https://my.home-assistant.io/badges/config_flow_start.svg)](https://my.home-assistant.io/redirect/config_flow_start/?domain=aiper)

Alternatively, follow these manual steps:
1. Open **Settings -> Devices & Services**.
2. Select **Add Integration**.
3. Search for **Aiper Pool Cleaner**.
4. Sign in with the Aiper account used by your mobile app.

---
> **Dashboard cards:** the companion [**ha-aiper-card**](https://github.com/kmich/ha-aiper-card) adds purpose-built Lovelace cards for the cleaner and the water quality monitor. Install it in HACS as a **Dashboard** custom repository.
>
> For advanced troubleshooting, security practices, and Lovelace dashboard examples, please view the full documentation on [GitHub](https://github.com/kmich/ha-aiper).


## Recent Changes

### v2.2.5
- Surfer S2: shows **Charging** instead of "Returning" while charging by cable, and Current cleaning time stays at 0 while idle or charging. The update is not yet verified on S2 hardware.

### v2.2.4
- Scuba S1 Pro: shows **Cleaning** while it cleans under water without Wi-Fi, for up to four hours after its last report. Not yet verified on S1 Pro hardware.

### v2.2.3
- Scuba S1 Pro: shows **Charging** or **Charged** on the dock instead of "Returning".

### v2.2.2
- Scuba S3: shows **Powering off** before automatic shutdown.

### v2.2.1
- Scuba S3: mode 1 is labelled **Auto**, matching the Aiper app and cleaning history. Automations that select "Smart" on an S3 must use "Auto".
- Scuba S3: cleaning history and the next scheduled clean update within minutes of the cleaner coming back online, instead of once a day.

### v2.2.0
- Scuba S3: the Clean path select reads its current value from the cloud instead of staying unknown. Not yet verified on S3 hardware.
- Scuba: the Mode sensor shows **Idle** instead of "Mode 0" when no cleaning task is active, and the cleaning-mode select never offers code 0.
- Development and CI now test against Home Assistant 2026.12. Minimum supported Home Assistant is unchanged (2024.12).

### v1.8.1
- Promoted to Home Assistant's **Gold** quality scale (`quality_scale: "gold"`).
- Dynamic device discovery without reloading: devices added to the Aiper account after setup are automatically registered during coordinator polling.
- Centralized entity icon translations in `icons.json`.
- Platinum-tier strict type checking (`mypy --strict`) enforced across `custom_components/aiper`.
- Sensor display precision configured across numeric/analog sensors and standardized water conductivity unit to `µS/cm`.
- Python 3.14 Windows event loop compatibility in `tools/aiper_probe.py`.

### v1.8.0
- Meets Home Assistant's **Silver** quality scale, with translated entity names and errors in 9 languages and a new **Reconfigure** option for region and password.
- Security: diagnostics, logs and the model-onboarding bundle no longer expose your email or full device serial numbers.
- Fixed a login retry loop on rejected credentials, re-authentication after a password change, MQTT pushes postponing cloud polling, and stale data showing as current during outages.
- For models without a verified command format, the integration now remembers the variant that works instead of retrying up to 144 requests per change.
- Requires Home Assistant 2024.12 or newer.

### v1.7.0
- Added a reusable, capability-gated Estimated Cleaning Time duration sensor for `Scuba_S1_2025` that advances once per minute while cleaning and anchors to raw cloud runtime.

### v1.6.0
- Added Scuba V3 (`Scuba_V3`) capability profile, mapped charging status semantics, and stabilized S1 clean-path persistence and capability refreshes.

### v1.5.0
- Added Scuba P1 Pro capability profile, per-field MQTT/REST source-freshness reconciliation, and field_sources diagnostics.
- Added an "Aiper Cloud" device exposing connection health: Cloud Connected, Connection State, and Last Cloud Update.
- Added Repairs issues for unrecognized device models (links the model onboarding guide) and for rejected credentials (triggers re-authentication).
- Added an internal MQTT connection-status tracker so diagnostics report one authoritative connection state, plus a redacted one-command model-onboarding bundle for reporting new hardware.

### v1.3.1
- Fixed config-entry diagnostics reading a stale storage location, so `mqtt_connected` and the signing/reconnect counters always read wrong on a live install.
- Fixed OpenID token renewal for regions whose `getOpenIdToken` response omits `tokenDuration`; a Cognito 4xx now triggers one bounded refresh and retry.

### v1.3.0
- Added hardware-verified `Scuba_S1_2025` clean-path and cleaning-mode support (Auto, Floor, Wall, Scheduled) with a dedicated capability profile.
- Fixed MQTT reconnection after AWS credential expiry: the credential signer now reads a live snapshot and a watchdog forces a full reconnect (including resubscribing) after a grace period.

### v1.2.4
- Fixed Scuba S3 reporting charging as "Returning" and full charge as "Charging", which left the charging sensor inverted. Status codes are now interpreted per model; other models are unchanged.
