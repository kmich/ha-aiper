# Changelog

## [Unreleased]

## [2.2.5] - 2026-12-26

### Fixed

- The Surfer S2 now shows **Charging**, with **Running** off, while it charges
  by cable, instead of "Returning". It reports Idle shortly before the battery
  reaches 100%, so **Charging** can turn off early. Reported and fixed by
  [@spenceh14](https://github.com/spenceh14) in
  [#95](https://github.com/kmich/ha-aiper/issues/95) and
  [#96](https://github.com/kmich/ha-aiper/pull/96).
- Surfer S2 **Current cleaning time** reads 0 while the cleaner is idle or
  charging instead of counting up for hours.
  [#95](https://github.com/kmich/ha-aiper/issues/95)

Both changes are based on Home Assistant readings from an S2. The updated
version has not yet been verified on S2 hardware.

## [2.2.4] - 2026-12-24

### Fixed

- The Scuba S1 Pro now shows **Cleaning**, with **Running** and **In water** on,
  while it cleans under water. It loses Wi-Fi there and its last report says
  Idle, so Home Assistant infers the clean from the active cleaning mode in that
  report. The state clears when the cleaner reconnects, or four hours after the
  report. A cleaner that finishes but stays offline can therefore show
  **Cleaning** for longer than it ran. Not yet verified on S1 Pro hardware.
  [#92](https://github.com/kmich/ha-aiper/issues/92)

## [2.2.3] - 2026-12-22

### Fixed

- The Scuba S1 Pro now shows **Charging** below 100% and **Charged** at 100%
  when it reports dock status `2`. **Running** is off in both cases. When the
  battery level is unavailable, the status shows **Docked**.
  [#92](https://github.com/kmich/ha-aiper/issues/92)

## [2.2.2] - 2026-12-05

### Fixed

- The Scuba S3 Status sensor now shows **Powering off** when the cleaner
  reports code `11` before automatic shutdown. [#59](https://github.com/kmich/ha-aiper/issues/59)

## [2.2.1] - 2026-12-01

### Fixed

- The Scuba S3 Mode sensor and cleaning-mode select call mode `1` **Auto**,
  as the Aiper app and the S3 cleaning history do, instead of "Smart". One run
  no longer shows as Smart on the Mode sensor and Auto in Last cleaning mode.
  Automations that select "Smart" on an S3 must use "Auto" instead. Other
  Scuba models keep "Smart". Reported by
  [@toddc1976](https://github.com/toddc1976) in
  [#59](https://github.com/kmich/ha-aiper/issues/59).
- Scuba S3 cleaning history and the next scheduled clean update shortly after a
  run instead of up to a day later. The S3 is offline under water for its whole
  run and uploads the record once it reaches Wi-Fi, so when it comes back
  online, or is seen to stop running, the integration re-reads its cloud
  history and schedule on up to three five-minute polls. It stops as soon as a
  new run appears. Reconnects after less than ten minutes offline do not
  count. **Refresh metadata** is usually no longer needed, but a record the
  cloud receives later than that still waits for the next reconnect or the
  daily refresh.
  ([#59](https://github.com/kmich/ha-aiper/issues/59)) Not yet verified on S3
  hardware.

## [2.2.0] - 2026-12-01

### Changed

- Development and CI now test against Home Assistant 2026.12 using the official
  `pytest-homeassistant` package, which replaces the retired
  `pytest-homeassistant-custom-component`. The minimum supported Home Assistant
  (2024.12) is still tested. No change to the integration's behavior.

### Fixed

- The Mode sensor shows **Idle** instead of "Mode 0" when a Scuba cleaner has no
  active cleaning task. The Scuba S3 reports mode code `0` on the charger
  (Charging or Charged), and a docked Scuba S1 does the same. The raw value stays
  available as the `code` attribute. The cleaning-mode select never offers or
  sends code `0`, even if a device mode list contains it. Reported by
  [@toddc1976](https://github.com/toddc1976) in
  [#59](https://github.com/kmich/ha-aiper/issues/59) and
  [@ConnorBarrett](https://github.com/ConnorBarrett) in
  [#86](https://github.com/kmich/ha-aiper/issues/86). Not yet verified on S3
  hardware.
- The Scuba S3 **Clean path** select no longer stays unknown until a path is
  picked in Home Assistant. Every five minutes, while MQTT is connected, the
  integration reads the setting from Aiper's cloud using read-only query
  endpoints. It only accepts a reported S-shaped (`0`) or Adaptive (`1`).
  A `-1` "not set" answer keeps the select unknown instead of showing
  S-shaped. This has not been verified on S3 hardware yet.
  ([#86](https://github.com/kmich/ha-aiper/issues/86))

## [2.1.0] - 2026-11-27

### Added

- Optional **Action module problem**, **Cleaning module problem**, and
  **Power module problem** diagnostic binary sensors for the Scuba S3.
  They use fresh MQTT warning reports and the model's live alarm catalog.
  Other warning codes still appear on the overall Warning sensor.
  Thanks to [@toddc1976](https://github.com/toddc1976) for testing and capturing
  the [S3 alarm catalog](https://github.com/kmich/ha-aiper/issues/59#issuecomment-7214190570).

## [2.0.0] - 2026-11-26

### Added

- Reconciled cleaning history across MQTT and REST, with a **Cleaning finished**
  Home Assistant event on Scuba V3 Ultra. Repeated delivery and initial history
  backfill stay quiet.
- Scuba S3 support for its charge states, minute-based runtime, cloud cleaning
  history, and read-only cycle-cleaning schedule. A live S3 capture confirmed
  the history timestamps and durations, run count, and saved schedule.
- Built-in Home Assistant dashboards for cleaners, water monitors, and mixed
  accounts. They display the age of the cleaner's last device report and the
  monitor's own sample. [Dashboard guide](https://github.com/kmich/ha-aiper/blob/v2.0.0/lovelace/README.md)
- Firmware-specific model evidence and an onboarding probe that captures
  cleaning history and MQTT reports with device identifiers redacted.

### Changed

- Replaced the AWS IoT SDK dependency with an asynchronous Home Assistant
  WebSocket MQTT transport. CI now checks strict typing, the minimum supported
  Home Assistant, and a latest-stable setup and unload smoke test.
- Cleaners retain MQTT readings while those observations are current. Fresher
  REST data can take over as the MQTT observations age.

### Fixed

- Retried missing MQTT subscriptions, preserved session-conflict cooldowns,
  and improved reconnect and unload handling.
- Preserved fresh S1 battery readings during partial charging reports and
  reset the S3 runtime when a status-only update stops a run.
- Added Shark controls when a device provides its supported modes after
  discovery, while preserving existing entity IDs.
- Removed signed MQTT URLs and credential material from connection errors.

## [1.9.1] - 2026-11-05

### Changed
- The options flow now reloads the entry itself (`OptionsFlowWithReload`) on Home Assistant 2025.8 and newer, and the separate update listener is only registered on older versions. With both in place, reauth and reconfigure log a deprecation on 2026.11 and fail from 2026.12.
- Manifest declares the integration category (`water.pools_spas`) used by the Home Assistant Marketplace in 2026.11.
- README describes installing from the Marketplace on Home Assistant 2026.11 and newer.

## [1.9.0] - 2026-11-02

### Added
- Support for the Scuba V3 Ultra (`Scuba_V3_Ultra`), whose firmware reports
  live state and settings through `*Report` shadow sections instead of a
  `Machine` section. Fixes status/battery/in-water/water-temperature staying
  stuck or unavailable, and adds read-only entities (next scheduled clean,
  battery health/voltage/current/power, debris basket status, last cleaning
  result, per-board OTA firmware, and other device settings as diagnostics)
  (#56).

## [1.8.1] - 2026-10-03

### Added
- Promoted integration to Home Assistant **Gold** quality scale (`quality_scale: "gold"`).
- Dynamic device discovery: devices added to the Aiper account after setup are now automatically discovered and registered across all platforms during coordinator polling without reloading the integration (`dynamic-devices`).
- Centralized icon translations in `icons.json` for all entity platforms (`icon-translations`).
- Added `suggested_display_precision` across numeric and analog sensors (pH: 2, temperature: 1, ORP/EC/TDS: 0, cleaning runtime/duration: 1).
- Standardized water conductivity sensor unit to `µS/cm`.

### Changed
- Achieved Platinum-tier strict type checking (`mypy --strict`) compliance across `custom_components/aiper` (`strict-typing`).

### Fixed
- Fixed event loop policy initialization on Windows when running `tools/aiper_probe.py` on Python 3.14 (`WindowsSelectorEventLoopPolicy` compatibility).

## [1.8.0] - 2026-09-25

### Security
- Diagnostics no longer expose the account email through the entry title, and
  now partially redact the username, device serial numbers (keys, values and
  MQTT topics) and the Cognito identity.
- Logs no longer contain full serial numbers or the account email at any
  level (serials are shortened, including inside MQTT topics and logged
  command/MQTT-debug payloads), and INFO and above no longer contain device
  payloads or the AWS IoT endpoint; routine connection and setup messages
  moved to DEBUG.
- The model-onboarding probe (`tools/aiper_probe.py`) now shortens serial
  numbers in its public bundle and in every run-directory file; only `list`
  still prints full serials, since you pass one back with `--sn`.

### Fixed
- A 401/403 response to the login request no longer recurses into login()
  until `RecursionError` (hundreds of login attempts per setup retry). The
  OpenID fetch made during login can no longer re-enter login either.
- Per-device `zoneId` overrides are scoped to their own request, so concurrent
  requests for devices in different time zones no longer leave the session
  header stuck on another device's zone. The default `zoneId` is now Home
  Assistant's configured time zone instead of `Europe/Athens`.
- A password that stops working after setup now opens Home Assistant's
  re-authentication flow instead of failing every poll with an error log.
- Re-authentication success no longer shows an untranslated message.
- MQTT push updates no longer restart the REST poll timer, so a chatty device
  cannot postpone polling and the metadata refresh indefinitely.
- When the REST device list fails for three polls in a row while MQTT is also
  down, entities become unavailable instead of presenting cached data as
  current; `Last Cloud Update` only advances on a successful REST refresh.
- tzdata is loaded in an executor instead of blocking the event loop.
- The MQTT message callback is called once with a single `(sn, payload)`
  signature instead of through a `TypeError` fallback on every message.
- An MQTT payload that is a bare JSON value (not an object) is ignored instead
  of raising inside the event loop.
- The one-time registry migration no longer fails on Home Assistant 2024.12
  when a duplicate select already holds the canonical unique ID.

### Changed
- All entities use `has_entity_name` with translation keys; the entity names
  and service errors are translated in all nine languages, and every
  translation file now covers every string. Existing entity IDs are unchanged.
- Config entries migrate to version 1.2: the unique ID becomes the lower-cased
  username (so `User@Example.com` and `user@example.com` are one account), and
  the legacy entity-registry cleanup runs once instead of on every startup.
- New **Reconfigure** step to change the region or password.
- REST retries are classified by exception type instead of error text;
  `get_devices()` raises on failure instead of returning an empty list; HTTP
  401/403 during setup maps to "invalid credentials".
- Command discovery for models without a verified contract remembers the
  REST/AT variant that worked per model (persisted across restarts), stops on a
  session conflict, and does not repeat a failed sweep for six hours (it could
  previously send up to 144 paced requests per clean-path change).
- `PARALLEL_UPDATES` is declared for every platform.
- The integration now meets Home Assistant's **Silver** quality scale:
  every rule is tracked in `quality_scale.yaml`, and line coverage is 99.5%
  overall and at least 98% in every module (CI enforces 95% per module).
  The manifest declares `loggers`, and `hacs.json` declares Home Assistant
  2024.12 as the minimum.

### Internal
- `api.py` is a facade over `api_rest.py` (session, REST, Cognito),
  `api_mqtt.py` (AWS IoT channel) and `api_commands.py` (model-aware settings).
- Scuba S1 lifecycle heuristics moved to `s1_reconciliation.py`.
- Shared `AiperEntity` / `AiperControlEntity` base classes in `entity.py`;
  duplicated helpers (integer coercion, clean-path parsing, controller command
  handling) collapsed; unused blocking MQTT transport methods removed.
- Diagnostics use public `diagnostics()` methods instead of private attributes.
- Tests build real coordinators instead of bypassing `__init__`, run against
  Home Assistant 2026.9 (Python 3.14) and the 2024.12 minimum (Python 3.12),
  and enforce coverage in CI (95% total and per module). `validate.yml`
  merged into `ci.yml`; branch-tracking hassfest/HACS actions are pinned to
  commits.
- Unused and unreachable code removed (`get_clean_path`, `get_device`,
  `_merge_static_metadata`, and several `try` blocks around code that cannot
  raise).

## [1.7.0] - 2026-09-11

### Added
- Added a reusable, capability-gated Estimated Cleaning Time duration sensor.
  It is enabled initially only for `Scuba_S1_2025`, whose runtime units,
  lifecycle timer, reset, charging, and stale-report behavior have been
  physically validated. It anchors to the separate raw Current Cleaning Time
  sensor and advances locally once per minute only while normalized state is
  Cleaning/running/not charging; changed cloud samples correct the estimate
  immediately, while unchanged stale snapshots do not suppress progression.
  The estimator restores across Home Assistant restarts only when Cleaning is
  still authoritative and resets to zero otherwise. If Aiper remains falsely
  latched at Cleaning after the physical robot stops, the estimate can continue
  until a newer lifecycle report arrives. The same mechanism can be enabled
  for other Aiper robots after their runtime and lifecycle semantics are
  validated; no other model profile changes in this release.

## [1.6.0] - 2026-09-07

### Added
- Scuba V3 (`Scuba_V3`) capability profile, onboarded from community reports
  (issues #38 and #49). `MODEL_STATUS_SEMANTICS["scuba_v3"]` maps
  `machineStatus` 2 to Charging and 3 to Charged (the same deviation as the S3,
  corroborated by power-meter measurements in #38), so the charging state is no
  longer shown as "Returning". The water-temperature entity is dropped (no
  `temp` in the shadow). The cleaning-mode options remain the generic Scuba set
  pending a capture of the V3's real mode command IDs. Seeded fixture and
  profile regression tests included.

### Fixed
- Persisted the last confirmed `Scuba_S1_2025` clean-path preference across
  integration restarts. S1 path and mode queries now also run on an independent
  five-minute timer, so frequent MQTT push updates cannot postpone them by
  continually resetting the general coordinator refresh. The persistence and
  independent capability-refresh pattern can support other models once their
  query contracts and timing have been verified; this release enables it only
  for the hardware-validated S1 profile.
- Fixed S1 path/mode capability refreshes briefly republishing stale cached
  lifecycle values over newer MQTT state. Capability refreshes now update only
  their path and mode fields, preserving current status, battery, water state,
  and runtime.
- Preserved a newly confirmed `Scuba_S1_2025` Cleaning start across delayed
  redundant MQTT Idle/zero snapshots. A model-gated 15-second settling window
  protects only coherent Cleaning reports with wet or positive-runtime
  evidence; Parked and Charging still stop the cycle immediately, a later
  uncorrelated Idle remains allowed, and explicitly older timestamped Idle
  snapshots remain stale. Other Aiper models are unchanged.
- Suppressed an observed Scuba S1 MQTT lifecycle replay where redundant cloud
  topics briefly republished an older Cleaning snapshot immediately after a
  Parked or Charging report. The narrow two-second guard is enabled only for
  `Scuba_S1_2025`, preserves the newer terminal state and battery/runtime/water
  fields, and does not block a later genuine cleaning start.

## [1.5.0] - 2026-09-06

### Added
- Scuba P1 Pro (`Scuba_P1_Pro`) capability profile, onboarded from a community
  diagnostics bundle (issue #45): mode select, clean path, in-water, and
  roller-brush plus MicroMesh maintenance, with no water-temperature entity
  (the device shadow carries no `temp`). Uses the default status encoding and
  the generic Scuba mode map pending hardware verification. Seeded fixture and
  profile regression test included.

### Fixed
- Live state reconciliation now tracks per field which source (MQTT shadow or
  REST device list) last set `running`, `status`, `charging`, and `mode`. A
  fresh REST value takes over once the MQTT evidence for that field is older
  than two polling intervals, so a stale shadow can no longer mask a newer REST
  status indefinitely (observed on Scuba S1: a real "Cleaning" hidden for hours
  behind an older MQTT "Idle"). An explicit REST charging correction still
  applies on the next poll rather than waiting out that window.
- A cleaner that is still reporting a live cleaning status now keeps that status
  while its cloud "online" flag is false, instead of showing "Offline";
  a non-running offline cleaner is unchanged.
- Scuba S1: a charging report that omits `in_water` or replays the stale
  submerged value from the finished run is now treated as dry.

### Diagnostics
- Config-entry diagnostics gain a `field_sources` block: the source and age of
  the last `running` / `status` / `charging` / `mode` update per device, with
  no values, for debugging state reconciliation.

### Documentation
- The README and HACS info page now point to the companion
  [ha-aiper-card](https://github.com/kmich/ha-aiper-card) Lovelace cards
  (cleaner status/controls and HydroComm water-quality gauges), installable as a
  HACS Dashboard custom repository.

## [1.4.0] - 2026-09-01

### Added
- New per-account **Aiper Cloud** service device exposing connection health as
  entities: `binary_sensor` "Cloud Connected" (connectivity), `sensor`
  "Connection State" (enum, with reconnect/reject counters as attributes), and
  `sensor` "Last Cloud Update" (timestamp of the last successful poll). These
  make "cleaner went offline" automations possible and self-document bug
  reports.
- Explicit MQTT connection-status tracker (`connection.py`): a single
  authoritative `ConnectionState` (INITIALIZING / CONNECTING / CONNECTED /
  DISCONNECTED / RECONNECTING / CREDENTIALS_STALE / FATAL) that the API client
  reports transitions into. Diagnostics now read this one object instead of
  scraping scattered private attributes (the class of bug fixed in v1.3.1).
- Repairs: an unrecognized device model now raises a Home Assistant repair
  issue linking the model-onboarding guide, cleared automatically once the
  model is recognized. A rejected login now triggers the reauth flow instead
  of looping setup retries.
- Model onboarding pipeline: `python tools/aiper_probe.py bundle` emits one
  redacted, paste-ready payload bundle, and `tools/fixture_from_probe.py` turns
  it into a test fixture plus a profile stub. Seeded `tests/fixtures/models/`
  for the supported models with a parametrized regression test.
- Cassette-based REST/credential replay test harness (`tests/replay.py`,
  `tests/cassettes/`) covering regional API variance, including the
  `getOpenIdToken`-without-`tokenDuration` and Cognito-4xx-recovery paths.

### Changed
- Internal refactor (no behavior change): payload parsers and metadata-merge
  helpers moved from `coordinator.py` (1762 -> ~1190 lines) into
  `coordinator_parsing.py`; pure value coercers moved from `state.py` into
  `state_common.py`.

## [1.3.1] - 2026-08-31

### Fixed
- Fixed config-entry diagnostics reading from a storage location the integration stopped writing to as of v1.2.0, so `mqtt_connected` and the MQTT signing/reconnect counters always read wrong on a live install regardless of actual connection state. Diagnostics now read from the current runtime location. Thanks to @shauneb for catching this on a live install and @rellerton for the fix.
- Fixed OpenID token renewal for regions/devices whose `getOpenIdToken` response omits `tokenDuration`, where the integration had no way to know the cached token had gone stale until Cognito rejected it — and previously had no way to recover from that rejection. A Cognito 4xx now triggers one bounded OpenID refresh and retry. Validated with a 24-hour HydroComm soak test across AWS IoT's WebSocket connection boundary.

## [1.3.0] - 2026-08-30

### Added
- Added hardware-verified `Scuba_S1_2025` clean-path support using the official
  app's `AT+AUTO?` query and `AT+AUTO=0/1` set contract. This model no longer
  uses speculative REST, shadow, or fallback command variants for clean path.
- Added the app-derived `Scuba_S1_2025` cleaning-mode profile: Auto, Floor,
  Wall, and Scheduled. The S1 now queries with `AT+MODE?`, writes only the
  corresponding `AT+MODE=1/2/3/5` commands, and no longer exposes Waterline.
- Added bounded S1 clean-path write confirmation so stale immediate readback
  cannot briefly revert a newly acknowledged selection in Home Assistant.
- Added an explicit S1 capability profile that retains the observed MicroMesh
  consumable while suppressing unsupported temperature, charge-type, roller,
  tread, and propeller entities. Thanks to @rellerton for the hardware
  verification that made S1 support possible.

### Fixed
- Fixed `Scuba_S1_2025` post-cycle charging reconciliation. A fresh REST
  charging status now supersedes an hours-old MQTT Cleaning/Wet report and
  coherently reports Charging, Not running, Dry, Mode 0, and zero active
  cleaning runtime, but a fresher MQTT report showing the device still
  actively cleaning is never overridden by a stale REST snapshot. If explicit
  status is absent, three increasing battery samples spanning at least two
  minutes may provide the same fallback only when no newer MQTT Machine
  report exists. Diagnostics identify the trigger used. Other device models
  retain the existing MQTT precedence.
- Fixed the S1 flipping from Wet to Dry when a fresh REST poll reports Cleaning
  together with a stale `in_water=0`. For this model, active Cleaning is always
  Wet. Observed status 10 represents parking underwater and remains Wet when
  REST omits a newer water-state report.
- Fixed MQTT reconnection after AWS credential expiry (#27). AWS Cognito
  credentials are temporary (~55 min); the MQTT client previously couldn't
  refresh them, so once they expired the connection could go down and never
  come back. The credential signer now reads a non-blocking snapshot kept
  current by the coordinator, and a watchdog forces a full reconnect —
  including resubscribing any device that never got subscribed in the first
  place — if the connection stays down past a grace period. Entity setup no
  longer waits on MQTT to connect, and a slow reconnect attempt no longer
  delays the REST polling that keeps working while MQTT is down. Diagnostics
  now read the current config-entry runtime location, and a Cognito 4xx
  triggers one bounded OpenID refresh/retry for regions that omit an OpenID
  expiry duration.

## [1.2.4] - 2026-08-06

### Fixed
- Fixed Scuba S3 reporting charging as "Returning" and full charge as "Charging". On Scuba S3 firmware V3.0.0 the device reports status code `2` for the entire charge and switches to `3` only once the battery reaches 100%, which left `binary_sensor.charging` inverted — off while charging, on when full. Status codes are now interpreted per model, so `binary_sensor.charging` is on throughout the charge, the status sensor reads "Charging" then "Charged", and `binary_sensor.running` no longer reports on while the robot sits on the charger. Other models keep the existing status encoding unchanged. Thanks to @chriguschneider for the detailed payload captures and the fix.

## [1.2.3] - 2026-07-01

### Fixed
- Fixed HACS release notes layout bug by combining custom release notes with GitHub's `generate_release_notes` format.

## [1.2.2] - 2026-07-01

### Fixed
- Fixed HACS release notes display timing issue by ensuring the GitHub Release is fully built before clients poll the new tag.

## [1.2.1] - 2026-07-01

### Fixed
- Fixed empty release notes in HACS UI by dynamically injecting CHANGELOG.md snippets into GitHub Release tags.

## [1.2.0] - 2026-07-01

### Added
- Added HA 2024.4+ Compliance using `ConfigEntry` typing (`AiperRuntimeData`).
- Added HACS `info.md` with "My Home Assistant" badges for simplified installation.
- Expanded device support: Surfer S2, HydroComm Pro, W2 Series, and Shark are now marked as officially Verified.

### Changed
- Refactored all platform files to remove legacy `hass.data` dictionary access.
- Updated integration Quality Scale to Silver tier compliance.

### Fixed
- Fixed Config Flow handling with proper error class routing (`CannotConnect`, `InvalidAuth`, `SessionConflict`, `InvalidResponse`).
- Fixed helper function `EntityState` object evaluation bugs leading to missing entities and incorrect device names.

## [1.1.0] - 2026-06-21

### Added

- **Adoption & Trust Overhaul** — Complete rewrite of the integration README to clarify cloud dependencies and highlight supported models.
- **Diagnostic Safety** — Added automated GitHub issue templates to guide users in submitting safe, redacted diagnostics for unsupported models.
- **Entity UX** — Disabled low-value telemetry sensors by default to declutter new user dashboards.
- **Manual State Recovery** — Added safe per-device buttons for Refresh Shadow, Refresh Metadata, and disabled-by-default Clear Command State.

## [1.0.5] - 2026-06-05

### Fixed

- **HA 2026.6 compatibility** — `OptionsFlowHandler` no longer overrides `__init__` to store `config_entry`; it now uses the native `self.config_entry` property injected by the framework, eliminating a deprecated pattern that would break in a future HA release.

## [1.0.4] - 2026-06-02

### Fixed

- **Surfer S2** — Last Cleaning Duration and Total Cleaning Time sensors now populate correctly for S2 devices whose history API uses `cleanTimeMin` (integer minutes) or related `cleanTimeMinute` / `cleaningTimeMin` / `cleanTimeSec` / `cleanTimeHour` keys. Unit detection is now key-name-aware so no ambiguous heuristic applies to those fields.
- **Surfer S2** — Solar Charging binary sensor now updates from MQTT payloads that send `solarStatus` (camelCase) instead of `solar_status`.
- **All devices** — Stale "Unavailable" consumable entities left over from v0.7.0 (Roller Brush Remaining, Roller Brush Remaining %, MicroMesh Filter Remaining, etc.) are automatically removed from the entity registry on startup. Those entities were replaced by consolidated percent sensors (Roller Brush, MicroMesh Filter, Caterpillar Tread) in a prior refactor; the old registrations persisted and caused the duplicate-entity appearance in the Diagnostics view.
- Added debug-level logging of the raw and parsed cleaning history response to assist future diagnostics.

## [1.0.1] - 2026-05-26

### Fixed

- **Scuba X1** — status and charging sensors no longer flip between Returning/Charging/Idle during normal operation: the REST 5-minute refresh now only overwrites machine state (running, status, charging, mode) when no authoritative MQTT data has been received yet; once MQTT establishes live state those fields are preserved across REST polls.
- **Scuba X1** — REST protection gate corrected: a fallback "Idle" status (produced before the first MQTT shadow arrives) is no longer mistaken for authoritative live state, allowing REST to correctly populate Charging status on startup.

## [1.0.0] - 2026-05-26

### Added

#### HydroComm / W2 Water Quality Monitor Support
- Full MQTT shadow parsing for the HydroComm/W2 device family (HydroComm, HydroComm Pro/Pure, HydroHub, HydroHub Pro, W2 series).
- Water chemistry sensors: pH, ORP, EC, TDS, Free Chlorine (mg/L), Water Quality Score, Water Quality Result. All readings carry a `sample_time` attribute from the shadow payload.
- Probe management: per-probe install status (Installed / Not installed) for probes 1–3 and the ultrasonic sensor, each with `probe_serial`, `usage_time`, and `calibration_time` attributes merged from `W2LifeTime` payloads.
- Charging telemetry: binary Charging and Solar Charging sensors, Charge Type text sensor (Not charging / Charging / Solar charging), Supply Voltage, Solar Voltage, Light Level, Work Current, Charge Current.
- Calibration Status sensor (Idle / In progress).
- HydroComm-specific station status labels: Idle, Active, Charging, Updating, Sleeping, Deep Sleep.
- Alarm/warning decoding: full bitmask decode of `W2AlarmMessage` into readable text (probe install errors, sensor damage, out-of-range readings, battery low, etc.), with individual alarm codes exposed as attributes.
- New capability flags: `CHARGING`, `WATER_QUALITY`, `PROBE_STATUS` used to gate entity publication by device family.
- `include_fn` predicate on binary sensor descriptions so the `running` binary sensor is suppressed for monitor devices.
- Cleaner-only entities (mode, running, clean path, consumables, cleaning history) are automatically hidden for HydroComm devices.

#### General
- `workflow_dispatch` trigger added to CI, Validate, and Release workflows for manual re-runs.

### Fixed

- **Scuba X1** — charging state and mode entity no longer misbehave during charging cycles: status code 3 (`CHARGING`) is now consistently mapped to `charging = True` and the mode entity is suppressed while the cleaner is not running.
- `normalize_device_state` now initialises all HydroComm entity keys to stable `None` states at setup time so Home Assistant creates the entities before the first MQTT shadow report arrives.

## Earlier Development Notes

### Added

- Added repo-level `AGENTS.md` with architecture notes, working rules, and modernization priorities for future agent sessions.
- Added `uv` development tooling with `pyproject.toml` and `uv.lock` for pytest, Ruff, mypy, and Pyright checks.
- Added local Home Assistant development runtime via `docker-compose.yml` and `ha-config/configuration.yaml`.
- Added local Home Assistant brand icons for custom integration and HACS installs.
- Added ws-core-style CI, validation, and tag-triggered release workflows with GitHub-generated release notes.
- Added an Aiper bug report template for versioned, diagnostics-aware issue reports.
- Added pytest coverage for config-flow validation, diagnostics redaction, parser normalization, warning code handling, MQTT push updates, entity publication, command control, and probe helpers.
- Added translation coverage so `strings.json` and the English translation stay synchronized.
- Added a test that keeps discovery-only raw AT commands out of Home Assistant services.
- Added a Surfer S2 propeller maintenance timestamp sensor when the consumables endpoint reports propeller maintenance data.
- Added AWS IoT Device SDK v2 MQTT transport for SigV4 WebSocket notifications.
- Added model-family and capability profiles for Aiper's Scuba X1, Surfer S2, Shark, and unknown devices.
- Added a normalized device-state layer shared by sensors, binary sensors, switches, selects, diagnostics, and tests.
- Added a Surfer S2 Running switch using the verified MQTT AT-command control path.
- Added `metadata_refresh_hours` as the single slow cloud refresh option for device discovery metadata, device info, and consumables.

### Changed

- Documented development commands in `README.md`.
- Expanded the README and HACS display name for installation, configuration, entity, and troubleshooting guidance.
- Expanded `.gitignore` for Python tooling, Home Assistant runtime files, and generated caches.
- Tightened Ruff to the broader `ha_ws_core` lint families and cleaned up the imported code to pass them.
- Normalized parsed Aiper datetime values to UTC-aware datetimes before exposing them to Home Assistant timestamp sensors.
- Cleaned up lint issues surfaced by the new Ruff configuration.
- Gated controls and entities through typed capability profiles so Surfer S2, Scuba, Shark, and unknown devices only expose supported surfaces.
- Replaced the legacy `AWSIoTPythonSDK` dependency with `awsiotsdk`.
- Made MQTT required for live state and command control instead of treating it as optional push support.
- Changed the coordinator to run a slow metadata refresh instead of live REST polling; MQTT-owned state is preserved when cloud metadata is refreshed.
- Updated the integration manifest IoT class to `cloud_push`.
- Switched model-specific entity and select setup to profile capabilities instead of scattered model-name checks.
- Simplified consumables parsing to the probe-backed `/poolRobot/getConsumableList` contract: top-level `data` list, `consumableName`, `id`, and `maintainLastChangeTime`.
- Simplified control availability: controls are unavailable when MQTT is disconnected or the device explicitly reports offline.
- Renamed the Surfer on/off control surface to Running, including the switch unique ID, capability, controller command, and pending-command intent.
- Added short-lived pending intent handling for the Running switch so it does not flip back during device command lag.
- Moved raw-to-entity normalization out of platform modules and into the shared state layer to reduce duplicated fallback logic.
- Trimmed clean-path protocol probing to the currently retained endpoint set and removed redundant one-off wrapper functions.

### Removed

- Removed cleaning-history polling, parsing, sensors, dashboard references, and tests.
- Removed last-cleaning session entities and all-time cleaning count/hour entities.
- Removed REST live-state fallback polling, fast-poll windows, push-primary mode switching, and push reconciliation intervals.
- Removed legacy options for enabling MQTT, REST polling interval, history refresh, consumables refresh, clean-path refresh, and offline command queueing.
- Removed the misleading offline command queue behavior; commands are no longer allowed when a device explicitly reports offline.
- Removed broad consumables fallback wrappers and guessed percent/hour derivations that were not supported by probe evidence.
- Removed MQTT-only entity disable/enable migration code tied to optional MQTT mode.

### Fixed

- Fixed config-flow test scaffolding so tests run through the `uv` managed Python environment.
- Fixed config-flow validation so cloud connection failures are not reported as invalid credentials.
- Fixed config-flow validation so malformed Aiper responses are reported separately from authentication failures.
- Fixed the reauthentication form so its account placeholder is populated with the username being reauthorized.
- Fixed the release preflight so hassfest validates the integration before the local Home Assistant test environment is installed.
- Fixed REST retry exhaustion so repeated transport and retryable server failures stay classified as connection failures.
- Fixed `tools/aiper_probe.py` so `AIPER_REGION` is honored when `--region` is not provided.
- Fixed AWS IoT MQTT connection setup by using the Cognito identity ID as the MQTT client ID required by Aiper's IoT policy.
- Fixed device-info metadata storage to use a normal `payload` key instead of an internal `_payload` key.
