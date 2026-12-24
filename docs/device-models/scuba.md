# Scuba

## Scope

This file covers devices classified as the `scuba` family. The family is
detected when a discovered model field such as `model`, `deviceModel`,
`modelName`, or `productName` contains `scuba`.

Most current Scuba-specific behavior in the integration was built around Scuba
X-series observations, especially Scuba X1. It has not been re-verified in the
same live probe pass as Surfer S2.

## Fixture-backed model evidence

Observations cover the listed firmware and capture. Readback confirms a value
returned by the device. A verified write requires sending a change and checking
it with a separate readback.

<!-- model-evidence:start -->
| Model | Main firmware | Feature | Evidence | Source |
| --- | --- | --- | --- | --- |
| Scuba S3 | V1.0.0 | Battery and lifecycle | Observed: Machine reports battery, status, in-water state and minute-based runtime. | [#59](https://github.com/kmich/ha-aiper/issues/59) |
| Scuba S3 | V1.0.0 | Clean path | Readback only: The device returned a current clean-path value. A write followed by independent readback is unverified. | [#59](https://github.com/kmich/ha-aiper/issues/59) |
| Scuba S3 | V1.0.0 | Mode choices | Family default: MQTT reports the active mode, and the integration inherits the Scuba mode choices. Mode `1` is labelled Auto, as in the app and the cloud history. | [#59](https://github.com/kmich/ha-aiper/issues/59) |
| Scuba S3 | V1.0.0 | Cloud history | Observed: The N30 history page and statistics returned the reported run times, durations, and count. | [#59](https://github.com/kmich/ha-aiper/issues/59) and Aiper Android 3.8.0 |
| Scuba S3 | V1.0.0 | Schedule | Observed: The cloud cycle-cleaning plan matched the saved weekdays, start time, and duration. | [#59](https://github.com/kmich/ha-aiper/issues/59) and Aiper Android 3.8.0 |
| Scuba V3 | V5.0.0 | Charging | Observed: Status 2 means charging and status 3 means charged. A power-meter trace corroborates the interpretation. | [#38](https://github.com/kmich/ha-aiper/issues/38) and [#49](https://github.com/kmich/ha-aiper/issues/49) |
| Scuba V3 | V5.0.0 | Clean path | Readback only: A read query returned a clean-path value. A write followed by independent readback is unverified. | [#49](https://github.com/kmich/ha-aiper/issues/49) |
| Scuba V3 | V5.0.0 | Mode choices | Family default: The app shows Auto, AI Patrol and Floor. The integration uses the family mode map pending device command evidence. | [#49](https://github.com/kmich/ha-aiper/issues/49) |
| Scuba V3 Ultra | V1.1.16.4 | Water temperature | Observed: The MQTT WQSReport section reports water temperature. | [#56](https://github.com/kmich/ha-aiper/issues/56) and a maintainer capture |
| Scuba V3 Ultra | V1.1.16.4 | Schedule | Observed: AutomationTaskReport exposes saved schedule entries in the MQTT shadow. | [#57](https://github.com/kmich/ha-aiper/pull/57) and a maintainer capture |
| Scuba V3 Ultra | V1.1.16.4 | Cleaning completion | Observed: FinishTaskReport confirms completion. REST history can enrich or corroborate the same session. | [#72](https://github.com/kmich/ha-aiper/pull/72) and a maintainer capture |
<!-- model-evidence:end -->

### Scuba S3 history and schedules

Issue #59 reports completed runs in the app while the Asia probe returned zero
legacy history records. The online probe captured 25 MQTT messages with the
schedule active. Its shadow contained `Machine`, `NetStat`, `OpInfo`, and `OtaStatus`.
The Android app uses the N30 history page and statistics reads. History
timestamps use UTC milliseconds and durations use seconds. The app displays
the saved cycle-cleaning plan from the cloud and can refresh it from the
device. Home Assistant reads the saved cloud plan with the cleaner's timezone
when discovery provides one.

A live S3 capture matched both run times and rounded durations, the run
count, and the saved schedule. Home Assistant displays **Scheduled** when a
history record identifies a scheduled run and omits cleaning-area details.
In this case the owner reported **Floor** in the app. [Live capture](https://github.com/kmich/ha-aiper/issues/59#issuecomment-7203015536)

The S3 is offline under water and can upload a completed run once it reaches
Wi-Fi again. When an S3 comes back online, or is seen to stop running, Home
Assistant now re-reads its cloud history and schedule on up to three REST polls
and stops once a new run appears. A reconnect while a re-read is already
pending adds no extra reads, and a reconnect only counts after at least ten
minutes offline, so a REST device list and MQTT NetStat that briefly disagree
about `online` cannot trigger repeated reads. The S3 also drops offline while asleep on the
charger, so each wake costs at most three history reads.

On v2.2.1, the owner verified that **Next scheduled clean** advanced from
Thursday to Saturday four minutes after the scheduled start. Thursday's run
appeared in Home Assistant about three minutes after power-on, without a manual
refresh. On Saturday the owner saw the cleaner run, but Aiper's app still
showed the task in progress and both histories still ended with Thursday's run.
[Thursday report](https://github.com/kmich/ha-aiper/issues/59#issuecomment-7392552666)
and [Saturday report](https://github.com/kmich/ha-aiper/issues/59#issuecomment-7432102400)

The owner also observed **Auto** after power-on and **Idle** on the charger
while Status showed **Charging**. With the cleaner out of the water, status
`11` appeared 23–24 seconds before it went offline during automatic shutdown
on two occasions. The S3 Status sensor labels this transition **Powering off**.
[Owner's confirmation](https://github.com/kmich/ha-aiper/issues/59#issuecomment-7432102400)

### Scuba S3 device health

Enable the optional **Action module problem**, **Cleaning module problem**,
and **Power module problem** diagnostic binary sensors on the S3 device page.
They use the cleaner's MQTT warning bits and can indicate several faults at
once. They are unavailable while the device is offline or when its latest
warning report is missing or older than ten minutes.

The live alarm catalog verified the three groups. It had no Perception entries
and included two codes without a matching module on the S3 app screen. Those
codes remain visible on the overall **Warning** sensor. [Live catalog](https://github.com/kmich/ha-aiper/issues/59#issuecomment-7214190570)

## Known

Scuba devices use the normal Aiper account, REST, Cognito, AWS IoT, and shadow
flow used by the integration.

The Scuba profile currently enables these capabilities:

- common cloud/shadow diagnostics
- cleaning mode select
- clean-path select
- water temperature, when `Machine.temp` is present
- in-water state, when `Machine.in_water` is present
- roller brush maintenance, when consumables expose roller brush data
- micromesh filter maintenance, when consumables expose micromesh data
- caterpillar tread maintenance, when consumables expose caterpillar data

Scuba is currently the only family with default cleaning-mode select exposure.
Surfer S2 verification showed `Machine.mode` is cleaning context, and Shark has no
cleaning-mode evidence yet.

The Scuba mode map is currently:

- `1`: Smart
- `2`: Floor
- `3`: Wall
- `4`: Waterline
- `5`: Scheduled

The Scuba S3 labels mode `1` **Auto** instead of Smart, because the Aiper app
and the S3 cloud history both use that name (issue #59). Only the label
differs; the S3 keeps the generic Scuba mode list.

Mode `0` is not a cleaning mode. The Scuba S3 reports it while it sits on the
charger (status Charging or Charged, issues #59 and #86), and the S1 charging
reconciliation below sets it too. The Mode sensor shows it as `Idle` with
`code: 0` in its attributes, and the cleaning-mode select never offers or sends
it, even when a device mode list contains it.

Mode control uses MQTT down-channel AT commands:

```text
AT+MODE=<mode_id>
```

The integration no longer uses a REST mode fallback or `AT+WORKMODE=<mode_id>`
fallback.

Clean-path values are normalized across observed payload variants:

- integer `0` or string `"0"`: S-shaped
- integer `1` or string `"1"`: Adaptive
- label variants such as `S-shaped` or `Adaptive`
- sentinel `-1`: default `0`

### Scuba S1 2025 / 2026 retail hardware

The 2026 retail Scuba S1 identifies itself as `Scuba_S1_2025` with serial
prefix `52`. Aiper Android 3.5.0 maps it to the app's X5ProMax device family and
opens the model-specific X6 clean-path screen.

The clean-path contract was verified against a physical device running main
firmware V2.0.1:

- query: `AT+AUTO?`
- S-shaped: `AT+AUTO=0`
- Adaptive: `AT+AUTO=1`
- successful writes return `+OK`

The model capability profile exposes only hardware-backed S1 entities. It
retains the observed MicroMesh consumable and suppresses water temperature,
charge type, roller brush, caterpillar tread, and propeller entities for which
this device provides no usable data.

The S1 publishes lifecycle snapshots through redundant MQTT topics. Field
testing found that an older Cleaning snapshot can arrive less than 250 ms after
a current Parked report and then be corrected again. The integration gives a
new Parked or Charging report a narrow two-second precedence window so this
impossible terminal-to-running replay does not leak into Home Assistant history;
a genuine later start remains accepted.

The profile also enables the reusable Estimated Cleaning Time duration sensor.
The raw Current Cleaning Time sensor remains the authoritative Aiper/cloud
sample. The estimated sensor anchors to a changed raw sample, then advances
locally once per minute only while normalized state remains Cleaning, running,
and not charging. Repeated unchanged REST snapshots do not re-anchor it. It
resets to zero when runtime resets, cleaning stops, or charging begins, and it
restores across a Home Assistant restart only if Cleaning is still reported.

This mechanism is capability-gated rather than hard-coded into the S1 entity
factory. It is enabled only for `Scuba_S1_2025` today because this model's
runtime units, state-timer behavior, reset behavior, charging behavior, and
stale-report behavior have been physically validated. Other model profiles can
enable it later after equivalent evidence; this release does not claim or alter
their compatibility. Because the cloud lifecycle remains authoritative, a
backend falsely latched at Cleaning after the physical robot stops can make the
estimate continue until a newer lifecycle report arrives. No maximum cycle cap
is guessed.

To expose the estimate for another model, first verify that its normalized
`runtime` value is current-cycle hours and that its normalized `status`,
`running`, and `charging` fields reliably describe starts, stops, and charging.
Also capture how its runtime resets and whether REST or MQTT can repeat stale
samples. If those normalized semantics match, add
`Capability.ESTIMATED_CLEANING_TIME` to that model's profile; the sensor factory
and estimator need no model-specific change. If the raw units or lifecycle
contract differ, normalize that model in `state.py` and protect the behavior
with profile/parser tests before enabling the capability.

The query and both writes were captured from the official app. A subsequent
read-only AWS IoT query from the integration returned code `1` after Adaptive
was selected. The REST clean-path endpoint returns `-1`, and the setting is not
present in the device shadow, so neither is used for this model.

The persistence and independently scheduled capability-refresh mechanism is
not inherently S1-specific. It remains enabled only for `Scuba_S1_2025` because
that is the profile for which the path/mode query contracts, returned values,
and safe polling cadence have been verified on hardware. Other model profiles
can reuse the mechanism after their corresponding capability contracts and
timing are validated; this implementation does not assume that they match S1.

This model-specific path deliberately bypasses the legacy Scuba endpoint and
command matrix below. Other Scuba models retain their existing behavior.

The same app build exposes an S1-specific cleaning-mode list and AT contract:

- query: `AT+MODE?`
- `1`: Auto
- `2`: Floor
- `3`: Wall
- `5`: Scheduled
- set: `AT+MODE=<mode_id>`; successful writes return `+OK`

Waterline (`4`) is not supported by this model and is not offered by its app
screen. The integration therefore treats this exact list as authoritative for
`Scuba_S1_2025`, rather than inheriting the generic Scuba mode list. The
cleaning-mode select represents the configured program for the next run; the
separate Mode sensor continues to represent the machine's currently reported
operating mode. Aiper cleaning history calls mode `1` "Smart" generically; the
S1's Last Cleaning Mode sensor normalizes that label to the model's "Auto".

Over AWS IoT, this S1 currently acknowledges `AT+MODE?` with `+OK` but does not
return a numeric value. The select therefore uses the active mode when present,
the last confirmed local selection, or cleaning history after a restart. A set
command is accepted only after the cleaner returns `+OK`.

After a low-battery stop, firmware V2.0.1 can leave its last MQTT report at
Cleaning/Wet even after retrieval and power-off. Once charging begins, the REST
device list supplies a fresh status `2` and live battery updates while no new
machine-state MQTT report arrives. The integration tracks, per field, which
source last set `running` / `status` / `charging` / `mode`, and lets a REST
value take over once the MQTT evidence for that field is older than two polling
intervals; this applies to every model. For the S1 specifically, a fresh REST
charging status supersedes the stale MQTT report immediately (without waiting
out that window) and also implies Dry, Not running, mode Idle (code 0), and zero current
cleaning runtime. A recent MQTT report that still shows Cleaning keeps MQTT
authoritative for that poll.

The explicit status remains authoritative. If an S1 REST response omits status,
the integration has a conservative fallback requiring three strictly rising
battery samples over at least two minutes while online, with a total rise of at
least two percentage points and no newer MQTT Machine report. Diagnostics record
whether `mqtt_machine_status`, `rest_machine_status`, or
`battery_rise_fallback` caused reconciliation, along with the fields applied.
A bounded, de-duplicated event timeline preserves source order when a later
REST poll confirms a transition first reported through MQTT.

The inverse transition has similar S1-only rules. A fresh REST device-list poll
can report Cleaning together with a stale `in_water=0`; Cleaning is authoritative
because this model cannot physically clean outside the pool. Observed status 10
means the S1 has parked underwater, so Parked remains Wet when REST omits a newer
water-state report. Explicit water state remains authoritative outside active
Cleaning, and charging always implies Dry.

### Scuba P1 Pro

Identifies as `Scuba_P1_Pro` (X6 Pro hardware family). Support was onboarded
from a community diagnostics bundle (issue #45, integration 1.4.0) and has not
been verified on hardware by the maintainer.

The capture shows an MQTT `Machine` shadow of `cap`, `in_water`, `mode`,
`run_time`, `status`, `warn`, `warn_code` with no `temp` field, and a
consumables list of exactly a Roller Brush and a MicroMesh Filter. The model
profile therefore mirrors the conservative S1 base (no water temperature, charge
type, caterpillar tread, or propeller) but keeps roller-brush maintenance
because the device reports that consumable. The clean-path query succeeded
(`0`), so clean path stays enabled.

No charge or park cycle was captured, so the model uses the default status-code
encoding (no `MODEL_STATUS_SEMANTICS` entry) and the generic Scuba mode map
(`1` Smart, `2` Floor, `3` Wall, `4` Waterline, `5` Scheduled); there is no app
evidence to narrow it. Both are `# TODO: verify on hardware`.

### Scuba S1 Pro

Identifies as `Scuba_S1_Pro`. Based on three diagnostics captures and a follow-up
report in issue #92 (main firmware V1.1.2), not verified on hardware by the
maintainer.

- On the dock it reports `status` 2 and `mode` 0, both while charging and once
  full. The integration uses the battery level to tell Charging from Charged.
- It loses Wi-Fi under water. Its last report before a clean is `status` 0,
  `in_water` 0 and the active `mode` (1 for Smart). REST does not supply `mode`,
  so that value lasts for the whole clean.

The integration shows Cleaning, Running and In water when `status` is 0, `mode`
is not 0 and the cleaner is offline. The status `code` attribute keeps the
reported 0. The inference ends when any of those conditions changes, or four
hours after the device timestamp of the last Machine report. Rereading an old
shadow does not extend it.

Known limit: a cleaner that finishes under water, or is lifted out and switched
off, cannot report it and shows Cleaning until it reconnects or the four hours
pass. An explicit `online` from REST also ends the inference, and no capture
shows what REST sends during a clean. `# TODO: verify on hardware`: the REST
`online` value during a clean, what the S1 Pro reports after a clean ends in the
pool, and what it reports out of the water but not docked.

### Scuba V3

Identifies as `Scuba_V3`. Onboarded from two independent field reports (issues
#38 and #49) rather than a single bundle, and not verified on hardware by the
maintainer.

Both reports agree the V3 uses the same charge-status deviation as the S3:
`machineStatus` stays `2` for the whole charge, then flips to `3` once the
battery reaches 100%. Issue #38 cross-checks this against a power-monitoring
smart plug (~45 W at the wall while the code is `2`, a 1-3 W trickle once it is
`3`). Without a `MODEL_STATUS_SEMANTICS` entry the shared enum reads those as
Returning and Charging, so `MODEL_STATUS_SEMANTICS["scuba_v3"]` maps `2` to
Charging and `3` to Charged, both counted as charging and neither as running.

The MQTT `Machine` shadow carries no `temp` field and the only consumable is a
Replaceable MicroMesh Ultra-fine Filter, so the capability profile matches the
conservative S1 base (no water temperature, charge type, roller brush,
caterpillar tread, or propeller). The clean-path query succeeded (`0`).

Known gap: the Aiper app for the V3 offers only Auto, AI Patrol, and Floor, and
issue #38 reports the cleaning-mode select flapping to `unknown` under the
generic five-mode map. The V3's real mode command IDs have not been captured, so
the mode map is left at the Scuba default until an app-side capture is
available. `# TODO: verify on hardware` -- V3 mode command IDs; whether a
submerged cleaning cycle ever reports a status code other than the default `1`.

## Legacy Clean-Path Runtime Path

Scuba models other than `Scuba_S1_2025` still use the legacy clean-path matrix
in `custom_components/aiper/api_commands.py` because current hardware has not
been re-probed. The matrix tries multiple endpoint families, encrypted and plain
envelopes, and several body shapes. The first variant that works is remembered
per model (persisted across restarts) and tried first next time; if a full
sweep finds nothing, it is not repeated for six hours, and a session conflict
stops the sweep immediately.

Query endpoint families still present for non-Surfer devices:

- `/equipmentCleanPathSetting/getCleanPathSetting`
- `/equipmentCleanPathSetting/getCleanPathSettingBySn`
- `/equipmentCleanPathSetting/queryCleanPathSetting`
- `/network/clean_path_setting`
- `/network/cleanPathSetting`
- `/swimming/v2/queryCleanPathSetting`
- `/swimming/v2/getCleanPathSetting`
- `/swimming/v2/getCleanPathSettingBySn`

Update endpoint families still present for non-Surfer devices:

- `/equipmentCleanPathSetting/updateCleanPathSetting`
- `/equipmentCleanPathSetting/updateCleanPathSettingBySn`
- `/network/clean_path_setting`
- `/network/cleanPathSetting`
- `/swimming/v2/updateCleanPathSetting`
- `/swimming/v2/setCleanPathSetting`

Clean-path update body variants still present for non-Surfer devices:

- `{"sn":"<sn>","cleanPath":<value>}`
- `{"sn":"<sn>","cleanPathSetting":<value>}`
- `{"sn":"<sn>","clean_path_setting":<value>}`
- optional `id`, `equipmentId`, or `deviceId`

Clean-path MQTT apply variants still present for non-Surfer devices:

- structured `Machine.cleanPath`
- structured `Machine.cleanPathSetting`
- structured `Machine.clean_path_setting`
- structured `cmd: AUTO`
- `AT+AUTO=<value>`
- `AUTO <value>`
- `AT+CPATH=<value>`
- `AT+CLEANPATH=<value>`
- `AT+SETPATH=<value>`

These are intentionally documented as legacy. They should be collapsed after
Scuba hardware verification identifies the real current contract.

### Scuba S3 clean-path read

The S3 `Machine` report has no `cleanPath`. Issue #59's probe got an integer
back from the legacy query sweep, but the probe stores the normalized value,
and normalization turns the `-1` sentinel (which the S1's REST endpoint
returns) into `0`. That reading therefore cannot tell S-shaped apart from
"not set".

The S3 clean path is polled on the same five-minute capability refresh as the
S1, with a stricter contract than the legacy sweep:

- only the `get*`/`query*` endpoints above; the `/network/` paths are skipped
  because they are also update endpoints
- only a reported `0` or `1` (or its label) is accepted; `-1` and other codes
  leave the select unknown
- the working variant is learned under `clean_path_read:scuba_s3`, so a hit
  costs one paced request per refresh, and a full miss (48 paced requests,
  plus backoff retries on 429/5xx or connection errors) is not repeated for
  six hours or until Home Assistant restarts
- a `401`/`403` answer counts as a miss; the poll never refreshes the token or
  logs in again, so it cannot trip Aiper's single-session conflict
- a pending clean-path selection from Home Assistant is not overwritten

`# TODO: verify on hardware` -- which endpoint answers for the S3, and whether
its `0`/`1` follow the S-shaped/Adaptive meaning used by the S1 and Surfer S2.

## Unknown

- Whether current Scuba cloud infrastructure now accepts the same single
  clean-path query/update contract verified for Surfer S2.
- Whether all Scuba models use the Scuba X1 mode labels.
- Whether `Scheduled` mode ID `5` is consistent across Scuba models and
  firmware revisions.
- Which clean-path endpoint/body/envelope combinations are actually required
  today.
- Whether shadow desired-state updates affect Scuba behavior or are only useful
  for state convergence.
- Whether X9-style topic behavior applies to any Scuba serial prefixes.

## At Risk

- The non-Surfer clean-path fallback matrix is broad and may hide obsolete or
  cloud-side behavior. It should be treated as technical debt pending Scuba
  verification.
- Some Scuba assumptions are label-level assumptions. Numeric mode IDs may be
  stable while names differ by model or firmware.
- Clean-path control may appear successful if one publish path succeeds even
  when the device ignores that specific variant. Hardware verification should
  check reported state after commands.
- Removing legacy clean-path fallbacks without Scuba evidence could regress
  users whose devices still depend on older backend routes.

## Verification Needed

Run a Scuba contract verification process:

```bash
uv run tools/aiper_probe.py snapshot --sn <sn>
uv run tools/aiper_probe.py consumables --sn <sn>
uv run tools/aiper_probe.py contract-verify --sn <sn> --allow-control
uv run tools/aiper_probe.py guided --profile scuba-x1-features --sn <sn>
```

The contract verifier still includes legacy clean-path REST and AT variants
because those are the Scuba questions most likely to retire fallback code.
Use the guided Scuba scan around app actions to capture current X1 behavior for:

- cleaning mode and clean-path changes from the app
- cleaning progress, remaining time, completion, and history clues
- basket/filter state beyond long-term consumable wear
- pause, return, charge, surface, park, or pickup state transitions
