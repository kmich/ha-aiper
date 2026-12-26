"""Device-state normalization helpers for Aiper payloads."""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any

from .const import CLEAN_PATH_MAP, Status, mode_label, status_label, status_running, status_value
from .device_images import device_model_image_url
from .profiles import (
    SCUBA_IDLE_MODE_ID,
    SCUBA_IDLE_MODE_LABEL,
    SCUBA_S1_2025_MODEL,
    SCUBA_S1_PRO_MODEL,
    SCUBA_S3_MODEL,
    SCUBA_V3_ULTRA_MODEL,
    SURFER_S2_MODEL,
    Capability,
    DeviceFamily,
    derive_device_profile,
    device_family,
    model_key,
    status_semantics,
)
from .state_common import (
    DevicesState as DevicesState,
)
from .state_common import (
    DeviceState as DeviceState,
)
from .state_common import (
    EntityState as EntityState,
)
from .state_common import (
    RawDeviceData as RawDeviceData,
)
from .state_common import (
    _centihours_to_hours,
    _coerce_bool,
    _coerce_float,
    _coerce_int,
    _hours,
    _round_number,
)
from .state_common import (
    _state_attrs as _state_attrs,
)
from .state_common import (
    _state_value as _state_value,
)
from .w2_state import (
    HYDROCOMM_ALARM_MESSAGES as HYDROCOMM_ALARM_MESSAGES,
)
from .w2_state import (
    _charge_type_text as _charge_type_text,
)
from .w2_state import (
    _charging_value as _charging_value,
)
from .w2_state import (
    _hydrocomm_alarm_codes as _hydrocomm_alarm_codes,
)
from .w2_state import (
    _hydrocomm_status_text as _hydrocomm_status_text,
)
from .w2_state import (
    _hydrocomm_warning_text as _hydrocomm_warning_text,
)
from .w2_state import (
    _probe_status_text as _probe_status_text,
)
from .w2_state import (
    normalize_w2_alarm_update as normalize_w2_alarm_update,
)
from .w2_state import (
    normalize_w2_info_update as normalize_w2_info_update,
)
from .w2_state import (
    normalize_w2_lifetime_update as normalize_w2_lifetime_update,
)
from .w2_state import (
    normalize_w2_sensor_status_update as normalize_w2_sensor_status_update,
)
from .w2_state import (
    normalize_w2_wqs_update as normalize_w2_wqs_update,
)

_MINUTE_RUNTIME_MODELS = (SCUBA_S1_2025_MODEL, SCUBA_S3_MODEL)
# The S2 timer also advances while idle (#95). Active cleaning units are unverified.
_STATE_TIMER_MODELS = (*_MINUTE_RUNTIME_MODELS, SURFER_S2_MODEL)
# How long an S1 Pro's last report before going offline may stand for a clean.
# A judgement call, not a measured limit: issue #92 averages 156 minutes over 20
# cleans, and a cleaner that stops under water cannot report that it finished.
S1_PRO_MAX_SUBMERGED_CLEAN = timedelta(hours=4)


def _runtime_to_hours(device: RawDeviceData, value: Any, *, key: str | None = None) -> float | None:
    """Normalize model-specific current-cycle runtime units to hours."""
    if (key if key is not None else model_key(device)) in _MINUTE_RUNTIME_MODELS:
        minutes = _coerce_float(value)
        return round(minutes / 60.0, 2) if minutes is not None else None
    return _centihours_to_hours(value)


def _current_runtime_to_hours(
    device: RawDeviceData,
    value: Any,
    running: bool | None,
) -> float | None:
    """Return cleaning runtime without exposing non-cleaning state timers.

    Both ``Scuba_S1_2025`` (firmware V2.0.1) and ``Scuba_S3`` (issues #29 and
    #59) reuse ``runTime`` / ``run_time`` for time spent in the current machine
    state, resetting when charging starts and incrementing once per minute while
    charging. Expose it as cleaning runtime only when running is not False.
    """
    key = model_key(device)
    if key in _STATE_TIMER_MODELS and running is False:
        return 0.0
    return _runtime_to_hours(device, value, key=key)


def _mode_text(device: dict[str, Any], mode: int | None) -> str | None:
    if mode is None:
        return None
    raw_mode_map = device.get("mode_map")
    mode_map: dict[Any, Any] = raw_mode_map if isinstance(raw_mode_map, dict) else {}
    if not mode_map:
        mode_map = derive_device_profile(device).mode_map
    if mode not in mode_map and _has_running_control(device):
        mode_map = {**{0: "Off", 1: "Manual", 5: "Scheduled"}, **mode_map}
    if mode not in mode_map and mode == SCUBA_IDLE_MODE_ID and device_family(device) == DeviceFamily.SCUBA:
        return SCUBA_IDLE_MODE_LABEL
    return str(mode_map.get(mode) or mode_label(mode))


def _clean_path_text(value: Any) -> str | None:
    if value is None:
        return None
    value_id = _coerce_int(value)
    if value_id is not None:
        return CLEAN_PATH_MAP.get(value_id, str(value_id))
    return str(value)


def merge_device_state(current: DeviceState | None, updates: DeviceState, *, ignore_none: bool = False) -> DeviceState:
    """Merge normalized entity updates into existing device state."""
    merged = dict(current or {})
    for key, value in updates.items():
        if ignore_none and value.value is None and not value.attributes:
            continue
        merged[key] = value
    return merged


def _normalize_warn_code(code: Any) -> str | None:
    if code is None or isinstance(code, (list, tuple, set)):
        return None
    try:
        if isinstance(code, (int, float)):
            code_id = int(code)
            return f"e{code_id}".lower() if code_id > 0 else None

        text = str(code).strip()
        if not text:
            return None
        if text.isdigit():
            code_id = int(text)
            return f"e{code_id}".lower() if code_id > 0 else None
        if text[0] in ("e", "E") and len(text) > 1:
            number = "".join(ch for ch in text[1:] if ch.isdigit())
            if number:
                return f"e{int(number)}".lower()
        return text.lower()
    except Exception:
        return None


def _collect_warning_codes(machine: dict[str, Any]) -> list[str]:
    codes: list[str] = []
    for key in (
        "warn_codes",
        "warnCodeList",
        "warning_codes",
        "warningCodes",
        "error_codes",
        "errorCodes",
    ):
        value = machine.get(key)
        if isinstance(value, (list, tuple, set)):
            for item in value:
                code = _normalize_warn_code(item)
                if code and code not in codes:
                    codes.append(code)
    for key in (
        "warn_code",
        "warnCode",
        "warning_code",
        "warningCode",
        "error_code",
        "errorCode",
    ):
        code = _normalize_warn_code(machine.get(key))
        if code and code not in codes:
            codes.append(code)
    return codes


def _warning_text(machine: dict[str, Any], online: bool | None) -> str:
    if online is False:
        return "No active warnings"
    warn = _coerce_bool(machine.get("warn"))
    codes = _collect_warning_codes(machine)
    if warn is True:
        return ", ".join(codes) if codes else "Active"
    if codes:
        return ", ".join(codes)
    return "No active warnings"


def _online_value(current: DeviceState | None) -> bool | None:
    online = _state_value(current, "online")
    return online if isinstance(online, bool) else None


def _ota_state_text(ota: dict[str, Any]) -> str | None:
    for key in ("state", "status", "otaState", "ota_status"):
        value = ota.get(key)
        if value is None:
            continue
        state_id = _coerce_int(value)
        if state_id == 0:
            return "Idle"
        if state_id == 1:
            return "Downloading"
        if state_id == 2:
            return "Installing"
        if state_id == 3:
            return "Rebooting"
        return str(value)
    return None


def _is_hydrocomm(device: dict[str, Any]) -> bool:
    family = device.get("profile_family")
    if family is not None:
        return str(family) == DeviceFamily.HYDROCOMM.value
    return derive_device_profile(device).family is DeviceFamily.HYDROCOMM


def _cleaner_status_code(device: RawDeviceData, raw_status: int, *, stopped: bool) -> int | None:
    """Keep S2 wired charging distinct from the usual stopped Surfer idle state."""
    code = status_value(raw_status)
    if stopped and not (code == Status.RETURNING and model_key(device) == SURFER_S2_MODEL):
        return int(Status.IDLE)
    return code


def _cleaner_status_text(device: dict[str, Any], status_code: int | None) -> str:
    """Return the status label for a cleaner, honouring model-specific codes."""
    semantics = status_semantics(device)
    if semantics is not None and status_code is not None:
        override = semantics.labels.get(status_code)
        if override is not None:
            return override
    return status_label(status_code)


def _cleaner_running(device: dict[str, Any], raw_status: int | None) -> bool:
    """Return whether a cleaner is operating, honouring model-specific codes."""
    semantics = status_semantics(device)
    if semantics is None:
        return status_running(raw_status)
    value = status_value(raw_status)
    return value is not None and value in semantics.running


def _cleaner_charging(device: dict[str, Any], status_code: int | None) -> bool | None:
    """Return whether a cleaner is charging, honouring model-specific codes."""
    if status_code is None:
        return None
    semantics = status_semantics(device)
    if semantics is not None:
        return status_code in semantics.charging
    return status_code == int(Status.CHARGING)


def reconcile_scuba_s1_pro_dock_state(device: RawDeviceData, state: DeviceState) -> None:
    """Use the selected battery reading to resolve the S1 Pro's docked state."""
    if model_key(device) != SCUBA_S1_PRO_MODEL:
        return
    status = state.get("status")
    if status is None or status.attributes.get("code") != Status.RETURNING:
        return

    battery = _coerce_float(_state_value(state, "battery"))
    if battery is None or not 0 <= battery <= 100:
        label = "Docked"
        charging = None
    else:
        charging = battery < 100
        label = "Charging" if charging else "Charged"

    if status.value != "Offline":
        state["status"] = EntityState(label, status.attributes)
    state["charging"] = EntityState(charging)


def reconcile_scuba_s1_pro_submerged_state(device: RawDeviceData, state: DeviceState, now: datetime) -> None:
    """Infer an S1 Pro clean from its last report before Wi-Fi drops under water.

    Issue #92: the last shadow before a clean says status 0 with a non-zero
    mode, while a docked S1 Pro reports status 2 with mode 0. Call this on every
    merged update: it first withdraws an earlier inference, so the result never
    outlives its evidence. Status ``code`` keeps the reported value, which makes
    "Cleaning" with code 0 the marker for an inferred state.
    """
    if model_key(device) != SCUBA_S1_PRO_MODEL:
        return
    online = _online_value(state)
    in_water = state.get("in_water")
    if in_water is not None and "reported" in in_water.attributes:
        state["in_water"] = in_water = EntityState(in_water.attributes["reported"])

    status = state.get("status")
    if status is None or status.attributes.get("code") != Status.IDLE:
        return
    if status.value == status_label(int(Status.CLEANING)):
        status = EntityState("Offline" if online is False else status_label(int(Status.IDLE)), status.attributes)
        state["status"] = status
        state["running"] = EntityState(False)

    mode = state.get("mode")
    mode_code = mode.attributes.get("code") if mode is not None else None
    reported_at = _state_value(state, "last_device_report")
    if (
        online is not False
        or not mode_code
        or not isinstance(reported_at, datetime)
        or now - reported_at > S1_PRO_MAX_SUBMERGED_CLEAN
    ):
        return
    state["status"] = EntityState(status_label(int(Status.CLEANING)), status.attributes)
    state["running"] = EntityState(True)
    state["in_water"] = EntityState(True, {"reported": in_water.value if in_water is not None else None})


def supported_mode_ids_from_payload(payload: dict[str, Any]) -> list[int]:
    """Return deduplicated mode IDs from a typed mode-list payload."""
    supported_ids: list[int] = []
    mode_list = payload.get("modeList")
    if mode_list is None:
        return []

    values = mode_list if isinstance(mode_list, list) else (mode_list,)
    for value in values:
        if isinstance(value, (int, float)):
            supported_ids.append(int(value))
        elif isinstance(value, dict):
            mode_value = value.get("mode")
            if mode_value is not None:
                coerced = _coerce_int(mode_value)
                if coerced is not None:
                    supported_ids.append(coerced)
        else:
            coerced = _coerce_int(value)
            if coerced is not None:
                supported_ids.append(coerced)

    seen: set[int] = set()
    deduped: list[int] = []
    for mode_id in supported_ids:
        if mode_id in seen:
            continue
        seen.add(mode_id)
        deduped.append(mode_id)
    return deduped


def normalize_machine_update(
    rest: RawDeviceData, mqtt: dict[str, Any], current: DeviceState | None = None
) -> DeviceState:
    """Translate one MQTT Machine payload into normalized entity updates."""
    updates: DeviceState = {}
    running_control = _has_running_control(rest)
    online = _online_value(current)
    hydrocomm = _is_hydrocomm(rest)

    raw_status = _coerce_int(mqtt.get("status"))
    if raw_status is not None:
        if hydrocomm:
            updates["status"] = EntityState(_hydrocomm_status_text(raw_status), {"code": raw_status})
            updates["charging"] = EntityState(_charging_value(raw_status))
        else:
            running = _cleaner_running(rest, raw_status)
            status_code = _cleaner_status_code(rest, raw_status, stopped=running_control and not running)
            updates["running"] = EntityState(running)
            updates["status"] = EntityState(_cleaner_status_text(rest, status_code), {"code": status_code})
            updates["charging"] = EntityState(_cleaner_charging(rest, status_code))

    if not hydrocomm and (
        mqtt.get("mode") is not None
        or (running_control and raw_status is not None and not _cleaner_running(rest, raw_status))
    ):
        mode_code = _coerce_int(mqtt.get("mode"))
        if running_control and raw_status is not None and not _cleaner_running(rest, raw_status):
            mode_code = 0
        updates["mode"] = EntityState(
            _mode_text(rest, mode_code),
            {"code": mode_code} if mode_code is not None else {},
        )

    if mqtt.get("cap") is not None:
        updates["battery"] = EntityState(mqtt.get("cap"))
    if mqtt.get("temp") is not None:
        updates["temperature"] = EntityState(mqtt.get("temp"))
    if mqtt.get("run_time") is not None:
        current_running = getattr((current or {}).get("running"), "value", None)
        if raw_status is not None and not hydrocomm:
            current_running = _cleaner_running(rest, raw_status)
        updates["runtime"] = EntityState(_current_runtime_to_hours(rest, mqtt.get("run_time"), current_running))
    elif (
        raw_status is not None
        and not hydrocomm
        and model_key(rest) in _STATE_TIMER_MODELS
        and not _cleaner_running(rest, raw_status)
    ):
        updates["runtime"] = EntityState(0.0)
    charging = raw_status is not None and _cleaner_charging(rest, status_value(raw_status))
    if model_key(rest) in (SCUBA_S1_2025_MODEL, SCUBA_V3_ULTRA_MODEL) and charging:
        # Physically validated S1 charging reports can omit in_water or repeat
        # the stale submerged value from the completed run. Charging is stronger
        # evidence that the cleaner is dry, so it wins over either payload form.
        # The Scuba V3 Ultra does the same: its last ``InwaterReport`` (inWater
        # 1, sent as the run finished) stays in the shadow while it charges.
        updates["in_water"] = EntityState(False)
    elif mqtt.get("in_water") is not None:
        updates["in_water"] = EntityState(bool(mqtt.get("in_water")))
    solar_status_raw = mqtt.get("solar_status") if "solar_status" in mqtt else mqtt.get("solarStatus")
    if solar_status_raw is not None:
        updates["solar_charging"] = EntityState(solar_status_raw == 1)
    if mqtt.get("link") is not None:
        updates["linked"] = EntityState(online and mqtt.get("link") == 1)
    if mqtt.get("cleanPath") is not None:
        clean_path = mqtt.get("cleanPath")
        clean_path_code = _coerce_int(clean_path)
        updates["clean_path"] = EntityState(
            _clean_path_text(clean_path),
            {"code": clean_path_code} if clean_path_code is not None else {},
        )
    if any(key in mqtt for key in ("warn", "warn_code", "warnCode", "warn_codes", "warnCodeList")):
        updates["warning"] = EntityState(_warning_text(mqtt, online))

    return updates


def normalize_netstat_update(netstat: dict[str, Any]) -> DeviceState:
    """Translate one MQTT NetStat payload into normalized entity updates."""
    updates: DeviceState = {}
    online = _coerce_bool(netstat.get("online")) if "online" in netstat else None
    if online is not None:
        updates["online"] = EntityState(online)

    if online is False:
        updates["wifi"] = EntityState(False)
        updates["bluetooth"] = EntityState(False)
        updates["linked"] = EntityState(False)
        updates["wifi_signal"] = EntityState(None)
        return updates

    if netstat.get("sta") is not None:
        updates["wifi"] = EntityState(netstat.get("sta") in (1, 2, "1", "2"))
    if netstat.get("ble") is not None:
        updates["bluetooth"] = EntityState(netstat.get("ble") in (1, "1", True))
    if netstat.get("nearFieldBind") is not None:
        updates["linked"] = EntityState(netstat.get("nearFieldBind") in (1, "1", True))
    return updates


def normalize_opinfo_update(opinfo: dict[str, Any], current: DeviceState | None = None) -> DeviceState:
    """Translate one MQTT OpInfo payload into normalized entity updates."""
    updates: DeviceState = {}
    online = _online_value(current)
    if online is False:
        return updates
    # Scuba V3 Ultra ``OpInfoReport`` uses camelCase (wifiName/wifiRssi).
    wifi_name = opinfo.get("wifi_name") or opinfo.get("wifiName")
    wifi_rssi = opinfo.get("wifi_rssi") if opinfo.get("wifi_rssi") is not None else opinfo.get("wifiRssi")
    if wifi_name or wifi_rssi is not None:
        updates["wifi"] = EntityState(True)
    if wifi_rssi is not None:
        updates["wifi_signal"] = EntityState(wifi_rssi)
    return updates


def normalize_ota_update(ota: dict[str, Any]) -> DeviceState:
    """Translate one MQTT OtaStatus payload into normalized entity updates."""
    updates: DeviceState = {}
    if ota.get("version") is not None:
        updates["main_version"] = EntityState(ota.get("version"))
    if ota.get("subver") is not None:
        updates["mcu_version"] = EntityState(ota.get("subver"))
    if any(key in ota for key in ("state", "status", "otaState", "ota_status")):
        updates["ota_state"] = EntityState(_ota_state_text(ota))
    return updates


def normalize_mode_options_update(raw: RawDeviceData, payload: dict[str, Any]) -> DeviceState:
    """Translate one mode-options payload into normalized entity updates."""
    supported_ids = supported_mode_ids_from_payload(payload)
    if device_family(raw) == DeviceFamily.SCUBA:
        # A Scuba mode list may carry the idle code; it is never selectable.
        supported_ids = [mode_id for mode_id in supported_ids if mode_id != SCUBA_IDLE_MODE_ID]
    if not supported_ids:
        return {}
    mode_map = raw.get("mode_map") if isinstance(raw.get("mode_map"), dict) else {}
    return {"mode_options": EntityState(supported_ids, {"mode_map": mode_map})}


def normalize_clean_path_update(payload: dict[str, Any]) -> DeviceState:
    """Translate a clean-path-bearing payload into normalized entity updates."""
    clean_path = payload.get("cleanPath")
    clean_path_code = _coerce_int(clean_path)
    if clean_path_code is None:
        return {}
    return {
        "clean_path": EntityState(
            _clean_path_text(clean_path),
            {"code": clean_path_code},
        )
    }


def _find_consumable(device: dict[str, Any], *keywords: str) -> dict[str, Any] | None:
    items = device.get("consumables") or []
    if not isinstance(items, list):
        return None
    wanted = [keyword.strip().lower() for keyword in keywords if keyword]
    for item in items:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or item.get("key") or "").lower()
        if all(keyword in name for keyword in wanted):
            return item
    return None


def _consumable_attrs(consumable: dict[str, Any] | None) -> dict[str, Any]:
    if not consumable:
        return {}
    attrs: dict[str, Any] = {}
    if consumable.get("key") is not None:
        attrs["consumable_key"] = consumable.get("key")
    if consumable.get("name") is not None:
        attrs["consumable_name"] = consumable.get("name")
    if consumable.get("remaining_hours") is not None:
        attrs["remaining_hours"] = consumable.get("remaining_hours")
    if consumable.get("last_replacement") is not None:
        attrs["last_replacement"] = consumable.get("last_replacement")
    return attrs


def _normalize_consumable(states: DeviceState, device: RawDeviceData, key: str, *keywords: str) -> None:
    consumable = _find_consumable(device, *keywords)
    states[key] = EntityState(
        consumable.get("percent_left") if consumable else None,
        _consumable_attrs(consumable),
    )


def _normalize_identity(states: DeviceState, device: RawDeviceData) -> None:
    sn = device.get("sn")
    fallback_name = f"Aiper {sn}" if sn else "Aiper Pool Cleaner"
    profile_family = device.get("profile_family")
    if profile_family is None:
        profile_family = derive_device_profile(device).family.value
    model = str(device.get("model") or "Aiper Pool Cleaner")
    name = str(device.get("name") or fallback_name)
    sw_version = device.get("fw_main")
    capabilities = list(device.get("capabilities") or [])
    mode_map = device.get("mode_map") if isinstance(device.get("mode_map"), dict) else {}
    supported_mode_ids = device.get("supported_mode_ids")
    if not isinstance(supported_mode_ids, list):
        supported_mode_ids = []
    if mode_map:
        supported_mode_ids = [mode_id for mode_id in supported_mode_ids if _coerce_int(mode_id) in mode_map] or list(
            mode_map
        )

    states["device_info"] = EntityState(
        name,
        {
            "name": name,
            "model": model,
            "sw_version": sw_version,
            "entity_picture": device_model_image_url(device),
        },
    )
    states["device_family"] = EntityState(profile_family, {"capabilities": capabilities})
    states["capabilities"] = EntityState(capabilities)
    mode_options_attributes: dict[str, Any] = {"mode_map": mode_map}
    selected_mode = _coerce_int(device.get("selected_mode"))
    if selected_mode is not None:
        mode_options_attributes["selected_mode"] = selected_mode
    states["mode_options"] = EntityState(supported_mode_ids, mode_options_attributes)
    states["entity_picture"] = EntityState(device_model_image_url(device))


def _has_running_control(device: RawDeviceData) -> bool:
    if "capabilities" in device:
        return Capability.RUNNING_CONTROL.value in (device.get("capabilities") or [])
    return Capability.RUNNING_CONTROL in derive_device_profile(device).capabilities


def state_has_capability(device: DeviceState, capability: Capability | str) -> bool:
    """Return whether a normalized entity-state map advertises a capability."""
    value = capability.value if isinstance(capability, Capability) else str(capability)
    capabilities_state = device.get("capabilities")
    capabilities = capabilities_state.value if capabilities_state else None
    return isinstance(capabilities, list) and value in capabilities


def normalize_device_state(raw: RawDeviceData) -> DeviceState:
    """Translate raw REST/cache payloads into Home Assistant-facing entity states.

    Aiper's Machine.status carries the operational status in the lower 7 bits.
    Some Surfer payloads keep the high bit set after stopping, so running is
    derived from the base status rather than from the high bit alone.
    """
    state: DeviceState = {}
    _normalize_identity(state, raw)
    running_control = _has_running_control(raw)
    hydrocomm = _is_hydrocomm(raw)

    online = _coerce_bool(raw.get("online"))
    state["online"] = EntityState(online)

    raw_status = _coerce_int(raw.get("machineStatus"))

    if raw_status is not None and not hydrocomm:
        running = _cleaner_running(raw, raw_status)
        status_code = _cleaner_status_code(raw, raw_status, stopped=running_control and not running)
    else:
        running = None
        status_code = raw_status if hydrocomm else None
    state["running"] = EntityState(running)

    status_text: str | None
    # Cloud connectivity and physical operation are independent signals. Some
    # cleaners keep reporting a live cleaning status through REST while their
    # cloud-online flag reads false; preserve that active status. An idle or
    # otherwise non-running offline cleaner still shows Offline.
    if online is False and running is not True:
        status_text = "Offline"
    elif hydrocomm:
        status_text = _hydrocomm_status_text(status_code)
    elif status_code is not None:
        status_text = _cleaner_status_text(raw, status_code)
    else:
        status_text = "Idle"
    state["status"] = EntityState(
        status_text,
        {"code": status_code} if status_code is not None else {},
    )
    if hydrocomm:
        state["charging"] = EntityState(_charging_value(raw_status))
    else:
        state["charging"] = EntityState(_cleaner_charging(raw, status_code))

    mode_code = _coerce_int(raw.get("mode"))

    if running_control and running is False:
        mode_code = 0

    state["mode"] = EntityState(
        None if hydrocomm else _mode_text(raw, mode_code),
        {"code": mode_code} if mode_code is not None else {},
    )

    state["battery"] = EntityState(raw.get("battLevel"))
    reconcile_scuba_s1_pro_dock_state(raw, state)
    state["temperature"] = EntityState(raw.get("temp"))
    runtime = _current_runtime_to_hours(raw, raw.get("runTime"), running)
    state["runtime"] = EntityState(runtime)

    total_cleanings = raw.get("total_cleanings")
    total_cleaning_hours = raw.get("total_cleaning_hours")
    total_cleaning_minutes = raw.get("total_cleaning_minutes")
    last_cleaning_mode = raw.get("last_cleaning_mode")
    if model_key(raw) == SCUBA_S1_2025_MODEL and str(last_cleaning_mode).strip().lower() == "smart":
        last_cleaning_mode = "Auto"
    last_cleaning_start = raw.get("last_cleaning_start")
    last_cleaning_duration = raw.get("last_cleaning_duration_min")
    state["total_cleanings"] = EntityState(_coerce_int(total_cleanings))
    state["total_cleaning_time"] = EntityState(_hours(total_cleaning_hours))
    state["total_cleaning_time_minutes"] = EntityState(_coerce_int(total_cleaning_minutes))
    state["last_cleaning_mode"] = EntityState(last_cleaning_mode)
    state["last_cleaning_start"] = EntityState(last_cleaning_start)
    state["last_cleaning_duration"] = EntityState(_round_number(last_cleaning_duration))

    state["in_water"] = EntityState(_coerce_bool(raw.get("in_water")))

    state["solar_charging"] = EntityState(None)

    wifi: bool | None
    bluetooth: bool | None
    linked: bool | None
    if online is False:
        wifi = False
        bluetooth = False
        linked = False
    else:
        wifi_connected = (
            bool(raw.get("wifiName")) or raw.get("wifiRssi") is not None or raw.get("sta") in (1, 2, "1", "2")
        )
        wifi = wifi_connected if wifi_connected or raw.get("sta") is not None else None
        ble = raw.get("ble")
        bluetooth = (ble in (1, "1", True)) if ble is not None else None
        near_field_bind = raw.get("nearFieldBind")
        linked = (near_field_bind in (1, "1", True)) if near_field_bind is not None else None
    state["wifi"] = EntityState(wifi)
    state["bluetooth"] = EntityState(bluetooth)
    state["linked"] = EntityState(linked)

    wifi_signal = raw.get("wifiRssi") if online and wifi else None
    state["wifi_signal"] = EntityState(wifi_signal)

    state["warning"] = EntityState(_warning_text(raw, online))

    state["main_version"] = EntityState(raw.get("fw_main"))
    state["mcu_version"] = EntityState(raw.get("fw_mcu"))
    state["ip_address"] = EntityState(raw.get("ip_address"))
    state["ap_hotspot"] = EntityState(raw.get("ap_hotspot"))
    state["bluetooth_name"] = EntityState(raw.get("bluetooth_name"))

    clean_path = raw.get("clean_path")
    state["clean_path"] = EntityState(
        _clean_path_text(clean_path),
        {"code": clean_path},
    )

    state["ota_state"] = EntityState(_ota_state_text(raw))

    # HydroComm/W2 water-quality monitor fields. These are MQTT/shadow-owned
    # values, but normalizing empty states at setup lets HA create stable
    # entities before the first shadow report arrives.
    for key in (
        "ph",
        "orp",
        "ec",
        "tds",
        "rcl",
        "water_quality_score",
        "water_quality_result",
        "charge_type",
        "supply_voltage",
        "solar_voltage",
        "light_level",
        "work_current",
        "charge_current",
        "calibration_status",
        "probe_1_status",
        "probe_2_status",
        "probe_3_status",
        "ultrasonic_status",
        "wqs_sample_time",
    ):
        state[key] = EntityState(raw.get(key))

    _normalize_consumable(state, raw, "roller_brush", "roller", "brush")
    _normalize_consumable(state, raw, "micromesh_filter", "micromesh")
    _normalize_consumable(state, raw, "caterpillar_tread", "caterpillar")
    _normalize_consumable(state, raw, "propeller", "propeller")
    return state
