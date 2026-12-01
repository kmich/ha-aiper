"""Scuba idle mode code 0: shown as "Idle", never offered or sent by the select.

The Scuba S3 (firmware V1.0.0, asia region) reports ``mode: 0`` while it sits on
the charger with status Charging (2) or Charged (3). Two field reports confirm
it: issue #59 (2026-11-28) and issue #86 item 4. Before this fix the Mode
sensor read "Mode 0" because the S3 mode map only covers 1 to 5.
"""

from __future__ import annotations

from typing import Any, cast

import pytest
from homeassistant.exceptions import ServiceValidationError

from custom_components.aiper.controller import AiperDeviceController
from custom_components.aiper.coordinator import AiperDataUpdateCoordinator
from custom_components.aiper.profiles import derive_device_profile
from custom_components.aiper.select import AiperCleaningModeSelect
from custom_components.aiper.state import (
    EntityState,
    normalize_device_state,
    normalize_machine_update,
    normalize_mode_options_update,
)
from tests.coordinator_factory import BaseFakeApi, make_coordinator

SN = "SEEDSN000003"
S3_MODE_MAP = {1: "Auto", 2: "Floor", 3: "Wall", 4: "Waterline", 5: "Scheduled"}


def _s3_rest(**extra: Any) -> dict[str, Any]:
    """Return a representative Scuba S3 device-list entry (issue #86 diagnostics)."""
    return {
        "sn": SN,
        "name": "Scuba S3",
        "model": "Scuba_S3",
        "deviceModel": "Scuba_S3",
        "deviceType": "3",
        "fw_main": "V1.0.0",
        "online": 1,
        "in_water": 0,
        "battLevel": 100,
        "machineStatus": 3,
        "mode": 0,
        **extra,
    }


@pytest.mark.parametrize(("machine_status", "status_text"), [(2, "Charging"), (3, "Charged")])
def test_docked_s3_mode_zero_reads_idle_from_rest(machine_status: int, status_text: str) -> None:
    """A docked S3 reports mode 0; the sensor shows Idle and keeps the raw code."""
    state = normalize_device_state(_s3_rest(machineStatus=machine_status))

    assert state["status"].value == status_text
    assert state["mode"].value == "Idle"
    assert state["mode"].attributes == {"code": 0}


def test_docked_s3_mode_zero_reads_idle_from_mqtt_machine() -> None:
    """The MQTT Machine shadow path maps the same code the same way."""
    updates = normalize_machine_update(_s3_rest(), {"status": 2, "mode": 0, "cap": 52, "in_water": 0})

    assert updates["status"].value == "Charging"
    assert updates["mode"].value == "Idle"
    assert updates["mode"].attributes == {"code": 0}


def test_cleaning_s3_keeps_its_mode_label() -> None:
    """Real cleaning modes keep their label in the water; mode 1 reads Auto as in the app."""
    updates = normalize_machine_update(_s3_rest(), {"status": 1, "mode": 1, "in_water": 1})

    assert updates["mode"].value == "Auto"
    assert updates["mode"].attributes == {"code": 1}


def test_docked_s1_mode_zero_reads_idle() -> None:
    """The S1's charging reconciliation writes mode 0, which reads Idle too."""
    state = normalize_device_state({"model": "Scuba_S1_2025", "machineStatus": 2, "mode": 0})

    assert state["mode"].value == "Idle"
    assert state["mode"].attributes == {"code": 0}


def test_mode_zero_outside_scuba_is_unchanged() -> None:
    """Surfer keeps its own Off label; other families keep the generic label."""
    surfer = normalize_device_state({"model": "Surfer_S2", "machineStatus": 129, "mode": 0})
    shark = normalize_device_state({"model": "Shark_X", "machineStatus": 1, "mode": 0})

    assert surfer["mode"].value == "Off"
    assert shark["mode"].value == "Mode 0"


def test_scuba_profile_never_maps_the_idle_code() -> None:
    """A mode list that carries 0 does not turn it into a selectable Scuba mode."""
    reported = derive_device_profile({"model": "Scuba_S3", "supported_mode_ids": [0, 1, 2, 3, 4, 5]})
    only_idle = derive_device_profile({"model": "Scuba_S3", "supported_mode_ids": [0]})

    assert reported.mode_map == S3_MODE_MAP
    assert only_idle.mode_map == S3_MODE_MAP


def test_scuba_mode_list_update_drops_the_idle_code() -> None:
    """GetWorkMode mode lists never put 0 into the Scuba mode options."""
    raw = {"model": "Scuba_S3", "mode_map": S3_MODE_MAP}

    updates = normalize_mode_options_update(raw, {"modeList": [0, 1, 2, 3, 4, 5]})

    assert updates["mode_options"].value == [1, 2, 3, 4, 5]
    assert normalize_mode_options_update(raw, {"modeList": [0]}) == {}
    surfer = normalize_mode_options_update({"model": "Surfer_S2"}, {"modeList": [0, 1, 5]})
    assert surfer["mode_options"].value == [0, 1, 5]


class _CommandApi(BaseFakeApi):
    """API double that records mode commands."""

    def __init__(self) -> None:
        self.commands: list[tuple[str, Any]] = []

    def is_mqtt_connected(self) -> bool:
        return True

    async def set_cleaning_mode(self, sn: str, mode: int) -> bool:
        self.commands.append(("mode", mode))
        return True

    async def request_shadow(self, sn: str) -> bool:
        return True


def _s3_coordinator(api: _CommandApi) -> AiperDataUpdateCoordinator:
    raw = _s3_rest()
    profile = derive_device_profile(raw)
    raw["capabilities"] = sorted(capability.value for capability in profile.capabilities)
    raw["mode_map"] = profile.mode_map
    raw["supported_mode_ids"] = list(profile.mode_map)
    coordinator = make_coordinator(api, data={SN: normalize_device_state(raw)})
    coordinator._devices = {SN: raw}

    async def no_refresh() -> None:
        return None

    coordinator.async_request_refresh = no_refresh  # type: ignore[method-assign]
    return coordinator


@pytest.mark.asyncio
async def test_s3_mode_select_never_offers_or_sends_idle() -> None:
    """While docked the select has no current option and cannot send code 0."""
    api = _CommandApi()
    coordinator = _s3_coordinator(api)
    controller = AiperDeviceController(cast(Any, api), coordinator)
    # A mode list that carries 0 must not leak into the options either.
    select = AiperCleaningModeSelect(coordinator, controller, SN, [0, 1, 2, 3, 4, 5], dict(S3_MODE_MAP))

    assert coordinator.data[SN]["mode"].value == "Idle"
    assert select.options == ["Auto", "Floor", "Wall", "Waterline", "Scheduled"]
    assert select.current_option is None

    for option in ("Idle", "Mode 0"):
        with pytest.raises(ServiceValidationError):
            await select.async_select_option(option)
    assert api.commands == []

    await select.async_select_option("Floor")
    assert api.commands == [("mode", 2)]


def test_s3_shadow_idle_report_updates_sensor_and_options() -> None:
    """An MQTT shadow with mode 0 and a mode list with 0 reaches entities cleanly."""
    api = _CommandApi()
    coordinator = _s3_coordinator(api)
    coordinator.data = {SN: {**coordinator.data[SN], "mode": EntityState("Auto", {"code": 1})}}
    coordinator.async_set_updated_data = lambda data: setattr(coordinator, "data", data)  # type: ignore[method-assign]

    coordinator._on_shadow_update(
        SN,
        {
            "state": {
                "reported": {
                    "Machine": {"status": 3, "mode": 0, "cap": 100, "in_water": 0},
                    "GetWorkMode": {"modeList": [0, 1, 2, 3, 4, 5]},
                }
            }
        },
    )

    device = coordinator.data[SN]
    assert device["status"].value == "Charged"
    assert device["mode"].value == "Idle"
    assert device["mode"].attributes == {"code": 0}
    assert device["mode_options"].value == [1, 2, 3, 4, 5]


def test_surfer_select_keeps_its_off_option() -> None:
    """Surfer's map names code 0 (Off), so the select guard leaves it alone."""
    api = _CommandApi()
    coordinator = make_coordinator(api, data={SN: {}})
    controller = AiperDeviceController(cast(Any, api), coordinator)
    select = AiperCleaningModeSelect(coordinator, controller, SN, [0, 1, 5], {0: "Off", 1: "Manual", 5: "Scheduled"})

    assert select.options == ["Off", "Manual", "Scheduled"]
