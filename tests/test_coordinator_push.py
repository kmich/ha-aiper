"""Tests for MQTT coordinator behavior."""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any, cast
from unittest.mock import AsyncMock

import pytest
from homeassistant.core import HomeAssistant
from homeassistant.util import dt as dt_util

from custom_components.aiper.coordinator import AiperDataUpdateCoordinator
from custom_components.aiper.state import EntityState, normalize_device_state
from tests.coordinator_factory import BaseFakeApi, make_coordinator


def _bare_coordinator() -> AiperDataUpdateCoordinator:
    coordinator = make_coordinator()
    coordinator._consumables_cache = {}
    coordinator._history_cache = {}
    coordinator._clean_path_cache = {}
    coordinator._devices = {
        "SN123": {
            "sn": "SN123",
            "battLevel": 10,
            "machineStatus": 128,
            "mode": 1,
            "online": False,
        }
    }
    coordinator._last_online = {"SN123": False}
    coordinator._command_state = {}
    coordinator.data = {"SN123": normalize_device_state(dict(coordinator._devices["SN123"]))}

    def _set_updated_data(data):
        coordinator.data = data

    coordinator.async_set_updated_data = _set_updated_data  # type: ignore[method-assign]
    coordinator.async_update_listeners = lambda: None  # type: ignore[method-assign]
    return coordinator


def test_apply_device_profile_preserves_surfer_reported_mode_ids() -> None:
    """Non-S1 families keep the device-reported supported_mode_ids untouched.

    Regression test: _apply_device_profile must not unconditionally overwrite
    supported_mode_ids with the family-derived mode map for every model, since
    Surfer's mode-map construction always injects a synthetic mode 0 ("Off")
    even when the hardware never reported it as supported.
    """
    coordinator = _bare_coordinator()
    coordinator._devices["SN123"] = {
        "sn": "SN123",
        "model": "Surfer_S2",
        "supported_mode_ids": [1, 5],
    }

    coordinator._apply_device_profile("SN123")

    assert coordinator._devices["SN123"]["supported_mode_ids"] == [1, 5]


def test_apply_device_profile_reconciles_s1_mode_ids() -> None:
    """Scuba_S1_2025 keeps the derived-profile-is-authoritative behavior,
    stripping an unsupported Waterline id a generic Scuba fallback could
    otherwise leave behind."""
    coordinator = _bare_coordinator()
    coordinator._devices["SN123"] = {
        "sn": "SN123",
        "model": "Scuba_S1_2025",
        "supported_mode_ids": [1, 2, 3, 4, 5],
    }

    coordinator._apply_device_profile("SN123")

    assert coordinator._devices["SN123"]["supported_mode_ids"] == [1, 2, 3, 5]


def _scuba_s1_coordinator() -> AiperDataUpdateCoordinator:
    """Return a bare coordinator configured as the physically validated S1."""
    coordinator = _bare_coordinator()
    coordinator._devices["SN123"].update(
        {
            "model": "Scuba_S1_2025",
            "battLevel": 100,
            "machineStatus": 0,
            "mode": 0,
            "runTime": 0,
            "in_water": 0,
        }
    )
    coordinator.data["SN123"] = normalize_device_state(dict(coordinator._devices["SN123"]))
    return coordinator


def test_shadow_update_promotes_live_state() -> None:
    """MQTT reported data should update normalized entity state."""
    coordinator = _bare_coordinator()

    coordinator._on_shadow_update(
        "SN123",
        {
            "state": {
                "reported": {
                    "Machine": {"cap": 70, "status": 129, "mode": 5},
                    "NetStat": {"online": 1, "sta": 2},
                    "OpInfo": {"wifi_name": "Mackay", "wifi_rssi": -79},
                    "OtaStatus": {"version": "V7.1.0", "subver": "V1.0.7.1,V1.0.6.0"},
                }
            }
        },
    )

    device = coordinator.data["SN123"]
    raw_device = coordinator._devices["SN123"]
    assert raw_device["battLevel"] == 10
    assert raw_device["machineStatus"] == 128
    assert device["running"].value is True
    assert device["mode"].attributes == {"code": 5}
    assert device["mode"].value == "Scheduled"
    assert device["online"].value is True
    assert device["battery"].value == 70
    assert device["wifi"].value is True
    assert device["wifi_signal"].value == -79
    assert device["main_version"].value == "V7.1.0"
    assert device["mcu_version"].value == "V1.0.7.1,V1.0.6.0"


@pytest.mark.asyncio
async def test_clean_path_cache_restores_and_persists(hass: HomeAssistant) -> None:
    """The last confirmed path should survive an integration restart."""
    coordinator = _bare_coordinator()

    class FakeStore:
        def __init__(self) -> None:
            self.saved: list[dict[str, int]] = []

        async def async_load(self) -> dict[str, int]:
            return {"SN123": 1, "INVALID": 9}

        def async_delay_save(self, data_func: Any, delay: float = 0) -> None:
            # Writes are coalesced by Store; record what would be written.
            self.saved.append(data_func())

    store = FakeStore()
    coordinator._clean_path_store = cast(Any, store)
    coordinator.hass = hass

    await coordinator.async_restore_clean_path_cache()
    assert coordinator._clean_path_cache == {"SN123": 1}

    coordinator.set_clean_path_cache("SN123", 0)
    await hass.async_block_till_done()
    assert store.saved == [{"SN123": 0}]


@pytest.mark.asyncio
async def test_s1_capability_refresh_is_independent_from_rest_poll() -> None:
    """A direct capability tick should publish path/mode without a REST refresh."""
    coordinator = _bare_coordinator()
    coordinator._devices["SN123"].update({"model": "Scuba_S1_2025", "name": "Scuba S1"})
    coordinator._apply_device_profile("SN123")
    coordinator.data = {"SN123": normalize_device_state(dict(coordinator._devices["SN123"]))}

    class FakeApi(BaseFakeApi):
        def is_mqtt_connected(self) -> bool:
            return True

        async def query_clean_path_setting(self, sn: str) -> int:
            assert sn == "SN123"
            return 1

        async def query_cleaning_mode_setting(self, sn: str) -> int:
            assert sn == "SN123"
            return 2

    coordinator.api = cast(Any, FakeApi())

    await coordinator.async_refresh_s1_capability_settings()

    assert coordinator.data["SN123"]["clean_path"].value == "Adaptive"
    assert coordinator.data["SN123"]["mode_options"].attributes["selected_mode"] == 2


@pytest.mark.asyncio
async def test_capability_refresh_skips_models_without_verified_contracts() -> None:
    """The reusable refresh path must not assume S1 commands for other models."""
    coordinator = _bare_coordinator()
    coordinator._devices["SN123"].update({"model": "Scuba_X1", "name": "Scuba X1"})
    coordinator._apply_device_profile("SN123")
    coordinator.data = {"SN123": normalize_device_state(dict(coordinator._devices["SN123"]))}

    class FakeApi(BaseFakeApi):
        def __init__(self) -> None:
            self.query_clean_path_setting = AsyncMock(return_value=1)
            self.query_cleaning_mode_setting = AsyncMock(return_value=2)

        def is_mqtt_connected(self) -> bool:
            return True

    api = FakeApi()
    coordinator.api = cast(Any, api)

    await coordinator.async_refresh_s1_capability_settings()

    api.query_clean_path_setting.assert_not_awaited()
    api.query_cleaning_mode_setting.assert_not_awaited()


def _scuba_s3_coordinator(api: Any) -> AiperDataUpdateCoordinator:
    """Bare coordinator for a docked Scuba S3 whose Machine report has no cleanPath."""
    coordinator = _bare_coordinator()
    # Representative of the issue 86 S3 Machine report while docked.
    coordinator._devices["SN123"].update(
        {"model": "Scuba_S3", "name": "Scuba S3", "machineStatus": 2, "mode": 0, "in_water": 0}
    )
    coordinator._apply_device_profile("SN123")
    coordinator.data = {"SN123": normalize_device_state(dict(coordinator._devices["SN123"]))}
    coordinator.api = cast(Any, api)
    return coordinator


class _ScubaS3Api(BaseFakeApi):
    def __init__(self, clean_path: Any, *, mqtt: bool = True) -> None:
        if isinstance(clean_path, Exception):
            self.query_clean_path_setting = AsyncMock(side_effect=clean_path)
        else:
            self.query_clean_path_setting = AsyncMock(return_value=clean_path)
        self.query_cleaning_mode_setting = AsyncMock(return_value=2)
        self._mqtt = mqtt

    def is_mqtt_connected(self) -> bool:
        return self._mqtt


@pytest.mark.asyncio
@pytest.mark.parametrize(("reported", "label"), [(1, "Adaptive"), (0, "S-shaped")])
async def test_s3_capability_refresh_reads_clean_path(reported: int, label: str) -> None:
    """The S3 select gets a current value from the read-only cloud query."""
    api = _ScubaS3Api(reported)
    coordinator = _scuba_s3_coordinator(api)
    assert coordinator.data["SN123"]["clean_path"].value is None

    await coordinator.async_refresh_s1_capability_settings()

    api.query_clean_path_setting.assert_awaited_once_with("SN123")
    # The S1-only AT mode query is never sent to the S3.
    api.query_cleaning_mode_setting.assert_not_awaited()
    assert coordinator.data["SN123"]["clean_path"].value == label
    assert coordinator.data["SN123"]["clean_path"].attributes["code"] == reported
    assert coordinator._clean_path_cache == {"SN123": reported}


@pytest.mark.asyncio
async def test_s3_capability_refresh_keeps_value_when_read_is_unknown() -> None:
    """No usable reading (e.g. the -1 sentinel) leaves the cached choice alone."""
    api = _ScubaS3Api(None)
    coordinator = _scuba_s3_coordinator(api)
    coordinator.set_clean_path_cache("SN123", 1)
    coordinator._devices["SN123"]["clean_path"] = 1
    before = coordinator.data

    await coordinator.async_refresh_s1_capability_settings()

    assert coordinator._clean_path_cache == {"SN123": 1}
    assert coordinator.data is before


@pytest.mark.asyncio
async def test_s3_capability_refresh_does_not_publish_unchanged_value() -> None:
    api = _ScubaS3Api(1)
    coordinator = _scuba_s3_coordinator(api)
    coordinator.set_clean_path_cache("SN123", 1)
    before = coordinator.data

    await coordinator.async_refresh_s1_capability_settings()

    assert coordinator.data is before


@pytest.mark.asyncio
async def test_s3_capability_refresh_yields_to_pending_selection() -> None:
    """A read taken before a Home Assistant write lands must not undo it."""
    api = _ScubaS3Api(0)
    coordinator = _scuba_s3_coordinator(api)
    coordinator.set_clean_path_cache("SN123", 1)
    coordinator.note_command_sent("SN123", "clean_path", 1)

    await coordinator.async_refresh_s1_capability_settings()

    assert coordinator._clean_path_cache == {"SN123": 1}


@pytest.mark.asyncio
async def test_s3_capability_refresh_survives_query_errors() -> None:
    api = _ScubaS3Api(RuntimeError("cloud down"))
    coordinator = _scuba_s3_coordinator(api)

    await coordinator.async_refresh_s1_capability_settings()

    assert coordinator._clean_path_cache == {}
    assert coordinator.data["SN123"]["clean_path"].value is None


@pytest.mark.asyncio
async def test_s3_capability_refresh_waits_for_mqtt() -> None:
    """The refresh keeps its MQTT gate for the S3 too."""
    api = _ScubaS3Api(1, mqtt=False)
    coordinator = _scuba_s3_coordinator(api)

    await coordinator.async_refresh_s1_capability_settings()

    api.query_clean_path_setting.assert_not_awaited()


@pytest.mark.asyncio
async def test_s3_capability_refresh_skips_s3_without_clean_path_capability() -> None:
    api = _ScubaS3Api(1)
    coordinator = _scuba_s3_coordinator(api)
    coordinator._devices["SN123"]["capabilities"] = []

    await coordinator.async_refresh_s1_capability_settings()

    api.query_clean_path_setting.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("model", ["Scuba_V3", "Scuba_P1_Pro", "Scuba_X1"])
async def test_capability_refresh_does_not_poll_other_unverified_scuba(model: str) -> None:
    """Only the S3 gains the clean-path poll; other legacy-sweep models stay off."""
    api = _ScubaS3Api(1)
    coordinator = _scuba_s3_coordinator(api)
    coordinator._devices["SN123"]["model"] = model
    coordinator._apply_device_profile("SN123")

    await coordinator.async_refresh_s1_capability_settings()

    api.query_clean_path_setting.assert_not_awaited()


@pytest.mark.asyncio
async def test_s1_capability_refresh_does_not_regress_live_state() -> None:
    """A capability response must not republish stale REST lifecycle fields."""
    coordinator = _bare_coordinator()
    coordinator._devices["SN123"].update(
        {
            "model": "Scuba_S1_2025",
            "name": "Scuba S1",
            "battLevel": 100,
            "machineStatus": 0,
            "mode": 0,
            "online": False,
            "in_water": 0,
            "runTime": 0,
        }
    )
    coordinator._apply_device_profile("SN123")
    coordinator.data = {
        "SN123": normalize_device_state(
            {
                **coordinator._devices["SN123"],
                "battLevel": 83,
                "machineStatus": 1,
                "mode": 1,
                "online": True,
                "in_water": 1,
                "runTime": 44,
            }
        )
    }

    class FakeApi(BaseFakeApi):
        def is_mqtt_connected(self) -> bool:
            return True

        async def query_clean_path_setting(self, sn: str) -> int:
            assert sn == "SN123"
            return 1

        async def query_cleaning_mode_setting(self, sn: str) -> int:
            assert sn == "SN123"
            return 1

    coordinator.api = cast(Any, FakeApi())

    await coordinator.async_refresh_s1_capability_settings()

    device = coordinator.data["SN123"]
    assert device["status"].value == "Cleaning"
    assert device["battery"].value == 83
    assert device["running"].value is True
    assert device["in_water"].value is True
    assert device["runtime"].value == 0.73
    assert device["clean_path"].value == "Adaptive"
    assert device["mode_options"].attributes["selected_mode"] == 1


def test_scuba_s1_suppresses_immediate_terminal_to_cleaning_replay() -> None:
    """A redundant stale topic cannot undo a just-reported S1 completion."""
    coordinator = _bare_coordinator()
    coordinator._devices["SN123"].update(
        {
            "model": "Scuba_S1_2025",
            "battLevel": 71,
            "machineStatus": 1,
            "mode": 1,
            "runTime": 71,
            "in_water": 1,
        }
    )
    coordinator.data["SN123"] = normalize_device_state(dict(coordinator._devices["SN123"]))

    coordinator._on_shadow_update(
        "SN123",
        {
            "_topic": "aiper/things/SN123/shadow/report",
            "type": "Machine",
            "data": {"status": 10, "cap": 9, "mode": 0, "run_time": 0, "in_water": 1},
        },
    )
    coordinator._on_shadow_update(
        "SN123",
        {
            "_topic": "$aws/things/SN123/shadow/get/accepted",
            "state": {"reported": {"Machine": {"status": 1, "cap": 71, "mode": 1, "run_time": 71, "in_water": 1}}},
        },
    )

    state = coordinator.data["SN123"]
    assert state["status"].value == "Parked"
    assert state["running"].value is False
    assert state["charging"].value is False
    assert state["battery"].value == 9
    assert state["runtime"].value == 0.0
    assert state["in_water"].value is True
    suppression = coordinator._s1.replay_suppressions["SN123"]
    assert suppression["count"] == 1
    assert suppression["source"] == "shadow_get"
    assert suppression["status"] == 1
    assert suppression["guard_seconds"] == 2.0
    assert suppression["terminal_age_seconds"] <= 2.0
    assert suppression["last_suppressed_at"]


def test_scuba_s1_allows_cleaning_after_replay_guard_expires() -> None:
    """The guard must not block a later genuine S1 cleaning transition."""
    coordinator = _bare_coordinator()
    coordinator._devices["SN123"].update(
        {
            "model": "Scuba_S1_2025",
            "battLevel": 9,
            "machineStatus": 10,
            "mode": 0,
            "runTime": 0,
            "in_water": 1,
        }
    )
    coordinator.data["SN123"] = normalize_device_state(dict(coordinator._devices["SN123"]))
    coordinator._s1.terminal_report_at = {
        "SN123": dt_util.utcnow() - timedelta(seconds=3),
    }

    coordinator._on_shadow_update(
        "SN123",
        {
            "_topic": "aiper/things/SN123/shadow/report",
            "type": "Machine",
            "data": {"status": 1, "cap": 100, "mode": 1, "run_time": 1, "in_water": 1},
        },
    )

    state = coordinator.data["SN123"]
    assert state["status"].value == "Cleaning"
    assert state["running"].value is True
    assert state["battery"].value == 100
    assert state["runtime"].value == 0.02
    assert state["in_water"].value is True
    assert not getattr(coordinator, "_s1_mqtt_replay_suppressions", {})


def test_scuba_s1_preserves_confirmed_start_across_delayed_idle_replays() -> None:
    """Redundant Idle topics cannot erase a coherent newly confirmed start."""
    coordinator = _scuba_s1_coordinator()

    coordinator._on_shadow_update(
        "SN123",
        {
            "_topic": "aiper/things/SN123/shadow/report",
            "type": "Machine",
            "data": {"status": 1, "cap": 98, "mode": 1, "run_time": 1, "in_water": 1},
        },
    )
    coordinator._on_shadow_update(
        "SN123",
        {
            "_topic": "$aws/things/SN123/shadow/get/accepted",
            "state": {"reported": {"Machine": {"status": 0, "cap": 100, "mode": 0, "run_time": 0, "in_water": 0}}},
        },
    )
    coordinator._s1.confirmed_running_report["SN123"]["received_at"] = dt_util.utcnow() - timedelta(seconds=9)
    coordinator._on_shadow_update(
        "SN123",
        {
            "_topic": "$aws/things/SN123/shadow/update/documents",
            "current": {
                "state": {"reported": {"Machine": {"status": 0, "cap": 100, "mode": 0, "run_time": 0, "in_water": 0}}}
            },
        },
    )

    state = coordinator.data["SN123"]
    assert state["status"].value == "Cleaning"
    assert state["running"].value is True
    assert state["charging"].value is False
    assert state["battery"].value == 98
    assert state["runtime"].value == 0.02
    assert state["in_water"].value is True
    suppression = coordinator._s1.replay_suppressions["SN123"]
    assert suppression["count"] == 2
    assert suppression["kind"] == "running_to_idle"
    assert suppression["status"] == 0
    assert suppression["guard_seconds"] == 15.0
    assert 8 <= suppression["age_seconds"] <= 10


def test_scuba_s1_allows_new_idle_after_start_guard_expires() -> None:
    """A later uncorrelated Idle report must not be blocked indefinitely."""
    coordinator = _scuba_s1_coordinator()
    coordinator._on_shadow_update(
        "SN123",
        {
            "type": "Machine",
            "data": {"status": 1, "cap": 98, "mode": 1, "run_time": 1, "in_water": 1},
        },
    )
    coordinator._s1.confirmed_running_report["SN123"]["received_at"] = dt_util.utcnow() - timedelta(seconds=16)

    coordinator._on_shadow_update(
        "SN123",
        {
            "type": "Machine",
            "data": {"status": 0, "cap": 98, "mode": 0, "run_time": 0, "in_water": 0},
        },
    )

    state = coordinator.data["SN123"]
    assert state["status"].value == "Idle"
    assert state["running"].value is False
    assert state["runtime"].value == 0.0
    assert state["in_water"].value is False
    assert "SN123" not in coordinator._s1.confirmed_running_report


def test_scuba_s1_suppresses_explicitly_older_idle_after_start_guard() -> None:
    """An explicitly older snapshot stays stale beyond the settling window."""
    coordinator = _scuba_s1_coordinator()
    now = dt_util.utcnow().replace(microsecond=0)
    coordinator._on_shadow_update(
        "SN123",
        {
            "timestamp": int(now.timestamp()),
            "type": "Machine",
            "data": {"status": 1, "cap": 98, "mode": 1, "run_time": 1, "in_water": 1},
        },
    )
    coordinator._s1.confirmed_running_report["SN123"]["received_at"] = now - timedelta(minutes=1)

    coordinator._on_shadow_update(
        "SN123",
        {
            "timestamp": int((now - timedelta(minutes=2)).timestamp()),
            "type": "Machine",
            "data": {"status": 0, "cap": 100, "mode": 0, "run_time": 0, "in_water": 0},
        },
    )

    state = coordinator.data["SN123"]
    assert state["status"].value == "Cleaning"
    assert state["battery"].value == 98
    assert coordinator._s1.replay_suppressions["SN123"]["kind"] == "running_to_idle"


def test_scuba_s1_terminal_status_ends_confirmed_start_immediately() -> None:
    """Parked remains authoritative even inside the start settling window."""
    coordinator = _scuba_s1_coordinator()
    coordinator._on_shadow_update(
        "SN123",
        {
            "type": "Machine",
            "data": {"status": 1, "cap": 98, "mode": 1, "run_time": 1, "in_water": 1},
        },
    )

    coordinator._on_shadow_update(
        "SN123",
        {
            "type": "Machine",
            "data": {"status": 10, "cap": 9, "mode": 0, "run_time": 0, "in_water": 1},
        },
    )

    state = coordinator.data["SN123"]
    assert state["status"].value == "Parked"
    assert state["running"].value is False
    assert state["runtime"].value == 0.0
    assert "SN123" not in coordinator._s1.confirmed_running_report


def test_scuba_s1_status_only_cleaning_does_not_guard_idle() -> None:
    """A status-only report is not enough evidence to protect a start."""
    coordinator = _scuba_s1_coordinator()
    coordinator._on_shadow_update("SN123", {"type": "Machine", "data": {"status": 1}})
    coordinator._on_shadow_update("SN123", {"type": "Machine", "data": {"status": 0}})

    assert coordinator.data["SN123"]["status"].value == "Idle"
    assert not getattr(coordinator, "_s1_mqtt_replay_suppressions", {})


def test_non_s1_start_state_is_not_guarded() -> None:
    """Unvalidated models keep their existing lifecycle semantics."""
    coordinator = _bare_coordinator()
    coordinator._devices["SN123"]["model"] = "Scuba_X1"
    coordinator._on_shadow_update(
        "SN123",
        {"type": "Machine", "data": {"status": 1, "run_time": 1, "in_water": 1}},
    )
    coordinator._on_shadow_update(
        "SN123",
        {"type": "Machine", "data": {"status": 0, "run_time": 0, "in_water": 0}},
    )

    assert coordinator.data["SN123"]["status"].value == "Idle"
    assert not getattr(coordinator, "_s1_mqtt_replay_suppressions", {})


def test_shadow_update_promotes_hydrocomm_w2_state() -> None:
    """HydroComm/W2 shadow components should become live HA sensor state."""
    coordinator = _bare_coordinator()
    coordinator._devices["W2SN"] = {
        "sn": "W2SN",
        "name": "HydroComm",
        "model": "HydroComm",
        "deviceType": "4",
        "online": True,
    }
    coordinator._last_online["W2SN"] = True
    coordinator.data["W2SN"] = normalize_device_state(dict(coordinator._devices["W2SN"]))

    coordinator._on_shadow_update(
        "W2SN",
        {
            "state": {
                "reported": {
                    "Machine": {"status": 2},
                    "W2Info": {"bal_cal": 77, "chargeType": 2, "lux": 450},
                    "W2WQS": {"result": 0, "temp": 27.5, "ph": 7.4, "orp": 668, "swpi": 91},
                    "W2LifeTime": {"sn1": "P1", "usetime1": "10", "ctime1": "1714608000"},
                    "W2SensorStatus": {"sensor1": 1, "sensor2": 0, "sensor3": 1, "ulsound": 1},
                    "W2AlarmMessage": {"Alarm": 8192, "time": "2026-05-26T12:00:00Z"},
                }
            }
        },
    )

    device = coordinator.data["W2SN"]
    assert device["status"].value == "Charging"
    assert device["charging"].value is True
    assert device["battery"].value == 77
    assert device["charge_type"].value == "Solar charging"
    assert device["solar_charging"].value is True
    assert device["temperature"].value == 27.5
    assert device["ph"].value == 7.4
    assert device["orp"].value == 668.0
    assert device["water_quality_score"].value == 91.0
    assert device["probe_1_status"].value == "Installed"
    assert device["probe_1_status"].attributes["probe_serial"] == "P1"
    assert device["warning"].value == "Battery low"


@pytest.mark.asyncio
async def test_scheduled_refresh_merges_live_rest_polling(hass: HomeAssistant) -> None:
    """Scheduled refreshes should merge light REST state such as charging."""

    class FakeApi(BaseFakeApi):
        async def get_devices(self):
            return [
                {
                    "sn": "SN123",
                    "name": "Scuba X1",
                    "model": "Scuba_X1",
                    "online": True,
                    "battLevel": 90,
                    "machineStatus": 131,
                }
            ]

        async def get_device_info(self, sn):
            raise AssertionError("metadata info should not be polled before refresh interval")

    now = dt_util.utcnow()
    coordinator = make_coordinator(FakeApi(), hass=hass)
    coordinator._devices = {
        "SN123": {
            "sn": "SN123",
            "name": "Scuba X1",
            "model": "Scuba_X1",
            "info": {"mainFirmwareVersion": "old"},
            "online": False,
        }
    }
    coordinator._last_online = {"SN123": False}
    coordinator.update_interval = timedelta(hours=1)
    coordinator._metadata_refresh = timedelta(hours=24)
    coordinator._last_metadata_fetch = {"SN123": now}
    coordinator._history_cache = {}
    coordinator._consumables_cache = {"SN123": []}
    coordinator._clean_path_cache = {}
    coordinator._command_state = {}
    coordinator.data = {
        "SN123": normalize_device_state(
            {
                **coordinator._devices["SN123"],
                "online": True,
                "battLevel": 70,
            }
        )
    }

    data = await coordinator._async_update_data()

    assert coordinator._devices["SN123"]["online"] is True
    assert data["SN123"]["online"].value is True
    assert data["SN123"]["battery"].value == 90
    assert data["SN123"]["status"].value == "Charging"
    assert coordinator._devices["SN123"]["clean_path"] is None


@pytest.mark.asyncio
async def test_rest_refresh_does_not_overwrite_mqtt_live_state(hass: HomeAssistant) -> None:
    """REST slow-refresh must not overwrite authoritative MQTT running/status/charging/mode."""

    class FakeApi(BaseFakeApi):
        async def get_devices(self):
            # REST reports stale Idle/0 for machineStatus while device is actually running
            return [
                {
                    "sn": "SN123",
                    "name": "Scuba X1",
                    "model": "Scuba_X1",
                    "online": True,
                    "battLevel": 85,
                    "machineStatus": 0,  # stale REST value: Idle
                }
            ]

        async def get_device_info(self, sn):
            raise AssertionError("metadata info should not be polled before refresh interval")

    now = dt_util.utcnow()
    coordinator = make_coordinator(FakeApi(), hass=hass)
    coordinator._devices = {
        "SN123": {
            "sn": "SN123",
            "name": "Scuba X1",
            "model": "Scuba_X1",
            "online": True,
        }
    }
    coordinator._last_online = {"SN123": True}
    coordinator.update_interval = timedelta(hours=1)
    coordinator._metadata_refresh = timedelta(hours=24)
    coordinator._last_metadata_fetch = {"SN123": now}
    coordinator._history_cache = {}
    coordinator._consumables_cache = {"SN123": []}
    coordinator._clean_path_cache = {}
    coordinator._command_state = {}
    coordinator._live_field_sources = {}
    # Simulate live MQTT state: device is actively returning to base
    coordinator.data = {
        "SN123": {
            **normalize_device_state({"sn": "SN123", "model": "Scuba_X1", "online": True}),
            **normalize_device_state({"sn": "SN123", "model": "Scuba_X1", "machineStatus": 2}),
        }
    }
    # A real MQTT report just set these fields; the source map reflects that,
    # exactly as _on_shadow_update would have recorded it in production.
    coordinator._record_live_field_sources("SN123", "mqtt", ("running", "status", "charging", "mode"), observed_at=now)

    data = await coordinator._async_update_data()

    # REST updated battery (non-MQTT field) should be applied
    assert data["SN123"]["battery"].value == 85
    # MQTT live state must be preserved despite stale REST machineStatus=0
    assert data["SN123"]["status"].value == "Returning"
    assert data["SN123"]["running"].value is True
    assert data["SN123"]["charging"].value is False


@pytest.mark.asyncio
async def test_scuba_s1_fresh_rest_charging_replaces_stale_mqtt_state(hass: HomeAssistant) -> None:
    """S1 REST charging coherently replaces a stale low-battery MQTT report."""

    class FakeApi(BaseFakeApi):
        async def get_devices(self):
            return [
                {
                    "sn": "SN123",
                    "name": "Scuba S1",
                    "model": "Scuba_S1_2025",
                    "online": True,
                    "battLevel": 56,
                    "machineStatus": 2,
                }
            ]

        async def get_device_info(self, sn):
            raise AssertionError("metadata info should not be polled before refresh interval")

        def is_mqtt_connected(self) -> bool:
            return False

    now = dt_util.utcnow()
    coordinator = make_coordinator(FakeApi(), hass=hass)
    coordinator._devices = {
        "SN123": {
            "sn": "SN123",
            "name": "Scuba S1",
            "model": "Scuba_S1_2025",
            "online": True,
            "in_water": 1,
            "mode": 1,
            "runTime": 210,
        }
    }
    coordinator._last_online = {"SN123": True}
    coordinator.update_interval = timedelta(hours=1)
    coordinator._metadata_refresh = timedelta(hours=24)
    coordinator._last_metadata_fetch = {"SN123": now}
    coordinator._history_cache = {}
    coordinator._consumables_cache = {"SN123": []}
    coordinator._clean_path_cache = {}
    coordinator._selected_mode_cache = {}
    coordinator._command_state = {}
    coordinator.data = {
        "SN123": normalize_device_state(
            {
                **coordinator._devices["SN123"],
                "battLevel": 9,
                "machineStatus": 1,
            }
        )
    }

    data = await coordinator._async_update_data()

    assert data["SN123"]["battery"].value == 56
    assert data["SN123"]["status"].value == "Charging"
    assert data["SN123"]["status"].attributes == {"code": 2}
    assert data["SN123"]["charging"].value is True
    assert data["SN123"]["running"].value is False
    assert data["SN123"]["in_water"].value is False
    assert data["SN123"]["mode"].attributes == {"code": 0}
    assert data["SN123"]["runtime"].value == 0.0
    assert coordinator._s1.reconciliation["SN123"]["trigger"] == "rest_machine_status"
    assert coordinator._s1.reconciliation["SN123"]["events"] == [
        {
            key: coordinator._s1.reconciliation["SN123"][key]
            for key in ("trigger", "observed_at", "rest_status", "battery_samples", "applied")
        }
    ]


@pytest.mark.asyncio
async def test_scuba_s1_rest_charging_defers_to_recent_mqtt_cleaning_report(hass: HomeAssistant) -> None:
    """A stale REST 'charging' snapshot must not override a fresher MQTT
    report that still shows the device actively cleaning.

    Regression test: unlike the sibling battery_rise_fallback branch, the
    rest_status-in-(2,3) branch originally had no recency check against
    MQTT at all, so a lagging REST poll could silently overwrite a live
    MQTT "Cleaning" state with "Charging".
    """

    class FakeApi(BaseFakeApi):
        async def get_devices(self):
            return [
                {
                    "sn": "SN123",
                    "name": "Scuba S1",
                    "model": "Scuba_S1_2025",
                    "online": True,
                    "battLevel": 56,
                    "machineStatus": 2,  # stale REST snapshot: Charging
                }
            ]

        async def get_device_info(self, sn):
            raise AssertionError("metadata info should not be polled before refresh interval")

        def is_mqtt_connected(self) -> bool:
            return False

    now = dt_util.utcnow()
    coordinator = make_coordinator(FakeApi(), hass=hass)
    coordinator._devices = {
        "SN123": {
            "sn": "SN123",
            "name": "Scuba S1",
            "model": "Scuba_S1_2025",
            "online": True,
            "in_water": 1,
            "mode": 1,
            "runTime": 210,
        }
    }
    coordinator._last_online = {"SN123": True}
    coordinator.update_interval = timedelta(hours=1)
    coordinator._metadata_refresh = timedelta(hours=24)
    coordinator._last_metadata_fetch = {"SN123": now}
    coordinator._history_cache = {}
    coordinator._consumables_cache = {"SN123": []}
    coordinator._clean_path_cache = {}
    coordinator._selected_mode_cache = {}
    coordinator._command_state = {}
    # A very recent MQTT report still shows the device actively Cleaning.
    coordinator._s1.last_mqtt_machine_report = {"SN123": {"observed_at": now - timedelta(seconds=5), "status": 1}}
    coordinator.data = {
        "SN123": normalize_device_state(
            {
                **coordinator._devices["SN123"],
                "machineStatus": 1,
            }
        )
    }

    data = await coordinator._async_update_data()

    # The stale REST "Charging" reading must not override the fresher,
    # correct MQTT "Cleaning" state.
    assert data["SN123"]["status"].value == "Cleaning"
    assert data["SN123"]["running"].value is True
    assert data["SN123"]["charging"].value is False


def _live_state_coordinator(hass: HomeAssistant, api: Any, now: datetime) -> AiperDataUpdateCoordinator:
    coordinator = make_coordinator(api, hass=hass)
    coordinator._devices = {
        "SN123": {
            "sn": "SN123",
            "name": "Scuba S1",
            "model": "Scuba_S1_2025",
            "online": True,
        }
    }
    coordinator._last_online = {"SN123": True}
    coordinator.update_interval = timedelta(hours=1)
    coordinator._metadata_refresh = timedelta(hours=24)
    coordinator._last_metadata_fetch = {"SN123": now}
    coordinator._history_cache = {}
    coordinator._consumables_cache = {"SN123": []}
    coordinator._clean_path_cache = {}
    coordinator._selected_mode_cache = {}
    coordinator._command_state = {}
    coordinator._s1.battery_samples = {}
    coordinator._s1.last_mqtt_machine_report = {}
    coordinator._s1.reconciliation = {}
    coordinator._live_field_sources = {}
    return coordinator


@pytest.mark.asyncio
async def test_stale_mqtt_state_yields_to_fresh_rest_after_ttl(hass: HomeAssistant) -> None:
    """Once an MQTT field ages past the TTL, a fresh REST value takes over.

    Regression: a stale MQTT "Idle" shadow could mask a fresh REST
    "Cleaning" status indefinitely.
    """

    class FakeApi(BaseFakeApi):
        async def get_devices(self):
            return [
                {
                    "sn": "SN123",
                    "name": "Scuba S1",
                    "model": "Scuba_S1_2025",
                    "online": True,
                    "battLevel": 80,
                    "machineStatus": 1,  # fresh REST: Cleaning
                    "runTime": 6,
                }
            ]

        async def get_device_info(self, sn):
            raise AssertionError("metadata info should not be polled before refresh interval")

        def is_mqtt_connected(self) -> bool:
            return False

    now = dt_util.utcnow()
    coordinator = _live_state_coordinator(hass, FakeApi(), now)
    coordinator.data = {"SN123": normalize_device_state({"sn": "SN123", "model": "Scuba_S1_2025", "machineStatus": 0})}
    # MQTT last set the live fields well beyond MQTT_LIVE_STATE_TTL ago.
    coordinator._record_live_field_sources(
        "SN123", "mqtt", ("running", "status", "charging", "mode"), observed_at=now - timedelta(minutes=20)
    )
    capability_refresh = AsyncMock()
    coordinator.async_refresh_s1_capability_settings = capability_refresh  # type: ignore[method-assign]

    data = await coordinator._async_update_data()

    capability_refresh.assert_not_awaited()
    assert data["SN123"]["status"].value == "Cleaning"
    assert data["SN123"]["running"].value is True
    assert data["SN123"]["charging"].value is False
    assert coordinator.diagnostic_field_sources["SN123"]["status"]["source"] == "rest"


@pytest.mark.asyncio
async def test_rest_charging_applies_immediately_after_mqtt_dropout(hass: HomeAssistant) -> None:
    """An explicit REST charging correction is not held back by the MQTT TTL.

    If MQTT last reported Cleaning a few minutes ago and then went silent,
    a REST device-list snapshot of Charging (status 2) is a physical-state
    correction and must apply on the next poll, not wait out the full
    MQTT_LIVE_STATE_TTL.
    """

    class FakeApi(BaseFakeApi):
        async def get_devices(self):
            return [
                {
                    "sn": "SN123",
                    "name": "Scuba S1",
                    "model": "Scuba_S1_2025",
                    "online": True,
                    "battLevel": 61,
                    "machineStatus": 2,  # REST now: Charging
                }
            ]

        async def get_device_info(self, sn):
            raise AssertionError("metadata info should not be polled before refresh interval")

        def is_mqtt_connected(self) -> bool:
            return False

    now = dt_util.utcnow()
    coordinator = _live_state_coordinator(hass, FakeApi(), now)
    coordinator._devices["SN123"].update({"in_water": 1, "mode": 1, "runTime": 180})
    coordinator.data = {"SN123": normalize_device_state({**coordinator._devices["SN123"], "machineStatus": 1})}
    # MQTT reported Cleaning 3 minutes ago (inside the TTL) then dropped.
    mqtt_seen = now - timedelta(minutes=3)
    coordinator._s1.last_mqtt_machine_report = {"SN123": {"observed_at": mqtt_seen, "status": 1}}
    coordinator._record_live_field_sources(
        "SN123", "mqtt", ("running", "status", "charging", "mode"), observed_at=mqtt_seen
    )

    data = await coordinator._async_update_data()

    assert data["SN123"]["status"].value == "Charging"
    assert data["SN123"]["charging"].value is True
    assert data["SN123"]["running"].value is False
    assert data["SN123"]["in_water"].value is False
    assert coordinator._s1.reconciliation["SN123"]["trigger"] == "rest_machine_status"


@pytest.mark.parametrize(
    ("machine_status", "reported_water", "expected_status"),
    [(1, 0, "Cleaning"), (10, None, "Offline")],
)
@pytest.mark.asyncio
async def test_scuba_s1_rest_cleaning_or_parked_implies_wet(
    hass: HomeAssistant,
    machine_status: int,
    reported_water: int | None,
    expected_status: str,
) -> None:
    """S1 Cleaning overrides stale Dry; Parked stays Wet without a newer report.

    A device physically Cleaning keeps that status even while the cloud
    online flag reads false. Parked (status 10) is not running, so it still
    resolves to Offline when the cloud flag is false.
    """

    class FakeApi(BaseFakeApi):
        async def get_devices(self):
            device = {
                "sn": "SN123",
                "name": "Scuba S1",
                "model": "Scuba_S1_2025",
                "online": False,
                "battLevel": 89,
                "machineStatus": machine_status,
            }
            if reported_water is not None:
                device["in_water"] = reported_water
            return [device]

        async def get_device_info(self, sn):
            raise AssertionError("metadata info should not be polled before refresh interval")

        def is_mqtt_connected(self) -> bool:
            return False

    now = dt_util.utcnow()
    coordinator = make_coordinator(FakeApi(), hass=hass)
    coordinator._devices = {
        "SN123": {
            "sn": "SN123",
            "name": "Scuba S1",
            "model": "Scuba_S1_2025",
            "online": False,
            "in_water": 0,
        }
    }
    coordinator._last_online = {"SN123": False}
    coordinator.update_interval = timedelta(hours=1)
    coordinator._metadata_refresh = timedelta(hours=24)
    coordinator._last_metadata_fetch = {"SN123": now}
    coordinator._history_cache = {}
    coordinator._consumables_cache = {"SN123": []}
    coordinator._clean_path_cache = {}
    coordinator._selected_mode_cache = {}
    coordinator._command_state = {}
    coordinator._s1.battery_samples = {}
    coordinator._s1.last_mqtt_machine_report = {}
    coordinator._s1.reconciliation = {}
    coordinator.data = {
        "SN123": normalize_device_state(
            {
                **coordinator._devices["SN123"],
                "battLevel": 100,
                "machineStatus": 0,
            }
        )
    }

    data = await coordinator._async_update_data()

    assert data["SN123"]["battery"].value == 89
    assert data["SN123"]["status"].value == expected_status
    assert data["SN123"]["in_water"].value is True
    assert coordinator._devices["SN123"]["in_water"] == 1


@pytest.mark.asyncio
async def test_scuba_s1_sustained_battery_rise_is_conservative_charging_fallback(
    hass: HomeAssistant,
) -> None:
    """S1 may infer charging only from a sustained rise without fresher status."""

    class FakeApi(BaseFakeApi):
        async def get_devices(self):
            return [
                {
                    "sn": "SN123",
                    "name": "Scuba S1",
                    "model": "Scuba_S1_2025",
                    "online": True,
                    "battLevel": 24,
                }
            ]

        async def get_device_info(self, sn):
            raise AssertionError("metadata info should not be polled before refresh interval")

        def is_mqtt_connected(self) -> bool:
            return False

    now = dt_util.utcnow()
    coordinator = make_coordinator(FakeApi(), hass=hass)
    coordinator._devices = {
        "SN123": {
            "sn": "SN123",
            "name": "Scuba S1",
            "model": "Scuba_S1_2025",
            "online": True,
            "machineStatus": 1,
            "in_water": 1,
            "mode": 1,
            "runTime": 210,
        }
    }
    coordinator._last_online = {"SN123": True}
    coordinator.update_interval = timedelta(hours=1)
    coordinator._metadata_refresh = timedelta(hours=24)
    coordinator._last_metadata_fetch = {"SN123": now}
    coordinator._history_cache = {}
    coordinator._consumables_cache = {"SN123": []}
    coordinator._clean_path_cache = {}
    coordinator._selected_mode_cache = {}
    coordinator._command_state = {}
    coordinator._s1.battery_samples = {
        "SN123": [
            {"observed_at": now - timedelta(minutes=5), "battery": 20},
            {"observed_at": now - timedelta(minutes=3), "battery": 22},
        ]
    }
    coordinator._s1.last_mqtt_machine_report = {}
    coordinator.data = {
        "SN123": normalize_device_state(
            {
                **coordinator._devices["SN123"],
                "battLevel": 22,
            }
        )
    }

    data = await coordinator._async_update_data()

    assert data["SN123"]["status"].value == "Charging"
    assert data["SN123"]["charging"].value is True
    assert data["SN123"]["running"].value is False
    assert data["SN123"]["in_water"].value is False
    assert coordinator._s1.reconciliation["SN123"]["trigger"] == "battery_rise_fallback"


def test_scuba_s1_battery_rise_fallback_rejects_recent_mqtt_report() -> None:
    """A newer MQTT machine report remains authoritative over battery trend."""
    coordinator = _bare_coordinator()
    now = dt_util.utcnow()
    coordinator._s1.battery_samples = {
        "SN123": [
            {"observed_at": now - timedelta(minutes=5), "battery": 20},
            {"observed_at": now - timedelta(minutes=3), "battery": 22},
            {"observed_at": now, "battery": 24},
        ]
    }
    coordinator._s1.last_mqtt_machine_report = {"SN123": {"observed_at": now - timedelta(minutes=1), "status": 1}}

    assert coordinator._s1.battery_rise_indicates_charging("SN123") is False


def test_s1_reconciliation_timeline_deduplicates_repeated_source() -> None:
    """Diagnostics retain source order without flooding on repeated REST polls."""
    coordinator = _bare_coordinator()
    coordinator._s1.reconciliation = {}
    coordinator._s1.battery_samples = {}

    coordinator._s1.record_reconciliation("SN123", trigger="mqtt_machine_status")
    coordinator._s1.record_reconciliation("SN123", trigger="rest_machine_status", rest_status=2)
    coordinator._s1.record_reconciliation("SN123", trigger="rest_machine_status", rest_status=2)

    events = coordinator._s1.reconciliation["SN123"]["events"]
    assert [(event["trigger"], event["rest_status"]) for event in events] == [
        ("mqtt_machine_status", None),
        ("rest_machine_status", 2),
    ]


def test_pending_running_intent_confirms_from_reported_status() -> None:
    """Running intent should clear when MQTT reports matching running state."""
    coordinator = _bare_coordinator()
    coordinator.note_command_sent("SN123", "running", True, source="test")

    assert coordinator.get_pending_command_target("SN123", "running") is True

    coordinator._confirm_pending_commands("SN123", {"status": 129})

    assert coordinator.get_pending_command_target("SN123", "running") is None
    assert coordinator.get_command_state("SN123")["last"]["running"]["result"] == "confirmed"


def test_pending_stopped_intent_confirms_from_idle_status() -> None:
    """Stopped intent should clear when MQTT reports an idle base status."""
    coordinator = _bare_coordinator()
    coordinator.note_command_sent("SN123", "running", False, source="test")

    assert coordinator.get_pending_command_target("SN123", "running") is False

    coordinator._confirm_pending_commands("SN123", {"status": 128})

    assert coordinator.get_pending_command_target("SN123", "running") is None
    assert coordinator.get_command_state("SN123")["last"]["running"]["result"] == "confirmed"


def test_pending_mode_intent_confirms_from_reported_mode() -> None:
    """Mode intent should use the same command bucket that the coordinator confirms."""
    coordinator = _bare_coordinator()
    coordinator.note_command_sent("SN123", "mode", 2, source="test")

    assert coordinator.get_pending_command_target("SN123", "mode") == 2

    coordinator._confirm_pending_commands("SN123", {"mode": 2})

    assert coordinator.get_pending_command_target("SN123", "mode") is None
    assert coordinator.get_command_state("SN123")["last"]["mode"]["result"] == "confirmed"


def test_pending_running_intent_expires() -> None:
    """Running intent should not outlive the coordinator pending timeout."""
    coordinator = _bare_coordinator()
    coordinator._command_state = {
        "SN123": {
            "pending": {
                "running": {
                    "target": True,
                    "since": (
                        dt_util.utcnow() - timedelta(seconds=coordinator.PENDING_TIMEOUT_SECONDS + 1)
                    ).isoformat(),
                    "source": "test",
                }
            },
            "last": {},
        }
    }

    assert coordinator.get_pending_command_target("SN123", "running") is None
    assert coordinator.get_command_state("SN123")["last"]["running"]["result"] == "timeout"


def test_clean_path_pending_uses_longer_confirmation_window() -> None:
    """S1 clean-path intent survives the normal command timeout."""
    coordinator = _bare_coordinator()
    coordinator._devices["SN123"]["model"] = "Scuba_S1_2025"
    coordinator._command_state = {
        "SN123": {
            "pending": {
                "clean_path": {
                    "target": 0,
                    "since": (
                        dt_util.utcnow() - timedelta(seconds=coordinator.PENDING_TIMEOUT_SECONDS + 1)
                    ).isoformat(),
                    "source": "test",
                }
            },
            "last": {},
        }
    }

    assert coordinator.get_pending_command_target("SN123", "clean_path") == 0


def test_clean_path_pending_window_is_not_extended_for_non_s1_models() -> None:
    """Non-S1 clean-path-capable models (e.g. Scuba S2/S3) keep the standard
    command timeout — the extended window exists only for Scuba_S1_2025's
    slower AT+AUTO? confirmation, not for every clean-path-capable model."""
    coordinator = _bare_coordinator()
    coordinator._devices["SN123"]["model"] = "Scuba_S3"
    coordinator._command_state = {
        "SN123": {
            "pending": {
                "clean_path": {
                    "target": 0,
                    "since": (
                        dt_util.utcnow() - timedelta(seconds=coordinator.PENDING_TIMEOUT_SECONDS + 1)
                    ).isoformat(),
                    "source": "test",
                }
            },
            "last": {},
        }
    }

    assert coordinator.get_pending_command_target("SN123", "clean_path") is None


@pytest.mark.asyncio
async def test_scuba_s1_clean_path_confirmation_ignores_stale_readback() -> None:
    """S1 confirmation retries until AT+AUTO? reports the requested value."""
    coordinator = _bare_coordinator()
    coordinator._devices["SN123"]["model"] = "Scuba_S1_2025"

    class FakeApi(BaseFakeApi):
        def __init__(self) -> None:
            self.responses = iter((1, 0))

        async def query_clean_path_setting(self, sn: str) -> int:
            assert sn == "SN123"
            return next(self.responses)

    coordinator.api = cast(Any, FakeApi())
    coordinator.note_command_sent("SN123", "clean_path", 0, source="test")

    confirmed = await coordinator.async_confirm_clean_path_selection("SN123", 0, retry_delays=(0, 0))

    assert confirmed is True
    assert coordinator._clean_path_cache["SN123"] == 0
    assert coordinator._devices["SN123"]["clean_path"] == 0
    assert coordinator.data["SN123"]["clean_path"].value == "S-shaped"
    assert coordinator.get_pending_command_target("SN123", "clean_path") is None
    assert coordinator.get_command_state("SN123")["last"]["clean_path"]["result"] == "confirmed"


@pytest.mark.asyncio
async def test_s1_forced_charging_preserves_fresh_mqtt_battery_over_cached_rest(hass: HomeAssistant) -> None:
    """Forced S1 charging reconciliation must only override lifecycle fields, not omit-battery cache."""
    raw = {"sn": "device", "model": "Scuba_S1_2025", "battLevel": 40}
    rest_responses: list[list[dict[str, Any]]] = [
        [{"sn": "device", "machineStatus": 2}],
        [{"sn": "device", "machineStatus": 2, "battLevel": 90}],
    ]

    class Api(BaseFakeApi):
        async def get_devices(self) -> list[dict[str, Any]]:
            return rest_responses.pop(0)

    coordinator = make_coordinator(Api(), hass=hass)
    coordinator._devices = {"device": dict(raw)}
    coordinator._last_metadata_fetch = {"device": dt_util.utcnow()}
    coordinator.data = {"device": normalize_device_state(raw)}

    coordinator._on_shadow_update("device", {"Machine": {"cap": 82}})
    assert coordinator.data["device"]["battery"].value == 82

    updated = await coordinator._async_update_data()
    assert updated["device"]["charging"].value is True
    assert updated["device"]["running"].value is False
    assert updated["device"]["in_water"].value is False
    assert updated["device"]["runtime"].value == 0.0
    assert updated["device"]["battery"].value == 82
    assert coordinator.diagnostic_field_sources["device"]["battery"]["source"] == "mqtt"

    # Once MQTT battery ages past TTL and REST carries battLevel, REST takes over.
    coordinator._live_field_sources["device"]["battery"]["observed_at"] = dt_util.utcnow() - timedelta(minutes=20)
    updated2 = await coordinator._async_update_data()
    assert updated2["device"]["battery"].value == 90
    assert coordinator.diagnostic_field_sources["device"]["battery"]["source"] == "rest"


@pytest.mark.asyncio
async def test_scuba_s1_pro_dock_state_follows_merged_battery(hass: HomeAssistant) -> None:
    """Partial MQTT and REST reports update charging without a new status code."""
    raw = {"sn": "S1PRO", "model": "Scuba_S1_Pro", "machineStatus": 0, "online": True}

    class Api(BaseFakeApi):
        async def get_devices(self) -> list[dict[str, Any]]:
            return [{"sn": "S1PRO", "battLevel": 100}]

    coordinator = make_coordinator(Api(), hass=hass, _devices={"S1PRO": dict(raw)})
    coordinator._last_metadata_fetch = {"S1PRO": dt_util.utcnow()}
    coordinator.data = {"S1PRO": normalize_device_state(raw)}

    coordinator._on_shadow_update("S1PRO", {"Machine": {"status": 2, "cap": 75}})
    charging = coordinator.data["S1PRO"]
    assert charging["status"].value == "Charging"
    assert charging["charging"].value is True
    assert charging["running"].value is False

    coordinator._on_shadow_update("S1PRO", {"Machine": {"cap": 100}})
    assert coordinator.data["S1PRO"]["status"].value == "Charged"
    assert coordinator.data["S1PRO"]["charging"].value is False

    coordinator._on_shadow_update("S1PRO", {"Machine": {"cap": 99}})
    coordinator._live_field_sources["S1PRO"]["battery"]["observed_at"] = dt_util.utcnow() - timedelta(minutes=20)
    charged = (await coordinator._async_update_data())["S1PRO"]
    assert charged["status"].value == "Charged"
    assert charged["status"].attributes == {"code": 2}
    assert charged["charging"].value is False
    assert charged["running"].value is False


def _s1_pro_shadow(machine: dict[str, Any], online: int | None, reported_at: datetime) -> dict[str, Any]:
    """Build an S1 Pro shadow snapshot whose Machine section carries its own report time."""
    reported: dict[str, Any] = {"Machine": machine}
    if online is not None:
        reported["NetStat"] = {"online": online}
    return {
        "_topic": "$aws/things/S1PRO/shadow/get/accepted",
        "state": {"reported": reported},
        "metadata": {"reported": {"Machine": {"status": {"timestamp": reported_at.timestamp()}}}},
    }


def _s1_pro_coordinator(
    hass: HomeAssistant, rest: dict[str, Any], model: str = "Scuba_S1_Pro"
) -> AiperDataUpdateCoordinator:
    """Return a coordinator holding one docked cleaner; ``rest`` is its live device-list row."""
    raw = {"sn": "S1PRO", "model": model, "machineStatus": 2, "mode": 0, "battLevel": 100, "online": True}

    class Api(BaseFakeApi):
        async def get_devices(self) -> list[dict[str, Any]]:
            return [{"sn": "S1PRO", **rest}]

    coordinator = make_coordinator(Api(), hass=hass, _devices={"S1PRO": dict(raw)})
    coordinator._last_metadata_fetch = {"S1PRO": dt_util.utcnow()}
    coordinator.data = {"S1PRO": normalize_device_state(raw)}
    return coordinator


def _s1_pro_view(coordinator: AiperDataUpdateCoordinator) -> tuple[Any, Any, Any]:
    state = coordinator.data["S1PRO"]
    return state["status"].value, state["running"].value, state["in_water"].value


S1_PRO_LAST_REPORT = {"status": 0, "mode": 1, "cap": 100, "in_water": 0}
S1_PRO_CLEANING = ("Cleaning", True, True)


@pytest.mark.asyncio
@pytest.mark.parametrize("rest_online", [{"online": False}, {"online": None}, {}])
async def test_scuba_s1_pro_submerged_clean_survives_rest_polls(
    hass: HomeAssistant, rest_online: dict[str, Any]
) -> None:
    """Issue #92: the last report before Wi-Fi drops is Idle with an active mode."""
    coordinator = _s1_pro_coordinator(hass, {"machineStatus": 0, **rest_online})
    coordinator._on_shadow_update("S1PRO", _s1_pro_shadow(S1_PRO_LAST_REPORT, None, dt_util.utcnow()))
    assert _s1_pro_view(coordinator) == ("Idle", False, False)

    coordinator._on_shadow_update("S1PRO", {"NetStat": {"online": 0}})
    assert _s1_pro_view(coordinator) == S1_PRO_CLEANING
    assert coordinator.data["S1PRO"]["status"].attributes == {"code": 0}
    assert coordinator.data["S1PRO"]["charging"].value is False

    # Once MQTT ages out, REST supplies status 0 (shown as Offline) but no mode.
    for observation in coordinator._live_field_sources["S1PRO"].values():
        observation["observed_at"] = dt_util.utcnow() - timedelta(minutes=20)
    coordinator.data = await coordinator._async_update_data()
    assert coordinator.diagnostic_field_sources["S1PRO"]["status"]["source"] == "rest"
    assert _s1_pro_view(coordinator) == S1_PRO_CLEANING


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("payload", "expected"),
    [
        ({"NetStat": {"online": 1}}, ("Idle", False, False)),
        ({"Machine": {"mode": 0}}, ("Offline", False, False)),
        ({"Machine": {"status": 2, "mode": 0}, "NetStat": {"online": 1}}, ("Charged", False, False)),
        ({"Machine": {"status": 1, "in_water": 1}}, ("Cleaning", True, True)),
    ],
)
async def test_scuba_s1_pro_submerged_clean_yields_to_new_mqtt_evidence(
    hass: HomeAssistant, payload: dict[str, Any], expected: tuple[Any, Any, Any]
) -> None:
    """Every condition that supported the inference withdraws it, water state included."""
    coordinator = _s1_pro_coordinator(hass, {})
    coordinator._on_shadow_update("S1PRO", _s1_pro_shadow(S1_PRO_LAST_REPORT, 0, dt_util.utcnow()))
    assert _s1_pro_view(coordinator) == S1_PRO_CLEANING

    coordinator._on_shadow_update("S1PRO", payload)
    assert _s1_pro_view(coordinator) == expected
    assert coordinator.data["S1PRO"]["in_water"].attributes == {}


@pytest.mark.asyncio
async def test_scuba_s1_pro_explicit_rest_online_ends_the_submerged_clean(hass: HomeAssistant) -> None:
    """The MQTT online value fills a gap in REST; it does not override REST."""
    coordinator = _s1_pro_coordinator(hass, {"online": True})
    coordinator._on_shadow_update("S1PRO", _s1_pro_shadow(S1_PRO_LAST_REPORT, 0, dt_util.utcnow()))
    coordinator.data = await coordinator._async_update_data()
    assert _s1_pro_view(coordinator) == ("Idle", False, False)


@pytest.mark.asyncio
async def test_scuba_s1_pro_submerged_clean_ends_when_rest_reports_the_dock(hass: HomeAssistant) -> None:
    """A REST-only dock status clears the inferred water state too."""
    coordinator = _s1_pro_coordinator(hass, {"machineStatus": 2, "battLevel": 60, "online": True})
    coordinator._on_shadow_update("S1PRO", _s1_pro_shadow(S1_PRO_LAST_REPORT, 0, dt_util.utcnow()))
    for observation in coordinator._live_field_sources["S1PRO"].values():
        observation["observed_at"] = dt_util.utcnow() - timedelta(minutes=20)
    coordinator.data = await coordinator._async_update_data()
    assert _s1_pro_view(coordinator) == ("Charging", False, False)


@pytest.mark.asyncio
async def test_scuba_s1_pro_submerged_clean_expires_and_replays_do_not_renew_it(hass: HomeAssistant) -> None:
    """The limit runs from the device's report time, not from when HA received it."""
    coordinator = _s1_pro_coordinator(hass, {"online": False})
    now = dt_util.utcnow()
    coordinator._on_shadow_update("S1PRO", _s1_pro_shadow(S1_PRO_LAST_REPORT, 0, now - timedelta(hours=3)))
    assert _s1_pro_view(coordinator) == S1_PRO_CLEANING

    coordinator.data["S1PRO"]["last_device_report"] = EntityState(now - timedelta(hours=5))
    coordinator.data = await coordinator._async_update_data()
    assert _s1_pro_view(coordinator) == ("Offline", False, False)

    coordinator._on_shadow_update("S1PRO", _s1_pro_shadow(S1_PRO_LAST_REPORT, 0, now - timedelta(hours=5)))
    assert _s1_pro_view(coordinator) == ("Idle", False, False)


@pytest.mark.asyncio
async def test_submerged_clean_needs_a_dated_report_and_an_s1_pro(hass: HomeAssistant) -> None:
    """An undated report or another Scuba model keeps the reported state."""
    undated = _s1_pro_coordinator(hass, {})
    undated._on_shadow_update("S1PRO", {"Machine": S1_PRO_LAST_REPORT, "NetStat": {"online": 0}})
    assert _s1_pro_view(undated) == ("Idle", False, False)

    other = _s1_pro_coordinator(hass, {}, model="Scuba_X1")
    other._on_shadow_update("S1PRO", _s1_pro_shadow(S1_PRO_LAST_REPORT, 0, dt_util.utcnow()))
    assert _s1_pro_view(other) == ("Idle", False, False)


@pytest.mark.asyncio
async def test_s3_status_only_charging_push_resets_runtime_and_survives_poll(hass: HomeAssistant) -> None:
    """An S3 status-only MQTT charging update resets runtime across subsequent REST polls."""
    raw = {"sn": "S3DEV", "model": "Scuba_S3", "machineStatus": 1, "runTime": 30, "battLevel": 80}

    class Api(BaseFakeApi):
        async def get_devices(self) -> list[dict[str, Any]]:
            return [{"sn": "S3DEV", "machineStatus": 2, "runTime": 31, "battLevel": 81}]

        # The run end opens the S3 history re-read; a failed read keeps the poll going.
        async def get_scuba_s3_cycle_schedule(self, _sn: str) -> dict[str, Any]:
            raise TimeoutError

        get_scuba_s3_history_page = get_scuba_s3_cycle_schedule

    coordinator = make_coordinator(Api(), hass=hass)
    coordinator._devices = {"S3DEV": dict(raw)}
    coordinator._last_metadata_fetch = {"S3DEV": dt_util.utcnow()}
    coordinator.data = {"S3DEV": normalize_device_state(raw)}

    coordinator._on_shadow_update("S3DEV", {"Machine": {"status": 2}})
    assert coordinator.data["S3DEV"]["runtime"].value == 0.0
    assert coordinator.diagnostic_field_sources["S3DEV"]["runtime"]["source"] == "mqtt"

    polled = await coordinator._async_update_data()
    assert polled["S3DEV"]["runtime"].value == 0.0
