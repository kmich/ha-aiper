"""Tests for Aiper status-code normalization."""

from __future__ import annotations

import pytest

from custom_components.aiper.const import status_label, status_running, status_value
from custom_components.aiper.state import normalize_device_state, normalize_machine_update


def test_status_label_uses_lower_status_bits() -> None:
    """Surfer status reports set a high bit while preserving base state."""
    assert status_value(128) == 0
    assert status_value(129) == 1
    assert status_label(128) == "Idle"
    assert status_label(129) == "Cleaning"


def test_status_running_uses_operating_base_status() -> None:
    """Running reflects actual operation, not merely the high status bit."""
    assert status_running(128) is False
    assert status_running(129) is True
    assert status_running(1) is True
    assert status_running(130) is True
    assert status_running(131) is False


def test_surfer_standby_state_is_normalized_at_boundary() -> None:
    """Surfer reports mode 5 while stopped; normalize the exposed mode to off."""
    device = {
        "model": "Surfer_S2",
        "machineStatus": 128,
        "mode": 5,
    }

    state = normalize_device_state(device)

    assert state["running"].value is False
    assert state["mode"].attributes == {"code": 0}
    assert state["mode"].value == "Off"


@pytest.mark.parametrize("code", [2, 130])
def test_surfer_s2_wired_charging(code: int) -> None:
    """The S2 reports base code 2 on the cable, even with scheduled mode (#95)."""
    device = {"deviceModel": "Surfer_S2", "machineStatus": code, "mode": 5, "runTime": 26}
    rest = normalize_device_state(device)
    mqtt = normalize_machine_update({"model": "Surfer_S2"}, {"status": code, "mode": 5, "run_time": 26})
    for state in (rest, mqtt):
        assert state["status"].value == "Charging"
        assert state["status"].attributes == {"code": 2}
        assert state["charging"].value is True
        assert state["running"].value is False
        assert state["mode"].value == "Off"
        assert state["runtime"].value == 0.0


def test_surfer_s2_idle_timer_is_not_cleaning_time() -> None:
    """Idle started before 100%, and the device timer kept advancing (#95)."""
    device = {"model": "Surfer_S2", "machineStatus": 0, "battLevel": 94, "runTime": 79}
    idle = normalize_device_state(device)
    assert idle["status"].value == "Idle"
    assert idle["charging"].value is False
    assert idle["runtime"].value == 0.0
    assert normalize_machine_update(device, {"run_time": 268}, idle)["runtime"].value == 0.0


def test_surfer_s2_status_only_stop_clears_runtime() -> None:
    """Preserve active cleaning units and solar telemetry, then clear a stale timer."""
    device = {"model": "Surfer_S2"}
    active = normalize_machine_update(device, {"status": 129, "run_time": 25, "solar_status": 1})
    assert active["running"].value is True
    assert active["solar_charging"].value is True
    assert active["runtime"].value == 0.25
    for code in (128, 130):
        stopped = normalize_machine_update(device, {"status": code}, active)
        assert stopped["runtime"].value == 0.0
        assert stopped["charging"].value is (code == 130)


def test_surfer_s1_keeps_default_returning_status() -> None:
    """The S2 observation does not establish charging behavior on other Surfers."""
    state = normalize_device_state({"model": "Surfer_S1", "machineStatus": 2})
    assert state["status"].value == "Returning"
    assert state["running"].value is True


def test_running_status_is_normalized_to_base_status() -> None:
    """Raw status is interpreted once into base status and running state."""
    device = {
        "model": "Surfer_S2",
        "machineStatus": 129,
        "mode": 1,
    }

    state = normalize_device_state(device)

    assert state["running"].value is True
    assert state["mode"].attributes == {"code": 1}
    assert state["mode"].value == "Manual"


def test_offline_flag_does_not_mask_a_running_cleaner() -> None:
    """A cleaner still reporting a live cleaning status keeps it while the
    cloud online flag reads false; a non-running one still shows Offline."""
    running = normalize_device_state({"model": "Scuba_X1", "machineStatus": 1, "online": False})
    assert running["running"].value is True
    assert running["status"].value == "Cleaning"

    idle = normalize_device_state({"model": "Scuba_X1", "machineStatus": 0, "online": False})
    assert idle["status"].value == "Offline"


def test_scuba_charging_status_is_reported_from_base_status() -> None:
    """Scuba X1 status 3/131 is charging, not running or returning."""
    state = normalize_device_state({"model": "Scuba_X1", "machineStatus": 131})

    assert state["running"].value is False
    assert state["status"].value == "Charging"
    assert state["status"].attributes == {"code": 3}
    assert state["charging"].value is True


def test_scuba_s3_reports_charging_on_status_2() -> None:
    """Scuba S3 firmware reports status 2 for the whole charge, not "returning"."""
    state = normalize_device_state({"model": "Scuba_S3", "machineStatus": 2})

    assert state["status"].value == "Charging"
    assert state["status"].attributes == {"code": 2}
    assert state["charging"].value is True
    assert state["running"].value is False


def test_scuba_s3_reports_charged_on_status_3() -> None:
    """Scuba S3 switches to status 3 once the battery reaches 100%."""
    state = normalize_device_state({"model": "Scuba_S3", "machineStatus": 3})

    assert state["status"].value == "Charged"
    assert state["status"].attributes == {"code": 3}
    assert state["charging"].value is True
    assert state["running"].value is False


def test_scuba_s3_powering_off_status() -> None:
    """REST and MQTT expose the S3 shutdown transition with its original code."""
    device = {"model": "Scuba_S3"}
    for state in (
        normalize_device_state({**device, "machineStatus": 11}),
        normalize_machine_update(device, {"status": 11}),
    ):
        assert state["status"].value == "Powering off"
        assert state["status"].attributes == {"code": 11}
        assert state["running"].value is False
        assert state["charging"].value is False

    other = normalize_device_state({"model": "Scuba_X1", "machineStatus": 11})
    assert other["status"].value == "Status 11"


def test_scuba_s3_cleaning_status_is_unchanged() -> None:
    """The S3 reports cleaning as code 1."""
    state = normalize_device_state({"model": "Scuba_S3", "machineStatus": 1})

    assert state["status"].value == "Cleaning"
    assert state["charging"].value is False
    assert state["running"].value is True


def test_scuba_s3_status_semantics_apply_to_mqtt_updates() -> None:
    """The MQTT shadow path uses the same model-specific mapping as REST."""
    rest = {"model": "Scuba_S3"}

    updates = normalize_machine_update(rest, {"status": 2, "cap": 52, "in_water": 0})

    assert updates["status"].value == "Charging"
    assert updates["charging"].value is True
    assert updates["running"].value is False


def test_scuba_s1_reports_charging_on_status_2() -> None:
    """Scuba S1 V2.0.1 reports status 2 while physically charging."""
    state = normalize_device_state({"model": "Scuba_S1_2025", "machineStatus": 2})

    assert state["status"].value == "Charging"
    assert state["status"].attributes == {"code": 2}
    assert state["charging"].value is True
    assert state["running"].value is False


@pytest.mark.parametrize(
    ("battery", "label", "charging"),
    [(75, "Charging", True), (100, "Charged", False), (None, "Docked", None), (255, "Docked", None)],
)
def test_scuba_s1_pro_docked_state(battery: int | None, label: str, charging: bool | None) -> None:
    """The S1 Pro reports code 2 across both docked captures in issue #92."""
    state = normalize_device_state({"deviceModel": "Scuba_S1_Pro", "machineStatus": 2, "battLevel": battery})
    assert state["status"].value == label
    assert state["status"].attributes == {"code": 2}
    assert state["charging"].value is charging
    assert state["running"].value is False


def test_scuba_s1_pro_offline_states_preserve_reported_status_evidence() -> None:
    """Normalizing one payload never infers a clean from an offline mode selection.

    The coordinator applies the time-limited S1 Pro inference after merging.
    """
    device = {"model": "Scuba_S1_Pro", "battLevel": 100, "online": False, "mode": 1}
    docked = normalize_device_state({**device, "machineStatus": 2})
    idle = normalize_device_state({**device, "machineStatus": 0})
    cleaning = normalize_device_state({**device, "machineStatus": 1})
    assert (docked["status"].value, docked["charging"].value) == ("Offline", False)
    assert (idle["status"].value, idle["running"].value) == ("Offline", False)
    assert (cleaning["status"].value, cleaning["running"].value) == ("Cleaning", True)


def test_scuba_s1_reports_low_battery_terminal_state_as_parked() -> None:
    """Observed status 10 is parked and non-running after the S1 cycle ends."""
    state = normalize_device_state({"model": "Scuba_S1_2025", "machineStatus": 10})

    assert state["status"].value == "Parked"
    assert state["status"].attributes == {"code": 10}
    assert state["charging"].value is False
    assert state["running"].value is False


def test_scuba_s1_status_semantics_apply_to_mqtt_updates() -> None:
    """The S1 MQTT shadow path uses the same model-specific charging map."""
    updates = normalize_machine_update(
        {"model": "Scuba_S1_2025"},
        {"status": 2, "cap": 15, "run_time": 0, "in_water": 0},
    )

    assert updates["status"].value == "Charging"
    assert updates["charging"].value is True
    assert updates["running"].value is False
    assert updates["in_water"].value is False


def test_scuba_s1_charging_forces_dry_over_replayed_wet() -> None:
    """An S1 charging report that replays the stale submerged value is dry."""
    updates = normalize_machine_update(
        {"model": "Scuba_S1_2025"},
        {"status": 2, "cap": 40, "run_time": 0, "in_water": 1},
    )

    assert updates["charging"].value is True
    assert updates["in_water"].value is False


def test_scuba_s1_charging_forces_dry_when_in_water_omitted() -> None:
    """An S1 charging report that omits in_water still resolves to dry."""
    updates = normalize_machine_update(
        {"model": "Scuba_S1_2025"},
        {"status": 2, "cap": 40, "run_time": 0},
    )

    assert updates["charging"].value is True
    assert updates["in_water"].value is False


def test_non_s1_charging_keeps_reported_in_water() -> None:
    """The dry-on-charging override is scoped to the validated S1 model."""
    updates = normalize_machine_update(
        {"model": "Scuba_S3"},
        {"status": 2, "cap": 40, "in_water": 1},
    )

    assert updates["charging"].value is True
    assert updates["in_water"].value is True


def test_scuba_s3_semantics_resolve_from_device_list_model() -> None:
    """A failed device-info call must not revert the S3 to the default encoding."""
    state = normalize_device_state({"deviceModel": "Scuba_S3", "machineStatus": 2})

    assert state["status"].value == "Charging"
    assert state["charging"].value is True


def test_other_scuba_models_keep_default_status_encoding() -> None:
    """The S3 override must not leak into other Scuba models."""
    state = normalize_device_state({"model": "Scuba_X1", "machineStatus": 2})

    assert state["status"].value == "Returning"
    assert state["charging"].value is False
    assert state["running"].value is True


def test_scuba_v3_reports_charging_on_status_2() -> None:
    """Scuba V3 reports status 2 for the whole charge (issues #38/#49)."""
    state = normalize_device_state({"model": "Scuba_V3", "machineStatus": 2})

    assert state["status"].value == "Charging"
    assert state["status"].attributes == {"code": 2}
    assert state["charging"].value is True
    assert state["running"].value is False


def test_scuba_v3_reports_charged_on_status_3() -> None:
    """Scuba V3 switches to status 3 once the battery reaches 100%."""
    state = normalize_device_state({"model": "Scuba_V3", "machineStatus": 3})

    assert state["status"].value == "Charged"
    assert state["charging"].value is True
    assert state["running"].value is False


def test_scuba_v3_cleaning_status_is_unchanged() -> None:
    """Only codes 2 and 3 differ on the V3; cleaning stays code 1."""
    state = normalize_device_state({"model": "Scuba_V3", "machineStatus": 1})

    assert state["status"].value == "Cleaning"
    assert state["charging"].value is False
    assert state["running"].value is True


def test_scuba_v3_semantics_resolve_from_device_list_model() -> None:
    """A failed device-info call must not revert the V3 to the default encoding."""
    state = normalize_device_state({"deviceModel": "Scuba_V3", "machineStatus": 2})

    assert state["status"].value == "Charging"
    assert state["charging"].value is True


def test_scuba_v3_ultra_reports_charging_on_status_2() -> None:
    """Scuba V3 Ultra (V1.1.16.4) reports status 2 on the charger, not Returning."""
    state = normalize_device_state({"deviceModel": "Scuba_V3_Ultra", "machineStatus": 2})

    assert state["status"].value == "Charging"
    assert state["charging"].value is True
    assert state["running"].value is False


def test_scuba_v3_ultra_status_7_after_finish_is_parked() -> None:
    """Status 7 follows FinishTaskReport while the cleaner waits in the water."""
    state = normalize_device_state({"model": "Scuba_V3_Ultra", "machineStatus": 7})

    assert state["status"].value == "Parked"
    assert state["charging"].value is False
    assert state["running"].value is False


def test_scuba_v3_ultra_cleaning_status_is_unchanged() -> None:
    state = normalize_device_state({"model": "Scuba_V3_Ultra", "machineStatus": 1})

    assert state["status"].value == "Cleaning"
    assert state["charging"].value is False
    assert state["running"].value is True


def test_identity_metadata_is_normalized_at_boundary() -> None:
    """Platform entities should not need model/name/firmware fallback chains."""
    device = {
        "sn": "SN123",
        "name": "Pool Bot",
        "model": "Surfer_S2",
        "fw_main": "V7.1.0",
    }

    state = normalize_device_state(device)

    device_info = state["device_info"]
    assert device_info.value == "Pool Bot"
    assert device_info.attributes["model"] == "Surfer_S2"
    assert device_info.attributes["sw_version"] == "V7.1.0"
    assert state["device_family"].value == "surfer"


def test_x1_cleaning_finish_transition_matches_documented_automation() -> None:
    """Scuba X1 status transitions from 'Cleaning' to 'Idle' as documented in automations.md."""
    cleaning = normalize_device_state({"model": "Scuba_X1", "machineStatus": 1})
    idle = normalize_device_state({"model": "Scuba_X1", "machineStatus": 0})

    assert cleaning["status"].value == "Cleaning"
    assert cleaning["running"].value is True
    assert idle["status"].value == "Idle"
    assert idle["running"].value is False
