"""Data update coordinator for Aiper integration."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable, Callable, Iterable
from contextlib import suppress
from datetime import datetime, timedelta
from typing import Any

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant, callback
from homeassistant.exceptions import ConfigEntryAuthFailed
from homeassistant.helpers.storage import Store
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator, UpdateFailed
from homeassistant.util import dt as dt_util

from .api import AiperApi, AiperAuthenticationError
from .cleaning_sessions import (
    CleaningSession,
    SessionLedger,
    candidate_from_finish,
    candidate_from_record,
)
from .command_tracker import (
    CLEAN_PATH_PENDING_TIMEOUT_SECONDS,
    PENDING_TIMEOUT_SECONDS,
    CommandTracker,
)
from .const import (
    DEFAULT_METADATA_REFRESH_HOURS,
    DOMAIN,
)
from .coordinator_parsing import (
    _clean_path_value,
    _device_report_time,
    _ensure_utc_aware,
    _finished_task_summary,
    _machine_from_reports,
    _machine_warning_time,
    _merge_discovery_metadata,
    _parse_cleaning_history,
    _parse_consumables,
    _parse_dt,
    _parse_scuba_s3_cleaning_history,
)
from .profiles import (
    SCUBA_S1_2025_MODEL,
    SCUBA_S1_PRO_MODEL,
    SCUBA_S3_MODEL,
    Capability,
    derive_device_profile,
    has_capability,
    model_key,
)
from .redaction import redact_serial, redact_topic
from .repairs import async_update_unknown_model_issues
from .report_sections import report_entity_states, scuba_s3_schedule_state
from .s1_reconciliation import S1_FORCED_LIFECYCLE_FIELDS, S1StateReconciler
from .state import (
    DevicesState,
    DeviceState,
    EntityState,
    RawDeviceData,
    _cleaner_running,
    merge_device_state,
    normalize_clean_path_update,
    normalize_device_state,
    normalize_machine_update,
    normalize_mode_options_update,
    normalize_netstat_update,
    normalize_opinfo_update,
    normalize_ota_update,
    normalize_w2_alarm_update,
    normalize_w2_info_update,
    normalize_w2_lifetime_update,
    normalize_w2_sensor_status_update,
    normalize_w2_wqs_update,
    reconcile_scuba_s1_pro_dock_state,
    reconcile_scuba_s1_pro_submerged_state,
    supported_mode_ids_from_payload,
)
from .state_common import _coerce_bool

_LOGGER = logging.getLogger(__name__)


LIVE_REFRESH_INTERVAL = timedelta(minutes=5)
S1_CAPABILITY_REFRESH_INTERVAL = timedelta(minutes=5)
# After this many consecutive failed device-list polls with MQTT also down,
# cached state is no longer presented as current (entities go unavailable).
MAX_CACHED_REST_FAILURES = 3
CLEAN_PATH_STORE_VERSION = 1
LEARNED_ROUTES_STORE_VERSION = 1
CLEANING_SESSIONS_STORE_VERSION = 1
# Newest REST history rows offered to the session ledger on each metadata refresh.
SESSION_HISTORY_ROWS = 5
# A Scuba S3 is offline under water for its whole run and only uploads the run
# record once it reaches Wi-Fi again (issue #59). When it comes back online, or
# is seen to stop running, its cloud history and schedule are re-read on up to
# this many REST polls, stopping early once a new record appears.
S3_HISTORY_REREAD_POLLS = 3
# A reconnect only counts after the S3 was seen offline at least this long. A
# run or a sleep lasts far longer, while a REST device list and MQTT NetStat
# that disagree about `online` would otherwise reopen a window on every poll.
S3_MIN_OFFLINE = timedelta(minutes=10)
# Coalesce clean-path cache writes (seconds).
CLEAN_PATH_SAVE_DELAY = 5

# How long MQTT must stay down before we stop waiting on the transport's own
# reconnect loop and rebuild the connection ourselves.
MQTT_RECONNECT_GRACE_SECONDS = 180

# Floor between forced rebuilds. Without this, an endpoint that refuses every
# connection would have us rebuilding on each poll forever.
MQTT_REBUILD_MIN_INTERVAL_SECONDS = 600

# MQTT is the preferred source for live operational state while its evidence is
# recent. Once an MQTT field has gone this long without a fresh report, a REST
# device-list value for that field is allowed to take over, so a stale shadow
# cannot mask a newer REST status indefinitely (observed on Scuba S1: a fresh
# REST "Cleaning" hidden for hours behind an older MQTT "Idle").
MQTT_LIVE_STATE_TTL = LIVE_REFRESH_INTERVAL * 2
# Per-field live keys whose source (MQTT vs REST) we track for the TTL above.
MQTT_PREFERRED_STATE_KEYS = frozenset({"running", "status", "charging", "mode", "battery", "runtime", "temperature"})
# Which normalized live fields a given raw REST device-list key stands in for.
# Used to record fresh REST evidence only for fields the poll actually carried.

REST_STATE_FIELDS: dict[str, frozenset[str]] = {
    "machineStatus": frozenset({"running", "status", "charging"}),
    "mode": frozenset({"mode"}),
    "battLevel": frozenset({"battery"}),
    "runTime": frozenset({"runtime"}),
    "temp": frozenset({"temperature"}),
}


class AiperDataUpdateCoordinator(DataUpdateCoordinator[DevicesState]):
    """Class to manage fetching Aiper data."""

    def __init__(
        self,
        hass: HomeAssistant,
        api: AiperApi,
        metadata_refresh_hours: int = DEFAULT_METADATA_REFRESH_HOURS,
        config_entry: ConfigEntry | None = None,
    ) -> None:
        """Initialize the coordinator."""
        self._metadata_refresh = timedelta(hours=max(1, int(metadata_refresh_hours)))
        self._last_online: dict[str, bool | None] = {}

        super().__init__(
            hass,
            _LOGGER,
            config_entry=config_entry,
            name=DOMAIN,
            update_interval=min(self._metadata_refresh, LIVE_REFRESH_INTERVAL),
        )
        self.api = api
        self._devices: dict[str, RawDeviceData] = {}
        self._last_metadata_fetch: dict[str, datetime] = {}
        self._history_cache: dict[str, dict[str, Any]] = {}
        # Scuba S3 serial -> (polls left, history marker when the window opened).
        self._s3_history_rereads: dict[str, tuple[int, Any]] = {}
        # Scuba S3 serial -> when it was last seen going offline.
        self._s3_offline_since: dict[str, datetime] = {}
        self._consumables_cache: dict[str, list[dict[str, Any]]] = {}
        self._clean_path_cache: dict[str, int] = {}
        self._clean_path_store: Store[dict[str, int]] | None = (
            Store(
                hass,
                CLEAN_PATH_STORE_VERSION,
                f"{DOMAIN}.clean_path_cache.{config_entry.entry_id}",
            )
            if config_entry is not None
            else None
        )
        self._routes_store: Store[dict[str, Any]] | None = (
            Store(
                hass,
                LEARNED_ROUTES_STORE_VERSION,
                f"{DOMAIN}.learned_routes.{config_entry.entry_id}",
            )
            if config_entry is not None
            else None
        )
        self._sessions_store: Store[dict[str, Any]] | None = (
            Store(
                hass,
                CLEANING_SESSIONS_STORE_VERSION,
                f"{DOMAIN}.cleaning_sessions.{config_entry.entry_id}",
            )
            if config_entry is not None
            else None
        )
        # Reconciled cleaning runs from MQTT reports and REST history, and
        # which completions were already announced.
        self._session_ledger = SessionLedger()
        self._session_quiet_before = dt_util.utcnow()
        self._selected_mode_cache: dict[str, int] = {}
        self._mqtt_mode_ids_cache: dict[str, list[int]] = {}
        # Last running GetWorkModeReport task per device (Scuba V3 Ultra); its
        # startTime dates the matching FinishTaskReport.
        self._active_tasks: dict[str, dict[str, Any]] = {}
        # Scuba S1 lifecycle heuristics and their diagnostics state.
        self._s1 = S1StateReconciler()
        # Per-device, per-field record of which source (mqtt/rest) last supplied
        # each MQTT_PREFERRED_STATE_KEYS value, with the observation time. Used
        # to decide, field by field, whether recent MQTT evidence still wins
        # over an incoming REST device-list value.
        self._live_field_sources: dict[str, dict[str, dict[str, Any]]] = {}

        # Command tracking (for community-friendly UX)
        # We do not apply optimistic state changes; instead we track pending commands
        # and mark them confirmed when the device reports the new value.
        self._commands = CommandTracker()

        self._mqtt_maintenance_task: asyncio.Task[None] | None = None
        # Consecutive polls whose device-list request failed while cached
        # device state was served instead.
        self._rest_failures = 0

        # Wall-clock time of the last successful poll, surfaced by the
        # cloud-connection "last update" sensor for offline automations.
        self.last_successful_update: datetime | None = None

    @callback
    def async_set_push_data(self, data: DevicesState) -> None:
        """Publish MQTT/command-sourced data without rescheduling the REST poll.

        ``DataUpdateCoordinator.async_set_updated_data`` restarts the refresh
        timer on every call, so a chatty device pushing MQTT reports would keep
        postponing the REST poll -- and the metadata refresh that rides on it
        -- indefinitely. Push updates only replace the data and notify
        listeners; the poll schedule and its success flag are left alone.
        """
        self.data = data
        self.async_update_listeners()

    @property
    def diagnostic_field_sources(self) -> dict[str, dict[str, dict[str, Any]]]:
        """Return value-free per-field source ages for diagnostics."""
        now = dt_util.utcnow()
        result: dict[str, dict[str, dict[str, Any]]] = {}
        for sn, fields in self._live_field_sources.items():
            result[sn] = {}
            for field, observation in fields.items():
                observed_at = _ensure_utc_aware(observation.get("observed_at"))
                result[sn][field] = {
                    "source": observation.get("source"),
                    "observed_at": observed_at.isoformat() if observed_at else None,
                    "age_seconds": (max(0, round((now - observed_at).total_seconds())) if observed_at else None),
                }
        return result

    def _record_live_field_sources(
        self,
        sn: str,
        source: str,
        fields: Iterable[str],
        *,
        observed_at: datetime,
    ) -> None:
        """Record which source most recently supplied normalized live fields."""
        observations = self._live_field_sources
        device_fields = observations.setdefault(sn, {})
        timestamp = _ensure_utc_aware(observed_at) or dt_util.utcnow()
        for field in fields:
            if field in MQTT_PREFERRED_STATE_KEYS:
                device_fields[field] = {"source": source, "observed_at": timestamp}

    def _mqtt_field_is_fresh(self, sn: str, field: str, now: datetime) -> bool:
        """Return whether a live field has MQTT evidence newer than the TTL."""
        observation = self._live_field_sources.get(sn, {}).get(field) or {}
        if observation.get("source") != "mqtt":
            return False
        observed_at = _ensure_utc_aware(observation.get("observed_at"))
        if observed_at is None:
            return False
        age = (_ensure_utc_aware(now) or dt_util.utcnow()) - observed_at
        return -LIVE_REFRESH_INTERVAL <= age <= MQTT_LIVE_STATE_TTL

    @staticmethod
    def _mqtt_observation(data: dict[str, Any]) -> tuple[datetime, bool]:
        """Return payload observation time and whether it was explicit."""
        candidates: list[Any] = [data.get("timestamp"), data.get("ts")]
        current = data.get("current")
        if isinstance(current, dict):
            candidates.extend((current.get("timestamp"), current.get("ts")))
        now = dt_util.utcnow()
        for candidate in candidates:
            parsed = _parse_dt(candidate)
            if parsed is not None and parsed <= now + LIVE_REFRESH_INTERVAL:
                return parsed, True
        return now, False

    def _apply_device_profile(self, sn: str) -> None:
        """Derive and store family/capability metadata for a device."""
        device = self._devices.setdefault(sn, {})
        profile_input = {
            **device,
            "consumables": self._consumables_cache.get(sn) or device.get("consumables") or [],
        }
        profile = derive_device_profile(profile_input)
        device["profile_family"] = profile.family.value
        device["capabilities"] = sorted(capability.value for capability in profile.capabilities)
        if model_key(profile_input) == SCUBA_S1_2025_MODEL:
            # For Scuba_S1_2025 the derived profile is authoritative: a
            # generic Scuba fallback may otherwise leave an unsupported
            # Waterline option behind, so always reconcile to the model's
            # verified mode map.
            device["supported_mode_ids"] = list(profile.mode_map.keys())
        elif not device.get("supported_mode_ids"):
            # For every other family, preserve the device-reported mode list
            # (set from supported_mode_ids_from_payload) rather than
            # overwriting it with the family-default mode map, which can
            # inject modes (e.g. Surfer's synthetic "Off") the hardware never
            # actually advertised.
            device["supported_mode_ids"] = list(profile.mode_map.keys())
        device["mode_map"] = profile.mode_map

    async def async_subscribe_all_devices(self) -> None:
        """Subscribe every known device that doesn't yet have an MQTT subscription.

        Covers a gap the transport-level reconnect can't fix on its own:
        `api.reconnect_mqtt()`'s re-subscribe step only re-subscribes serials
        it already knows about (`api.subscribed_serials()`), so if the
        *initial* connect/subscribe at setup failed for a device (or never
        ran at all), that device would otherwise stay silently unsubscribed
        forever even once MQTT is reported "connected" again. Safe to call
        repeatedly -- already-subscribed devices are skipped, and
        `api.subscribe_device` registers callbacks idempotently.
        """
        if not self.data or not self.api.is_mqtt_connected():
            return
        subscribed = self.api.subscribed_serials()
        for sn in self.data:
            if sn in subscribed:
                continue
            try:
                cb = self.make_shadow_callback(sn)
                if await self.api.subscribe_device(sn, cb):
                    await self.api.request_shadow(sn)
            except Exception as err:
                _LOGGER.debug("Failed to subscribe device %s to MQTT: %s", redact_serial(sn), err)

    async def _async_maintain_mqtt(self) -> None:
        """Keep the MQTT signing credentials warm and recover a dead connection.

        Runs on every poll, as a backgrounded task (see _async_update_data) so
        a slow reconnect attempt never delays the REST fetch that's supposed
        to keep working while MQTT is down. Refreshing credentials from here
        keeps the cached Cognito credentials warm ahead of expiry alongside the
        transport's async reconnect credential resolver.
        """
        with suppress(Exception):
            await self.api.async_refresh_mqtt_credentials()

        down_seconds = self.api.mqtt_disconnected_seconds()
        if down_seconds is None:
            # MQTT is connected right now -- opportunistically pick up any
            # device that never got subscribed (see async_subscribe_all_devices).
            with suppress(Exception):
                await self.async_subscribe_all_devices()
        if down_seconds is None or down_seconds < MQTT_RECONNECT_GRACE_SECONDS:
            return

        since_rebuild = self.api.seconds_since_mqtt_rebuild()
        if since_rebuild is not None and since_rebuild < MQTT_REBUILD_MIN_INTERVAL_SECONDS:
            _LOGGER.debug(
                "MQTT still down after %.0fs but last rebuild was only %.0fs ago; waiting",
                down_seconds,
                since_rebuild,
            )
            return

        _LOGGER.warning("MQTT has been disconnected for %.0fs; rebuilding the connection", down_seconds)
        with suppress(Exception):
            if await self.api.reconnect_mqtt():
                _LOGGER.info("MQTT reconnected after %.0fs offline", down_seconds)
                with suppress(Exception):
                    await self.async_subscribe_all_devices()

    def _start_mqtt_maintenance(self) -> None:
        """Kick off MQTT credential refresh / reconnect maintenance without blocking the poll.

        A forced reconnect involves real network round trips (disconnect,
        connect, resubscribe) that can take many seconds. Awaiting that
        inline, ahead of the REST fetch, would delay the one channel that's
        supposed to keep working while MQTT is down -- exactly backwards.
        Run it as a separate task instead, guarded so an overlapping poll
        doesn't stack a second reconnect attempt on top of one still
        running.

        Uses ConfigEntry.async_create_task (tracked, awaited on unload)
        rather than async_create_background_task (untracked, cancelled
        immediately) so an in-flight reconnect finishes cleanly instead of
        being cut off mid-rebuild, and so tests can observe it complete via
        hass.async_block_till_done().
        """
        task = self._mqtt_maintenance_task
        if task is not None and not task.done():
            return
        if self.config_entry is not None:
            self._mqtt_maintenance_task = self.config_entry.async_create_task(
                self.hass, self._async_maintain_mqtt(), "aiper_mqtt_maintenance"
            )
        else:
            self._mqtt_maintenance_task = self.hass.async_create_task(
                self._async_maintain_mqtt(), "aiper_mqtt_maintenance"
            )

    async def _read_s3_metadata(
        self, sn: str, read: Callable[[str], Awaitable[dict[str, Any]]]
    ) -> dict[str, Any] | None:
        try:
            response = await read(sn)
        except AiperAuthenticationError:
            raise
        except Exception as err:
            _LOGGER.debug("Scuba S3 metadata read failed for %s: %s", redact_serial(sn), type(err).__name__)
            return None
        return response if self.api._is_success(response) else None

    async def _async_refresh_scuba_s3_metadata(self, sn: str) -> bool:
        """Refresh the cycle schedule and Gen 4 history independently."""
        if (schedule := await self._read_s3_metadata(sn, self.api.get_scuba_s3_cycle_schedule)) is not None and (
            state := scuba_s3_schedule_state(schedule, self.api.device_zone_name(sn))
        ) is not None:
            self._devices[sn]["scuba_s3_schedule"] = state

        page = await self._read_s3_metadata(sn, self.api.get_scuba_s3_history_page)
        if page is not None:
            statistics = await self._read_s3_metadata(sn, self.api.get_scuba_s3_history_statistics)
            if (history := _parse_scuba_s3_cleaning_history(page, statistics)) is not None:
                total, hours, records = history
                self._history_cache[sn] = {
                    "total_count": total,
                    "total_hours": hours,
                    "records": records,
                    "scuba_s3": True,
                }
                self._ingest_history_sessions(sn, records)
                return True
        # A transient error on the new endpoint must never replace valid
        # previously fetched history with the empty legacy response.
        return bool(self._history_cache.get(sn, {}).get("scuba_s3"))

    def _s3_history_marker(self, sn: str) -> tuple[Any, Any]:
        """Return the run count and newest run start of the cached history."""
        history = self._history_cache.get(sn) or {}
        records = history.get("records") or []
        newest = records[0] if records else None
        return history.get("total_count"), newest.get("start") if isinstance(newest, dict) else None

    def _note_s3_run_boundary(self, sn: str, previous: DeviceState | None, updated: DeviceState) -> None:
        """Open a short history re-read window when a Scuba S3 resurfaces or stops.

        A window that is already open is left alone, so repeated reconnects
        never stack extra cloud reads. A reconnect counts only after at least
        ``S3_MIN_OFFLINE`` offline; an offline spell that started before Home
        Assistant saw it (for example at startup) counts as long enough.
        """
        if previous is None or model_key(self._devices.get(sn, {})) != SCUBA_S3_MODEL:
            return

        def _value(state: DeviceState, key: str) -> Any:
            entity = state.get(key)
            return entity.value if entity is not None else None

        now = dt_util.utcnow()
        was_online, is_online = _value(previous, "online"), _value(updated, "online")
        if is_online is False and was_online is not False:
            self._s3_offline_since[sn] = now
            return
        resurfaced = False
        if was_online is False and is_online is True:
            offline_since = self._s3_offline_since.pop(sn, None)
            resurfaced = offline_since is None or now - offline_since >= S3_MIN_OFFLINE
        stopped = _value(previous, "running") is True and _value(updated, "running") is False
        if (resurfaced or stopped) and sn not in self._s3_history_rereads:
            self._s3_history_rereads[sn] = (S3_HISTORY_REREAD_POLLS, self._s3_history_marker(sn))
            _LOGGER.debug(
                "Scuba S3 %s %s; re-reading cloud history",
                redact_serial(sn),
                "back online" if resurfaced else "stopped running",
            )

    async def _async_reread_s3_history(self, sn: str, *, already_read: bool) -> None:
        """Spend one poll of an open S3 history window; close it on a new record."""
        window = self._s3_history_rereads.get(sn)
        if window is None:
            return
        polls_left, marker = window
        if not already_read:
            await self._async_refresh_scuba_s3_metadata(sn)
        if polls_left <= 1 or self._s3_history_marker(sn) != marker:
            del self._s3_history_rereads[sn]
        else:
            self._s3_history_rereads[sn] = (polls_left - 1, marker)

    async def _async_update_data(self) -> DevicesState:
        """Fetch data from API."""
        try:
            self._start_mqtt_maintenance()
            now = dt_util.utcnow()

            # Normalize cached timestamps (defensive against earlier versions).
            for _sn, _ts in list(self._last_metadata_fetch.items()):
                self._last_metadata_fetch[_sn] = _ensure_utc_aware(_ts) or dt_util.utcnow()

            discovered_devices: list[RawDeviceData] | None = None
            rest_refreshed = False
            # Serials whose REST device-list snapshot is an explicit physical
            # correction (charging / battery-rise): its live fields override
            # MQTT this cycle regardless of MQTT recency.
            fresh_s1_rest_charging: set[str] = set()
            # Serials -> normalized live fields the REST poll actually carried.
            rest_live_fields: dict[str, set[str]] = {}
            try:
                discovered_devices = await self.api.get_devices()
                self._rest_failures = 0
                rest_refreshed = True
                _LOGGER.debug("Got %d devices from API", len(discovered_devices))
                for discovered in discovered_devices:
                    sn = discovered.get("sn")
                    if sn:
                        serial = str(sn)
                        merged_device = _merge_discovery_metadata(
                            self._devices.get(serial, {}),
                            dict(discovered),
                            include_live=True,
                        )
                        mk = model_key(merged_device)
                        if mk == SCUBA_S1_2025_MODEL:
                            self._s1.record_battery_sample(serial, discovered.get("battLevel"), now)
                        rest_live_fields[serial] = {
                            field
                            for raw_key, fields in REST_STATE_FIELDS.items()
                            if discovered.get(raw_key) is not None
                            for field in fields
                        }
                        if mk == SCUBA_S1_2025_MODEL and self._s1.reconcile_rest_device(
                            serial,
                            discovered,
                            merged_device,
                            rest_live_fields[serial],
                            now=now,
                            mqtt_preferred_fields=MQTT_PREFERRED_STATE_KEYS,
                        ):
                            fresh_s1_rest_charging.add(serial)
                        self._devices[serial] = merged_device
            except AiperAuthenticationError:
                raise
            except Exception as err:
                if not self._devices:
                    raise
                self._rest_failures += 1
                if self._rest_failures >= MAX_CACHED_REST_FAILURES and not self.api.is_mqtt_connected():
                    # Neither channel is delivering fresh data: stop presenting
                    # the cached snapshot as current so entities go unavailable.
                    raise UpdateFailed(
                        f"Aiper device list unavailable for {self._rest_failures} polls and MQTT is down: {err}"
                    ) from err
                _LOGGER.debug("Live device refresh failed, using cached device state: %s", err)

            devices = list(self._devices.values())
            metadata_due_serials: set[str] = set()
            for device in devices:
                sn = device.get("sn")
                if not sn:
                    continue
                last_metadata = _ensure_utc_aware(self._last_metadata_fetch.get(str(sn)))
                if last_metadata is None or (now - last_metadata) >= self._metadata_refresh:
                    metadata_due_serials.add(str(sn))

            for device in devices:
                sn = device.get("sn")
                if not sn:
                    continue

                sn = str(sn)
                metadata_due = sn in metadata_due_serials

                current_device_state = (self.data or {}).get(sn) if self.data else None
                online_entity = current_device_state.get("online") if current_device_state else None
                online_state = _coerce_bool((self._devices.get(sn) or {}).get("online"))
                if online_state is None:
                    online_state = (
                        online_entity.value
                        if online_entity is not None and isinstance(online_entity.value, bool)
                        else None
                    )
                if online_state is None:
                    online_state = self._last_online.get(sn)

                self._last_online[sn] = online_state

                self._devices[sn]["online"] = online_state
                if online_state is False:
                    self._devices[sn]["ble"] = 0
                    self._devices[sn]["sta"] = 0
                    self._devices[sn]["nearFieldBind"] = 0
                    self._devices[sn]["link"] = 0
                    self._devices[sn]["wifiName"] = None
                    self._devices[sn]["wifiRssi"] = None

                if metadata_due:
                    info = None
                    try:
                        info = await self.api.get_device_info(sn)
                    except Exception as err:
                        _LOGGER.debug("Device info metadata refresh failed for %s: %s", redact_serial(sn), err)
                    if isinstance(info, dict):
                        self._devices[sn]["info"] = info

                    using_s3_history = model_key(self._devices[sn]) == SCUBA_S3_MODEL and (
                        await self._async_refresh_scuba_s3_metadata(sn)
                    )
                    raw_hist = None
                    if not using_s3_history:
                        try:
                            raw_hist = await self.api.get_cleaning_history(sn)
                        except Exception as err:
                            _LOGGER.debug("Cleaning history fetch failed for %s: %s", redact_serial(sn), err)
                    if raw_hist is not None:
                        try:
                            total_count, total_hours, records = _parse_cleaning_history(raw_hist)
                        except Exception as err:
                            _LOGGER.debug("Cleaning history parse failed for %s: %s", redact_serial(sn), err)
                            total_count, total_hours, records = None, None, []
                        _LOGGER.debug(
                            "Cleaning history parsed for %s: count=%s hours=%s records=%d",
                            redact_serial(sn),
                            total_count,
                            total_hours,
                            len(records),
                        )
                        self._history_cache[sn] = {
                            "total_count": total_count,
                            "total_hours": total_hours,
                            "records": records,
                            "raw": raw_hist,
                        }
                        self._ingest_history_sessions(sn, records)

                    raw_cons = None
                    try:
                        raw_cons = await self.api.get_consumables(sn)
                    except Exception as err:
                        _LOGGER.debug("Consumables fetch failed for %s: %s", redact_serial(sn), err)
                    cons_list = _parse_consumables(raw_cons)
                    # Always update cache when the call returned (even if parsing yielded empty),
                    # to avoid requiring an integration reload to observe new values.
                    if raw_cons is not None:
                        self._consumables_cache[sn] = cons_list
                    self._last_metadata_fetch[sn] = now

                if model_key(self._devices[sn]) == SCUBA_S3_MODEL:
                    await self._async_reread_s3_history(sn, already_read=metadata_due)

                hist = self._history_cache.get(sn) or {}
                total_hours = hist.get("total_hours")
                records = hist.get("records") or []
                last_record = records[0] if isinstance(records, list) and records else None
                self._devices[sn]["total_cleanings"] = hist.get("total_count")
                self._devices[sn]["total_cleaning_hours"] = total_hours
                self._devices[sn]["total_cleaning_minutes"] = (
                    round(float(total_hours) * 60) if isinstance(total_hours, (int, float)) else None
                )
                self._devices[sn]["cleaning_records"] = records
                if isinstance(last_record, dict):
                    self._devices[sn]["last_cleaning_mode"] = last_record.get("mode")
                    self._devices[sn]["last_cleaning_start"] = last_record.get("start")
                    self._devices[sn]["last_cleaning_duration_min"] = last_record.get("duration_min")
                elif hist.get("scuba_s3"):
                    self._devices[sn]["last_cleaning_mode"] = None
                    self._devices[sn]["last_cleaning_start"] = None
                    self._devices[sn]["last_cleaning_duration_min"] = None

                # Derive supported modes only from observed info metadata (or
                # MQTT GetWorkMode when info omits them). Family profiles
                # provide typed defaults when neither is present.
                info = self._devices[sn].get("info")
                supported_ids = supported_mode_ids_from_payload(info) if isinstance(info, dict) else []
                explicit_supported_modes = bool(supported_ids)
                if not supported_ids:
                    cached_mqtt_modes = self._mqtt_mode_ids_cache.get(sn)
                    if cached_mqtt_modes:
                        supported_ids = list(cached_mqtt_modes)
                        explicit_supported_modes = True
                self._devices[sn]["supported_mode_ids"] = supported_ids
                self._devices[sn]["supported_modes_explicit"] = explicit_supported_modes

                # Canonicalize optional info fields if discovery metadata provides them.
                info_data = info if isinstance(info, dict) else {}
                if info_data.get("model") is not None:
                    self._devices[sn]["model"] = info_data.get("model")
                self._devices[sn]["fw_main"] = info_data.get("mainFirmwareVersion")
                self._devices[sn]["fw_mcu"] = info_data.get("mcuFirmwareVersion")
                self._devices[sn]["ip_address"] = info_data.get("ip")
                self._devices[sn]["ap_hotspot"] = info_data.get("wifiName")
                self._devices[sn]["bluetooth_name"] = info_data.get("bleName")
                self._devices[sn]["consumables"] = self._consumables_cache.get(sn) or []
                self._apply_device_profile(sn)
                if has_capability(self._devices[sn], Capability.CLEAN_PATH):
                    self._devices[sn]["clean_path"] = self._clean_path_cache.get(sn)
                else:
                    self._devices[sn]["clean_path"] = None
                self._devices[sn]["selected_mode"] = self._selected_mode_cache.get(sn)

            # Expire pending commands (UI hints)
            for _sn in list(self._command_state.keys()):
                with suppress(Exception):
                    self.expire_pending_commands(_sn)

            # Publish normalized device data.
            result: DevicesState = {}
            for sn, device in self._devices.items():
                normalized = normalize_device_state(device)
                current = (self.data or {}).get(sn) if self.data else None
                if current:
                    # Reconcile live machine state field by field. Recent MQTT
                    # evidence wins (the shadow is the fastest signal), but once
                    # an MQTT field ages past MQTT_LIVE_STATE_TTL the REST
                    # device-list value for that field is allowed through, so a
                    # stale shadow cannot mask a newer REST status forever.
                    #
                    # An explicit REST physical correction (fresh_s1_rest_charging:
                    # charging / battery-rise) overrides MQTT for this cycle
                    # regardless of recency. Fields the REST poll did not carry
                    # are left to whatever MQTT last set them to.
                    forced_rest = sn in fresh_s1_rest_charging
                    incoming_rest_fields = rest_live_fields.get(sn, set())
                    for key in MQTT_PREFERRED_STATE_KEYS:
                        if (forced_rest and key in S1_FORCED_LIFECYCLE_FIELDS) or (
                            key in incoming_rest_fields and not self._mqtt_field_is_fresh(sn, key, now)
                        ):
                            if key in normalized:
                                self._record_live_field_sources(sn, "rest", (key,), observed_at=now)
                        else:
                            normalized.pop(key, None)
                    result[sn] = merge_device_state(current, normalized, ignore_none=True)
                    reconcile_scuba_s1_pro_dock_state(device, result[sn])
                    reconcile_scuba_s1_pro_submerged_state(device, result[sn], now)
                    self._note_s3_run_boundary(sn, current, result[sn])
                else:
                    self._record_live_field_sources(sn, "rest", rest_live_fields.get(sn, set()), observed_at=now)
                    result[sn] = normalized
                if model_key(device) == SCUBA_S3_MODEL:
                    if isinstance(schedule_state := device.get("scuba_s3_schedule"), EntityState):
                        result[sn]["next_scheduled_clean"] = schedule_state
                    if self._history_cache.get(sn, {}).get("scuba_s3"):
                        for field in (
                            "total_cleanings",
                            "total_cleaning_time",
                            "total_cleaning_time_minutes",
                            "last_cleaning_mode",
                            "last_cleaning_start",
                            "last_cleaning_duration",
                        ):
                            result[sn][field] = normalized[field]

            _LOGGER.debug("Coordinator updated devices=%s", [redact_serial(sn) for sn in result])
            if rest_refreshed:
                self.last_successful_update = dt_util.utcnow()
            with suppress(Exception):
                async_update_unknown_model_issues(self.hass, self._devices)
            return result

        except AiperAuthenticationError as err:
            # Stored credentials stopped working after setup (e.g. the
            # password was changed in the app): start Home Assistant's
            # reauth flow instead of failing every poll forever.
            conn = getattr(self.api, "connection", None)
            if conn is not None:
                conn.mark_fatal(err)
            raise ConfigEntryAuthFailed("Aiper rejected the stored credentials") from err
        except Exception as err:
            # DataUpdateCoordinator logs UpdateFailed itself (once per outage).
            raise UpdateFailed(f"Error communicating with API: {err}") from err

    def handle_shadow_update(self, sn: str, data: dict[str, Any]) -> None:
        """Handle a normalized MQTT payload for one device.

        The MQTT transport invokes subscription callbacks on the event loop
        (and ``call_soon_threadsafe`` safely decouples callback execution into
        Home Assistant's loop). During shutdown the loop may already be
        closed; late messages are dropped.
        """
        with suppress(RuntimeError):
            self.hass.loop.call_soon_threadsafe(self._apply_shadow_update, str(sn), data)

    def make_shadow_callback(self, sn: str) -> Callable[[str, dict[str, Any]], None]:
        """Return the MQTT shadow callback for a device (signature: ``(sn, data)``)."""
        return self.handle_shadow_update

    def _apply_shadow_update(self, sn: str, data: Any) -> None:
        """Apply a shadow update and notify listeners (runs on HA loop)."""
        if not isinstance(data, dict):
            # A bare JSON scalar/array carries no device state.
            _LOGGER.debug("Ignoring non-object MQTT payload for %s (%s)", redact_serial(sn), type(data).__name__)
            return
        _LOGGER.debug(
            "Shadow update for %s topic=%s keys=%s", redact_serial(sn), redact_topic(data.get("_topic")), list(data)
        )
        self._on_shadow_update(sn, data)

    def _on_shadow_update(self, sn: str, data: dict[str, Any]) -> None:
        """Process shadow update from MQTT."""
        topic = data.get("_topic") if isinstance(data, dict) else None
        mqtt_observed_at, mqtt_observed_at_explicit = self._mqtt_observation(data)
        mqtt_received_at = dt_util.utcnow()

        def _publish_updates(updates: DeviceState) -> None:
            if not updates:
                return
            device = self._devices.get(sn, {})
            current = (self.data or {}).get(sn) if self.data else None
            if current is None:
                current = normalize_device_state(device)
            new_data: DevicesState = dict(self.data or {})
            new_data[sn] = merge_device_state(current, updates)
            reconcile_scuba_s1_pro_dock_state(device, new_data[sn])
            reconcile_scuba_s1_pro_submerged_state(device, new_data[sn], mqtt_received_at)
            self._note_s3_run_boundary(sn, current, new_data[sn])
            self.async_set_push_data(new_data)

        def _cache_clean_path(update: DeviceState) -> None:
            clean_path = update.get("clean_path")
            if clean_path is None:
                return
            code = clean_path.attributes.get("code")
            if code is not None:
                self.set_clean_path_cache(sn, int(code))

        def _clean_path_updates(payload: Any) -> DeviceState:
            if not isinstance(payload, dict):
                return {}
            update = normalize_clean_path_update(payload)
            _cache_clean_path(update)
            return update

        if isinstance(topic, str) and "shadow/update/delta" in topic:
            state = data.get("state") if isinstance(data, dict) else None
            delta_machine = state.get("Machine") if isinstance(state, dict) else None
            _publish_updates(_clean_path_updates(delta_machine))
            _LOGGER.debug("Ignoring desired-only shadow delta for %s", redact_serial(sn))
            return

        payload = data

        # AWS IoT shadow 'documents' messages: extract current.state.reported when present.
        if isinstance(topic, str) and "shadow/update/documents" in topic and isinstance(data, dict):
            current = data.get("current") or {}
            if isinstance(current, dict):
                cur_state = current.get("state") or {}
                if isinstance(cur_state, dict):
                    desired = cur_state.get("desired")
                    if isinstance(desired, dict):
                        _publish_updates(_clean_path_updates(desired.get("Machine")))
                    if isinstance(cur_state.get("reported"), dict):
                        payload = cur_state.get("reported") or {}
                    else:
                        payload = cur_state

        # Standard shadow payloads: only accept reported state. Desired/delta is
        # command intent, not current device state, except cleanPath preference on
        # firmwares that never report it.
        if isinstance(payload, dict) and isinstance(payload.get("state"), dict):
            state_payload = payload.get("state") or {}
            for candidate in (state_payload.get("desired"), state_payload.get("delta")):
                if isinstance(candidate, dict):
                    _publish_updates(_clean_path_updates(candidate.get("Machine")))
            if isinstance(state_payload.get("reported"), dict):
                payload = state_payload.get("reported") or {}
            else:
                if any(key in state_payload for key in ("desired", "delta")):
                    _LOGGER.debug(
                        "Ignoring non-reported shadow update for %s (keys=%s)",
                        redact_serial(sn),
                        list(state_payload.keys()),
                    )
                    return
                if isinstance(state_payload, dict):
                    payload = state_payload

        if not isinstance(payload, dict):
            return

        raw_device = self._devices.setdefault(sn, {})
        self._apply_device_profile(sn)
        current_state = (self.data or {}).get(sn) if self.data else None
        updates: DeviceState = {}
        machine: dict[str, Any] = {}

        if "Machine" in payload and isinstance(payload.get("Machine"), dict):
            machine = dict(payload.get("Machine") or {})
        elif "machine" in payload and isinstance(payload.get("machine"), dict):
            machine = dict(payload.get("machine") or {})
        elif payload.get("type") == "Machine":
            machine_data = payload.get("data") or {}
            for key in (
                "status",
                "mode",
                "cap",
                "warn",
                "run_time",
                "in_water",
                "warn_code",
                "temp",
                "solar_status",
                "solarStatus",
                "link",
                "cleanPath",
                "clean_path",
            ):
                if key in machine_data and machine_data.get(key) is not None:
                    machine[key] = machine_data.get(key)

            report = machine_data.get("report")
            if isinstance(report, str):
                parsed = self._parse_machine_report(report)
                if parsed:
                    machine.update({key: value for key, value in parsed.items() if key != "records"})

        report_machine = _machine_from_reports(payload)
        if report_machine:
            machine = {**report_machine, **machine}

        if machine:
            if model_key(raw_device) == SCUBA_S1_2025_MODEL:
                machine = self._s1.apply_mqtt_machine(
                    sn,
                    machine,
                    observed_at=mqtt_observed_at,
                    observed_at_explicit=mqtt_observed_at_explicit,
                    received_at=mqtt_received_at,
                    topic=topic,
                )
            updates = merge_device_state(updates, normalize_machine_update(raw_device, machine, current_state))

        warning_code = machine.get("warn_code")
        if model_key(raw_device) == SCUBA_S3_MODEL and type(warning_code) is int and 0 <= warning_code < (1 << 63):
            warning_time = _machine_warning_time(data)
            if warning_time is None and (
                not isinstance(topic, str)
                or "/shadow/" not in topic
                or (topic.endswith("/shadow/update/accepted") and mqtt_observed_at_explicit)
            ):
                warning_time = mqtt_observed_at

            previous = (current_state or {}).get("scuba_s3_warning_code")
            if (
                warning_time is not None
                and warning_time <= mqtt_received_at + LIVE_REFRESH_INTERVAL
                and (previous is None or warning_time >= previous.attributes["observed_at"])
            ):
                updates["scuba_s3_warning_code"] = EntityState(warning_code, {"observed_at": warning_time})

        netstat: dict[str, Any] = {}
        if "NetStat" in payload and isinstance(payload.get("NetStat"), dict):
            netstat = dict(payload.get("NetStat") or {})
        elif "netstat" in payload and isinstance(payload.get("netstat"), dict):
            netstat = dict(payload.get("netstat") or {})
        elif payload.get("type") == "NetStat" and isinstance(payload.get("data"), dict):
            netstat = dict(payload.get("data") or {})

        if netstat:
            updates = merge_device_state(updates, normalize_netstat_update(netstat))
        online_update = updates.get("online")
        curr_mqtt_online = online_update.value if online_update else None
        if curr_mqtt_online is not None:
            self._last_online[sn] = curr_mqtt_online
            if model_key(raw_device) == SCUBA_S1_PRO_MODEL:
                # A poll whose row omits ``online`` falls back to this cache. Its
                # older dock value would end an inferred clean (issue #92).
                raw_device["online"] = curr_mqtt_online

        for key in ("OpInfo", "OpInfoReport", "OtaStatus", "CycleWork", "GetWorkMode", "RubbishBoxStatus"):
            component = None
            if key in payload and isinstance(payload.get(key), dict):
                component = payload.get(key) or {}
            elif payload.get("type") == key and isinstance(payload.get("data"), dict):
                component = payload.get("data") or {}
            if not isinstance(component, dict):
                continue
            lower_key = key.lower()
            if lower_key in ("opinfo", "opinforeport"):
                interim_state = merge_device_state(current_state, updates) if updates else current_state
                updates = merge_device_state(updates, normalize_opinfo_update(component, interim_state))
            elif lower_key == "otastatus":
                updates = merge_device_state(updates, normalize_ota_update(component))
            elif lower_key == "getworkmode":
                mode_ids = supported_mode_ids_from_payload(component)
                if mode_ids:
                    self._mqtt_mode_ids_cache[sn] = mode_ids
                    raw_device["supported_mode_ids"] = mode_ids
                    raw_device["supported_modes_explicit"] = True
                    self._apply_device_profile(sn)
                    capabilities = list(raw_device.get("capabilities") or [])
                    updates["capabilities"] = EntityState(capabilities)
                    updates["device_family"] = EntityState(
                        raw_device.get("profile_family"),
                        {"capabilities": capabilities},
                    )
                updates = merge_device_state(updates, normalize_mode_options_update(raw_device, component))
                updates = merge_device_state(updates, normalize_clean_path_update(component))
            else:
                updates = merge_device_state(updates, normalize_clean_path_update(component))
            _cache_clean_path(updates)

        for key in ("W2Info", "W2WQS", "W2LifeTime", "W2SensorStatus", "W2AlarmMessage"):
            component = None
            if key in payload and isinstance(payload.get(key), dict):
                component = payload.get(key) or {}
            elif payload.get("type") == key and isinstance(payload.get("data"), dict):
                component = payload.get("data") or {}
            if not isinstance(component, dict):
                continue

            interim_state = merge_device_state(current_state, updates) if updates else current_state
            if key == "W2Info":
                updates = merge_device_state(updates, normalize_w2_info_update(component))
            elif key == "W2WQS":
                updates = merge_device_state(updates, normalize_w2_wqs_update(component))
            elif key == "W2LifeTime":
                updates = merge_device_state(updates, normalize_w2_lifetime_update(component, interim_state))
            elif key == "W2SensorStatus":
                updates = merge_device_state(updates, normalize_w2_sensor_status_update(component, interim_state))
            elif key == "W2AlarmMessage":
                updates = merge_device_state(updates, normalize_w2_alarm_update(component))

        work_mode = payload.get("GetWorkModeReport")
        if (
            isinstance(work_mode, dict)
            and isinstance(work_mode.get("task"), dict)
            and _coerce_bool(work_mode.get("working"))
        ):
            self._active_tasks[sn] = dict(work_mode["task"])
        finish = payload.get("FinishTaskReport")
        if isinstance(finish, dict):
            summary = _finished_task_summary(finish, self._active_tasks.get(sn), dt_util.get_default_time_zone())
            for key, value in summary.items():
                updates[key] = EntityState(value)
            candidate = candidate_from_finish(sn, finish, summary)
            if candidate is not None:
                self._session_ledger.ingest(sn, candidate, quiet_before=self._session_quiet_before)
                self._save_sessions()
        if has_capability(raw_device, Capability.REPORT_SECTIONS):
            updates.update(report_entity_states(payload, dt_util.now(), dt_util.get_default_time_zone()))

        if machine or isinstance(work_mode, dict) or isinstance(finish, dict):
            report_time = _device_report_time(data, mqtt_received_at + LIVE_REFRESH_INTERVAL)
            if (
                report_time is None
                and mqtt_observed_at_explicit
                and isinstance(topic, str)
                and topic.endswith("/shadow/update/accepted")
            ):
                # An accepted write can carry its own time without field metadata.
                # A GET or documents snapshot timestamp only dates the snapshot.
                report_time = mqtt_observed_at
            previous = (current_state or {}).get("last_device_report")
            if report_time is not None and (previous is None or report_time > previous.value):
                updates["last_device_report"] = EntityState(report_time)

        # Update last-seen time on any MQTT activity.
        if sn in self._devices:
            self._devices[sn]["last_seen"] = dt_util.utcnow()

        # Mark any live machine fields this payload carried as MQTT-sourced, so
        # the next REST refresh defers to them until they age past the TTL.
        self._record_live_field_sources(sn, "mqtt", updates.keys(), observed_at=dt_util.utcnow())
        _publish_updates(updates)

        # Confirm pending commands when the device reports the new value.
        with suppress(Exception):
            self._confirm_pending_commands(sn, machine)

    @staticmethod
    def _parse_machine_report(report: str) -> dict[str, Any]:
        """Parse Aiper Machine report strings into structured fields."""
        result: dict[str, Any] = {}
        try:
            lines = [ln.strip() for ln in report.splitlines() if ln.strip()]
            for ln in lines:
                if ln.startswith("+INFO:"):
                    parts = ln.split(":", 1)[1].split(",")
                    parts = [p.strip() for p in parts if p.strip()]
                    # Known order (observed): status, mode, cap, warn, run_time, in_water[, warn_code]
                    if len(parts) >= 3:
                        result["status"] = int(parts[0])
                        result["mode"] = int(parts[1])
                        result["cap"] = int(parts[2])
                    if len(parts) >= 4:
                        result["warn"] = int(parts[3])
                    if len(parts) >= 5:
                        result["run_time"] = int(parts[4])
                    if len(parts) >= 6:
                        result["in_water"] = int(parts[5])
                    if len(parts) >= 7:
                        result["warn_code"] = int(parts[6])
                elif ln.startswith("+WARN:"):
                    # Observed: "+WARN:0" or "+WARN:1,<code>".
                    parts = ln.split(":", 1)[1].split(",")
                    parts = [p.strip() for p in parts if p.strip()]
                    if len(parts) >= 1:
                        result["warn"] = int(parts[0])
                    if len(parts) >= 2:
                        result["warn_code"] = int(parts[1])
                elif ln.startswith("+WORKMODE:") or ln.startswith("+MODE:"):
                    # Some firmwares respond with explicit mode lines.
                    # Example patterns (unconfirmed): "+WORKMODE:<n>" or "+MODE:<n>".
                    try:
                        val = ln.split(":", 1)[1].split(",", 1)[0].strip()
                        result["mode"] = int(val)
                    except Exception:
                        pass
        except Exception:
            return {}
        return result

    def diagnostics(self) -> dict[str, Any]:
        """Return coordinator state for the diagnostics download (unredacted)."""
        image_urls: dict[str, Any] = {}
        for sn, device in (self.data or {}).items():
            picture = device.get("entity_picture") if isinstance(device, dict) else None
            if picture is not None and picture.value:
                image_urls[sn] = picture.value
        return {
            "coordinator": {
                "last_update_success": self.last_update_success,
                "update_interval_seconds": int(self.update_interval.total_seconds()) if self.update_interval else 0,
                "last_successful_update": (
                    self.last_successful_update.isoformat() if self.last_successful_update else None
                ),
                "consecutive_rest_failures": self._rest_failures,
            },
            "devices": self.data or {},
            "field_sources": self.diagnostic_field_sources,
            "state_reconciliation": self._s1.reconciliation,
            "mqtt_replay_suppressions": self._s1.replay_suppressions,
            "cleaning_sessions": self._session_ledger.summary(),
            "device_model_images": image_urls,
            "command_state": self._command_state,
        }

    def has_scuba_s1_device(self) -> bool:
        """Return True if any known device is a Scuba_S1_2025."""
        return any(model_key(device) == SCUBA_S1_2025_MODEL for device in self._devices.values())

    # -----------------
    # Command tracking
    # -----------------

    PENDING_TIMEOUT_SECONDS = PENDING_TIMEOUT_SECONDS
    CLEAN_PATH_PENDING_TIMEOUT_SECONDS = CLEAN_PATH_PENDING_TIMEOUT_SECONDS

    @property
    def _command_state(self) -> dict[str, dict[str, dict[str, Any]]]:
        """Expose underlying CommandTracker state for diagnostics and tests."""
        return self._commands.state

    @_command_state.setter
    def _command_state(self, value: dict[str, dict[str, dict[str, Any]]]) -> None:
        self._commands.state = value

    def note_command_sent(self, sn: str, kind: str, target: Any, *, source: str = "select") -> None:
        """Record that a command was sent and mark it pending until confirmed."""
        self._commands.note_sent(sn, kind, target, source=source)
        self.async_update_listeners()

    def note_command_failed(
        self,
        sn: str,
        kind: str,
        target: Any,
        *,
        reason: str | None = None,
        source: str = "select",
    ) -> None:
        """Record a command failure and clear any matching pending entry."""
        self._commands.note_failed(sn, kind, target, reason=reason, source=source)
        self.async_update_listeners()

    def get_command_state(self, sn: str) -> dict[str, Any]:
        """Return a shallow copy of pending/last command state for entities."""
        return self._commands.get_state(sn)

    async def async_refresh_metadata(self, sn: str) -> None:
        """Force a slow metadata refresh for one device."""
        self._last_metadata_fetch.pop(sn, None)
        await self.async_request_refresh()

    def clear_command_state(self, sn: str) -> None:
        """Clear local pending/last command tracking for one device."""
        if self._commands.clear(sn):
            self.async_update_listeners()

    def get_pending_command_target(self, sn: str, kind: str) -> Any:
        """Return a non-expired pending command target, if present."""
        self.expire_pending_commands(sn)
        return self._commands.get_pending_target(sn, kind)

    def expire_pending_commands(self, sn: str) -> None:
        """Expire pending commands that have not been confirmed within the timeout."""
        is_s1 = model_key(self._devices.get(sn) or {}) == SCUBA_S1_2025_MODEL
        if self._commands.expire(sn, is_s1=is_s1):
            self.async_update_listeners()

    def _confirm_pending_commands(self, sn: str, machine: dict[str, Any]) -> None:
        """Mark pending commands confirmed when reported state matches targets."""
        raw_device = self._devices.get(sn) or {}
        if self._commands.confirm(sn, machine, running_fn=lambda status: _cleaner_running(raw_device, status)):
            self.async_update_listeners()

    # -----------------
    # Clean path cache
    # -----------------

    @staticmethod
    def _extract_clean_path_value(machine: dict[str, Any]) -> int | None:
        """Return the normalized clean-path value a Machine payload reports, if any."""
        return _clean_path_value(machine.get("cleanPath"))

    def set_clean_path_cache(self, sn: str, value: int) -> None:
        """Update and persist the last confirmed clean-path preference."""
        normalized = int(value)
        if self._clean_path_cache.get(sn) == normalized:
            return
        self._clean_path_cache[sn] = normalized
        if self._clean_path_store is not None:
            self._clean_path_store.async_delay_save(lambda: dict(self._clean_path_cache), CLEAN_PATH_SAVE_DELAY)

    async def async_restore_clean_path_cache(self) -> None:
        """Restore last confirmed clean paths before the first refresh."""
        store = self._clean_path_store
        if store is None:
            return
        try:
            restored = await store.async_load()
        except Exception as err:
            _LOGGER.debug("Clean-path cache restore failed: %s", err)
            return
        if not isinstance(restored, dict):
            return
        for sn, value in restored.items():
            normalized = _clean_path_value(value)
            if isinstance(sn, str) and normalized in (0, 1):
                self._clean_path_cache[sn] = normalized

    # -----------------
    # Cleaning sessions
    # -----------------

    async def async_restore_cleaning_sessions(self) -> None:
        """Restore recognized sessions before any history or retained MQTT is processed."""
        store = self._sessions_store
        if store is None:
            return
        try:
            restored = await store.async_load()
        except Exception as err:
            _LOGGER.debug("Cleaning-session restore failed: %s", err)
            return
        self._session_ledger = SessionLedger.from_store(restored)

    def _save_sessions(self) -> None:
        """Persist the ledger, coalescing bursts of writes."""
        if self._sessions_store is not None:
            self._sessions_store.async_delay_save(self._session_ledger.to_store, CLEAN_PATH_SAVE_DELAY)

    async def async_flush_cleaning_sessions(self) -> None:
        """Save announcements before a reloaded entry can read the ledger."""
        if self._sessions_store is not None:
            await self._sessions_store.async_save(self._session_ledger.to_store())

    def _ingest_history_sessions(self, sn: str, records: list[dict[str, Any]]) -> None:
        """Offer the newest REST history rows to the ledger.

        The first history seen for a device seeds the ledger quietly so that
        installing or upgrading never announces old runs.
        """
        ledger = self._session_ledger
        first = not ledger.is_baselined(sn)
        for record in records[:SESSION_HISTORY_ROWS]:
            candidate = candidate_from_record(sn, record)
            if candidate is not None:
                ledger.ingest(sn, candidate, quiet_before=self._session_quiet_before)
        if first:
            ledger.baseline(sn)
        self._save_sessions()

    def pending_completions(self) -> list[tuple[str, CleaningSession]]:
        """Return confirmed completions that have not been announced yet."""
        return self._session_ledger.pending()

    def mark_completion_announced(self, sn: str, session_id: str) -> None:
        """Record (and persist) that a completion was announced."""
        if self._session_ledger.mark_announced(sn, session_id):
            self._save_sessions()

    async def async_restore_learned_routes(self) -> None:
        """Restore learned per-model command routes and persist future changes.

        The API remembers which REST/AT variant worked for a model so it does
        not repeat discovery sweeps; persisting that survives restarts.
        """
        store = self._routes_store
        if store is None:
            return
        try:
            restored = await store.async_load()
        except Exception as err:
            _LOGGER.debug("Learned-route restore failed: %s", err)
            restored = None
        self.api.restore_learned_routes(restored)

        def _save() -> None:
            store.async_delay_save(lambda: self.api.learned_routes, CLEAN_PATH_SAVE_DELAY)

        self.api.on_learned_routes_changed = _save

    async def async_refresh_s1_capability_settings(self, *, publish: bool = True) -> None:
        """Refresh S1 (and Scuba S3 clean path) capabilities outside REST polls.

        The persistence, scheduling, and capability-only publication pattern is
        reusable. Query contracts remain profile-gated; only the S1 contracts
        have been validated on hardware. The S3 clean-path read is a paced,
        read-only REST query that is not yet verified on S3 hardware.
        """
        if not self.api.is_mqtt_connected():
            return

        changed = False
        for sn, device in self._devices.items():
            if model_key(device) == SCUBA_S3_MODEL:
                changed |= await self._async_refresh_s3_clean_path(sn, device)
                continue
            if model_key(device) != SCUBA_S1_2025_MODEL:
                continue

            if has_capability(device, Capability.CLEAN_PATH):
                try:
                    clean_path = await self.api.query_clean_path_setting(sn)
                    if clean_path in (0, 1):
                        previous = self._clean_path_cache.get(sn)
                        self.set_clean_path_cache(sn, clean_path)
                        device["clean_path"] = clean_path
                        changed |= previous != clean_path
                except Exception as err:
                    _LOGGER.debug("Clean-path query failed for %s: %s", redact_serial(sn), err)

            try:
                selected_mode = await self.api.query_cleaning_mode_setting(sn)
                if selected_mode in (1, 2, 3, 5):
                    selected_mode_cache = self._selected_mode_cache
                    previous_mode = selected_mode_cache.get(sn)
                    selected_mode_cache[sn] = selected_mode
                    device["selected_mode"] = selected_mode
                    changed |= previous_mode != selected_mode
            except Exception as err:
                _LOGGER.debug("Cleaning-mode query failed for %s: %s", redact_serial(sn), err)

        if publish and changed and self.data:
            data = dict(self.data)
            for sn, device in self._devices.items():
                if sn in data:
                    normalized = normalize_device_state(device)
                    capability_updates = {
                        key: normalized[key] for key in ("clean_path", "mode_options") if key in normalized
                    }
                    data[sn] = merge_device_state(data[sn], capability_updates, ignore_none=True)
            self.async_set_push_data(data)

    async def _async_refresh_s3_clean_path(self, sn: str, device: RawDeviceData) -> bool:
        """Cache a Scuba S3 clean path read from the cloud; return whether it changed.

        The S3 Machine report has no cleanPath, so without this read the
        select stays unknown until a value is picked in Home Assistant. A
        pending clean-path command wins: a read taken before the write lands
        must not replace the value just selected.
        """
        if not has_capability(device, Capability.CLEAN_PATH):
            return False
        try:
            clean_path = await self.api.query_clean_path_setting(sn)
        except Exception as err:
            _LOGGER.debug("Clean-path query failed for %s: %s", redact_serial(sn), type(err).__name__)
            return False
        if clean_path not in (0, 1) or self.get_pending_command_target(sn, "clean_path") is not None:
            return False
        previous = self._clean_path_cache.get(sn)
        self.set_clean_path_cache(sn, clean_path)
        device["clean_path"] = clean_path
        return previous != clean_path

    async def async_confirm_clean_path_selection(
        self,
        sn: str,
        target: int,
        *,
        retry_delays: tuple[float, ...] = (1.0, 2.0, 3.0, 4.0),
    ) -> bool:
        """Wait for an S1 clean-path write to propagate and confirm by query."""
        device = self._devices.get(sn) or {}
        if model_key(device) != SCUBA_S1_2025_MODEL:
            return False

        for delay in retry_delays:
            await asyncio.sleep(delay)
            try:
                reported = await self.api.query_clean_path_setting(sn)
            except Exception as err:
                _LOGGER.debug("Clean-path confirmation query failed for %s: %s", redact_serial(sn), err)
                continue
            if reported == int(target):
                self.set_clean_path_cache(sn, int(target))
                self._devices[sn]["clean_path"] = int(target)
                if self.data and sn in self.data:
                    data = dict(self.data)
                    data[sn] = merge_device_state(data[sn], normalize_clean_path_update({"cleanPath": int(target)}))
                    self.async_set_push_data(data)
                self._confirm_pending_commands(sn, {"cleanPath": int(target)})
                return True
        return False
