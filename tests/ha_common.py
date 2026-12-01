"""Home Assistant test helpers from whichever pytest plugin is installed.

Home Assistant 2026.11 and later publish the official ``pytest-homeassistant``
package, which the dev environment uses. The minimum supported Home Assistant
(2024.12) predates it and is tested with ``pytest-homeassistant-custom-component``.
Both expose the same helpers under ``<package>.common``.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pytest_homeassistant.common import (
        MockConfigEntry,
        MockModule,
        async_fire_time_changed,
        mock_config_flow,
        mock_integration,
        mock_platform,
    )
else:
    try:
        from pytest_homeassistant.common import (
            MockConfigEntry,
            MockModule,
            async_fire_time_changed,
            mock_config_flow,
            mock_integration,
            mock_platform,
        )
    except ImportError:
        from pytest_homeassistant_custom_component.common import (
            MockConfigEntry,
            MockModule,
            async_fire_time_changed,
            mock_config_flow,
            mock_integration,
            mock_platform,
        )

__all__ = [
    "MockConfigEntry",
    "MockModule",
    "async_fire_time_changed",
    "mock_config_flow",
    "mock_integration",
    "mock_platform",
]
