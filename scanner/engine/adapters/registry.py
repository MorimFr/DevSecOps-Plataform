"""Adapter registry. A new tool is one new adapter registered here (FR-ANL-10)."""

from __future__ import annotations

from dsp_common.contracts import AdapterInfo
from engine.adapters.base import ScannerAdapter


class AdapterRegistry:
    def __init__(self) -> None:
        self._adapters: dict[str, ScannerAdapter] = {}

    def register(self, adapter: ScannerAdapter) -> None:
        if adapter.id in self._adapters:
            raise ValueError(f"adapter {adapter.id} already registered")
        self._adapters[adapter.id] = adapter

    def get(self, adapter_id: str) -> ScannerAdapter | None:
        return self._adapters.get(adapter_id)

    def ids(self) -> list[str]:
        return list(self._adapters)

    def describe(self) -> list[AdapterInfo]:
        return [
            AdapterInfo(
                id=a.id,
                display_name=a.display_name,
                version=a.version,
                categories=sorted(a.categories),
                default_timeout_seconds=a.default_timeout_seconds,
            )
            for a in self._adapters.values()
        ]
