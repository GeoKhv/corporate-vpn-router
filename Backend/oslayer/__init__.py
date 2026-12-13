# SPDX-License-Identifier: GPL-3.0-or-later
"""Operating-system layer of the engine. See Platforms/Windows/ARCHITECTURE.ru.md."""
from __future__ import annotations

import sys
from typing import Optional

from .contracts import (ControlServer, Inherited, Lifeline, LifelineEnd,
                        PacketChannel, System)

__all__ = ['ControlServer', 'Inherited', 'Lifeline', 'LifelineEnd', 'PacketChannel',
           'System', 'current', 'use']

_current: Optional[System] = None


def _detect() -> System:
    if sys.platform == 'win32':
        from .windows import WindowsSystem
        return WindowsSystem()
    if sys.platform == 'darwin':
        from .darwin import DarwinSystem
        return DarwinSystem()
    raise RuntimeError('UNSUPPORTED_PLATFORM')


def current() -> System:
    """The System for this process, created on first use."""
    global _current
    if _current is None:
        _current = _detect()
    return _current


def use(system: Optional[System]) -> None:
    """Replace the System, for tests. None restores detection."""
    global _current
    _current = system
