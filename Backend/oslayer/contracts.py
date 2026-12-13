# SPDX-License-Identifier: GPL-3.0-or-later
"""What the engine needs from the operating system, and nothing else.

Each operation answers one narrow question and knows nothing about VPNs.
DarwinSystem keeps the existing macOS behaviour; WindowsSystem is its peer.
"""
from __future__ import annotations

import socket
import subprocess
from abc import ABC, abstractmethod
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Mapping, Optional, Sequence


@dataclass(frozen=True)
class Inherited:
    """A descriptor handed to a child process.

    ``token`` is the number the child receives in argv or the environment.
    ``native`` is what the OS needs to let it through: a file descriptor for
    ``pass_fds`` on POSIX, a handle for ``handle_list`` on Windows.
    """
    token: int
    native: int


class PacketChannel(ABC):
    """A private datagram link between the engine and the SOCKS worker."""

    @property
    @abstractmethod
    def local(self) -> socket.socket:
        """The engine's end: non-blocking, one IP packet per datagram."""

    @abstractmethod
    def receive(self) -> Optional[bytes]:
        """One datagram from the worker, or None when nothing is waiting."""

    @abstractmethod
    def child_end(self) -> Inherited:
        """The worker's end, to be inherited by exactly one child."""

    @abstractmethod
    def release_child_end(self) -> None:
        """Close the parent's copy of the worker's end after the spawn."""

    @abstractmethod
    def would_block(self, error: OSError) -> bool:
        """True when a send failed only because the peer is slow."""

    @abstractmethod
    def close(self) -> None:
        """Close both ends. Safe to call more than once."""


class Lifeline(ABC):
    """Ends a child when the parent closes its end or dies."""

    @abstractmethod
    def child_end(self) -> Inherited: ...

    @abstractmethod
    def release_child_end(self) -> None: ...

    @abstractmethod
    def close(self) -> None: ...


class LifelineEnd(ABC):
    """The child's end of a Lifeline."""

    @abstractmethod
    def fileno(self) -> int:
        """For select(): readable when the parent wrote or closed its end."""

    @abstractmethod
    def parent_gone(self) -> bool:
        """Read once after select(); True when the parent end has closed."""

    @abstractmethod
    def close(self) -> None: ...


class ControlServer(ABC):
    """A per-user, local-only one-byte command endpoint."""

    @abstractmethod
    def fileno(self) -> int:
        """For select(): readable when a client is waiting."""

    @abstractmethod
    def accept(self) -> Optional[socket.socket]:
        """An authenticated client, or None if it failed authentication."""

    @abstractmethod
    def close(self) -> None: ...


class System(ABC):
    """Facade over the operating-system services the engine relies on."""

    name: str
    exe_suffix: str

    @property
    @abstractmethod
    def data_dir(self) -> Path:
        """The per-user folder with profiles, receipts and run state."""

    @abstractmethod
    def lock_instance(self, path: Path) -> object:
        """Hold an exclusive lock for the process lifetime or raise OSError.

        The returned object must be kept alive; dropping it releases the lock.
        """

    @abstractmethod
    def packet_channel(self) -> PacketChannel: ...

    @abstractmethod
    def lifeline(self) -> Lifeline: ...

    @abstractmethod
    def adopt_lifeline(self, token: int) -> "LifelineEnd":
        """In the child: wrap the inherited lifeline ``token``."""

    @abstractmethod
    def adopt_packet_end(self, token: int) -> Inherited:
        """In the child: the inherited packet end, to pass on to ocproxy as VPNFD."""

    @abstractmethod
    def close_inherited(self, value: Inherited) -> None: ...

    @abstractmethod
    def spawn_worker(self, argv: Sequence[str], env: Mapping[str, str],
                     inherited: Sequence[Inherited], *, group: bool, pipes: bool = False) -> subprocess.Popen:
        """Start a child that inherits only ``inherited``; stdio goes to DEVNULL,
        or stdin and stdout are pipes to this process when ``pipes`` is set.

        ``group`` puts the child in its own group so stop_worker can end the
        whole tree, as the SSL worker needs.
        """

    @abstractmethod
    def stop_worker(self, proc: subprocess.Popen, timeout: float) -> None:
        """Wait for a graceful exit, then end the child's group."""

    @abstractmethod
    def watch_parent(self, on_lost: Callable[[], None]) -> None:
        """Call ``on_lost`` (from any thread) once the parent process is gone."""

    @abstractmethod
    def on_stop(self, loop, callback: Callable[[], None]) -> None:
        """Route the platform's interrupt and terminate requests to ``callback``."""

    @abstractmethod
    def event_loop_factory(self) -> Optional[Callable[[], object]]:
        """The asyncio loop type the engine needs, or None for the default.

        The packet device uses loop.add_reader, which Windows offers only on
        the selector loop.
        """

    @abstractmethod
    def handle_stop_signals(self, handler: Callable[[], None]) -> None:
        """Synchronous variant for processes without an event loop."""

    @abstractmethod
    def listener_pids(self, port: int, pid: Optional[int] = None, *,
                      loopback_only: bool = False, timeout: float = 8) -> list[str]:
        """PIDs with a TCP listener on ``port``, optionally only ``pid``.

        ``loopback_only`` limits the answer to 127.0.0.1. Raises when the
        system cannot answer; callers treat that as unverified.
        """

    @abstractmethod
    def parent_pid(self, pid: int) -> Optional[int]: ...

    @abstractmethod
    def control_server(self, name: str) -> ControlServer:
        """Bind the command endpoint ``name`` in the current directory."""

    @abstractmethod
    def control_client(self, name: str, timeout: float) -> socket.socket:
        """Connect and authenticate to ``name``. Raises like socket.connect."""
