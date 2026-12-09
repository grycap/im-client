#! /usr/bin/env python
#
# IM - Infrastructure Manager
# Copyright (C) 2011 - GRyCAP - Universitat Politecnica de Valencia
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <http://www.gnu.org/licenses/>.

import asyncio
import threading
from typing import Any, Awaitable


class AsyncRunner:
    """Run coroutines synchronously on one dedicated event loop."""

    def __init__(self) -> None:
        """Create and start the daemon thread that owns the event loop."""
        self._loop = asyncio.new_event_loop()
        self._closed = False
        self._thread = threading.Thread(target=self._run_loop, name="im-client-async", daemon=True)
        self._thread.start()

    def _run_loop(self) -> None:
        asyncio.set_event_loop(self._loop)
        self._loop.run_forever()
        self._loop.close()

    def run(self, awaitable: Awaitable[Any]) -> Any:
        """
        Schedule a coroutine and return its result or raise its exception.

        Arguments:
           - awaitable: Coroutine to execute on the runner's event loop.
        Returns: The value returned by the coroutine.
        Raises: :py:class:`RuntimeError` if called after ``close``, or the coroutine's own exception.
        """
        if self._closed:
            raise RuntimeError("The IM client is closed")
        future = asyncio.run_coroutine_threadsafe(awaitable, self._loop)
        return future.result()

    def close(self) -> None:
        """
        Stop the event loop and release its thread.

        The operation is idempotent. Coroutines must not be submitted after closing the runner.
        Returns: `None`.
        """
        if self._closed:
            return
        self._closed = True
        self._loop.call_soon_threadsafe(self._loop.stop)
        if threading.current_thread() is not self._thread:
            self._thread.join()
