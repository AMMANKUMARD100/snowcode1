"""In-memory Server-Sent Events (SSE) hub for real-time KavachUPI UI updates without page reloads."""

import asyncio
from datetime import datetime, timezone
import json
import threading
from typing import Any, Dict, List, Optional, Set, Tuple


class RealtimeEventHub:
    """Thread-safe broadcaster pushing JSON events to connected SSE clients."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        # list of (user_id, role, asyncio.Queue, loop)
        self._subscribers: List[Tuple[str, str, asyncio.Queue, asyncio.AbstractEventLoop]] = []

    def subscribe(self, user_id: str, role: str) -> asyncio.Queue:
        loop = asyncio.get_running_loop()
        q: asyncio.Queue = asyncio.Queue(maxsize=100)
        with self._lock:
            self._subscribers.append((user_id, role, q, loop))
        return q

    def unsubscribe(self, queue: asyncio.Queue) -> None:
        with self._lock:
            self._subscribers = [s for s in self._subscribers if s[2] is not queue]

    def publish(
        self,
        event_type: str,
        payload: Dict[str, Any],
        target_user_ids: Optional[Set[str]] = None,
        include_admins: bool = True,
    ) -> None:
        """Broadcast an event from sync or async backend code."""
        envelope = {
            "event": event_type,
            "data": payload,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        serialized = json.dumps(envelope)

        with self._lock:
            subs = list(self._subscribers)

        for sub_uid, sub_role, q, loop in subs:
            should_send = (
                target_user_ids is None
                or sub_uid in target_user_ids
                or (include_admins and sub_role == "admin")
            )
            if not should_send:
                continue

            def _push(queue=q, msg=serialized):
                try:
                    if queue.full():
                        queue.get_nowait()
                    queue.put_nowait(msg)
                except Exception:
                    pass

            try:
                loop.call_soon_threadsafe(_push)
            except RuntimeError:
                pass


event_hub = RealtimeEventHub()
