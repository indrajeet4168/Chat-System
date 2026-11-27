import threading
from datetime import datetime, timezone


class PresenceRegistry:
    """Thread-safe in-memory registry mapping user_id -> set of active Socket.IO session IDs."""

    def __init__(self):
        self._lock = threading.Lock()
        self._user_sockets: dict[int, set[str]] = {}
        self._socket_user: dict[str, int] = {}

    def connect(self, user_id: int, sid: str) -> bool:
        """Register a socket for user_id. Returns True if user transitioned from offline to online."""
        with self._lock:
            sids = self._user_sockets.setdefault(user_id, set())
            was_offline = len(sids) == 0
            sids.add(sid)
            self._socket_user[sid] = user_id
            return was_offline

    def disconnect(self, sid: str) -> tuple[int | None, bool]:
        """Unregister a socket. Returns (user_id, went_offline)."""
        with self._lock:
            user_id = self._socket_user.pop(sid, None)
            if user_id is None:
                return None, False
            sids = self._user_sockets.get(user_id)
            if sids:
                sids.discard(sid)
                if len(sids) == 0:
                    self._user_sockets.pop(user_id, None)
                    return user_id, True
            return user_id, False

    def is_online(self, user_id: int) -> bool:
        with self._lock:
            return len(self._user_sockets.get(user_id, ())) > 0

    def online_count(self) -> int:
        with self._lock:
            return len(self._user_sockets)

    def online_user_ids(self) -> list[int]:
        with self._lock:
            return list(self._user_sockets.keys())

    def clear(self):
        with self._lock:
            self._user_sockets.clear()
            self._socket_user.clear()


presence_registry = PresenceRegistry()


def mark_user_last_seen(db, User, user_id: int):
    user = db.session.get(User, user_id)
    if user:
        user.last_seen = datetime.now(timezone.utc)
        db.session.commit()
