import threading
import time
from collections import OrderedDict


class TTLCache:
    """Small thread-safe cache: entries expire after `ttl` seconds; oldest are dropped past `max_items`."""

    def __init__(self, ttl: float, max_items: int = 5000):
        self.ttl, self.max_items = ttl, max_items
        self._data = OrderedDict()
        self._lock = threading.Lock()

    def get(self, key):
        with self._lock:
            item = self._data.get(key)
            if item is None:
                return None
            expires, value = item
            if expires < time.monotonic():
                del self._data[key]
                return None
            self._data.move_to_end(key)
            return value

    def set(self, key, value, ttl: float = None):
        with self._lock:
            self._data[key] = (time.monotonic() + (self.ttl if ttl is None else ttl), value)
            self._data.move_to_end(key)
            while len(self._data) > self.max_items:
                self._data.popitem(last=False)

    def clear(self):
        with self._lock:
            self._data.clear()

    def __len__(self):
        return len(self._data)
