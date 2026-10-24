"""Session-isolated, TTL-bounded synthetic context backed by ChromaDB."""

import hashlib
import math
import re
import time
import uuid
from collections.abc import Callable

DEFAULT_TTL_SECONDS = 600.0
DEFAULT_MAX_ENTRIES = 500
MAX_SESSION_ID_LENGTH = 128
MAX_CONTENT_LENGTH = 4096
MAX_QUERY_LENGTH = 2048
EMBEDDING_DIMENSIONS = 128
_TOKEN_PATTERN = re.compile(r"[a-zA-Z0-9_.-]+")


class ContextRetentionError(ValueError):
    """Raised when context input or retention settings are invalid."""


def _embed(text: str) -> list[float]:
    """Create deterministic local feature-hash embeddings without model downloads."""
    vector = [0.0] * EMBEDDING_DIMENSIONS
    tokens = _TOKEN_PATTERN.findall(text.lower())
    for token in tokens:
        digest = hashlib.sha256(token.encode("utf-8")).digest()
        index = int.from_bytes(digest[:4], "big") % EMBEDDING_DIMENSIONS
        sign = 1.0 if digest[4] & 1 else -1.0
        vector[index] += sign
    norm = math.sqrt(sum(value * value for value in vector))
    if norm:
        vector = [value / norm for value in vector]
    return vector


class ContextRetentionStore:
    """Store and retrieve synthetic context with session isolation and explicit TTL."""

    def __init__(
        self,
        *,
        ttl_seconds: float = DEFAULT_TTL_SECONDS,
        max_entries: int = DEFAULT_MAX_ENTRIES,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, (int, float)):
            raise ContextRetentionError("ttl_seconds must be a positive number")
        if not math.isfinite(ttl_seconds) or ttl_seconds <= 0:
            raise ContextRetentionError("ttl_seconds must be a positive finite number")
        if isinstance(max_entries, bool) or not isinstance(max_entries, int) or max_entries < 1:
            raise ContextRetentionError("max_entries must be a positive integer")

        try:
            import chromadb
        except ImportError as exc:
            raise RuntimeError(
                "ChromaDB is required; install PhantomNet with the context extra"
            ) from exc

        self.ttl_seconds = float(ttl_seconds)
        self.max_entries = max_entries
        self._clock = clock
        client = chromadb.EphemeralClient()
        self._collection = client.create_collection(
            name=f"phantomnet_ctx_{uuid.uuid4().hex}",
            metadata={"hnsw:space": "cosine"},
        )

    @staticmethod
    def _validate_session(session_id: str) -> None:
        if (
            not isinstance(session_id, str)
            or not session_id.strip()
            or len(session_id) > MAX_SESSION_ID_LENGTH
        ):
            raise ContextRetentionError("session_id must be a non-empty string of at most 128 characters")

    @staticmethod
    def _validate_content(content: str, *, maximum: int, field: str) -> None:
        if not isinstance(content, str) or not content.strip():
            raise ContextRetentionError(f"{field} must be a non-empty string")
        if len(content) > maximum:
            raise ContextRetentionError(f"{field} exceeds maximum length")

    def _purge_expired(self, now: float) -> int:
        records = self._collection.get(include=["metadatas"])
        expired_ids = []
        for record_id, metadata in zip(records["ids"], records["metadatas"]):
            created_at = metadata.get("created_at")
            if not isinstance(created_at, (int, float)) or now - created_at >= self.ttl_seconds:
                expired_ids.append(record_id)
        if expired_ids:
            self._collection.delete(ids=expired_ids)
        return len(expired_ids)

    def _current_time(self) -> float:
        """Return a validated timestamp from the injected clock."""
        try:
            now = float(self._clock())
        except (TypeError, ValueError, OverflowError) as exc:
            raise ContextRetentionError(
                "clock must return a finite timestamp"
            ) from exc
        if not math.isfinite(now):
            raise ContextRetentionError("clock must return a finite timestamp")
        return now

    def cleanup(self) -> int:
        """Delete expired entries and return the number removed."""
        return self._purge_expired(self._current_time())

    def add(self, session_id: str, content: str) -> str:
        """Add synthetic context; returns its opaque record ID."""
        self._validate_session(session_id)
        self._validate_content(content, maximum=MAX_CONTENT_LENGTH, field="content")
        now = self._current_time()

        self._purge_expired(now)
        records = self._collection.get(include=["metadatas"])
        excess = len(records["ids"]) - self.max_entries + 1
        if excess > 0:
            ordered = sorted(
                zip(records["ids"], records["metadatas"]),
                key=lambda item: (item[1].get("created_at", 0), item[0]),
            )
            self._collection.delete(ids=[record_id for record_id, _ in ordered[:excess]])

        record_id = uuid.uuid4().hex
        self._collection.add(
            ids=[record_id],
            documents=[content],
            embeddings=[_embed(content)],
            metadatas=[{"session_id": session_id, "created_at": now}],
        )
        return record_id

    def retrieve(
        self,
        session_id: str,
        query: str,
        *,
        limit: int = 5,
    ) -> list[dict]:
        """Retrieve unexpired context from one session, ordered by vector similarity."""
        self._validate_session(session_id)
        self._validate_content(query, maximum=MAX_QUERY_LENGTH, field="query")
        if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
            raise ContextRetentionError("limit must be a positive integer")

        now = self._current_time()
        self._purge_expired(now)

        session_records = self._collection.get(
            where={"session_id": session_id},
            include=["metadatas"],
        )
        count = len(session_records["ids"])
        if count == 0:
            return []

        results = self._collection.query(
            query_embeddings=[_embed(query)],
            n_results=min(limit, count),
            where={"session_id": session_id},
            include=["documents", "metadatas", "distances"],
        )

        items = []
        for document, metadata, distance in zip(
            results["documents"][0],
            results["metadatas"][0],
            results["distances"][0],
        ):
            items.append({
                "content": document,
                "created_at": metadata["created_at"],
                "distance": distance,
            })
        return items
