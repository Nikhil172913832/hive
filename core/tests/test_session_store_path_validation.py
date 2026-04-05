"""Tests for SessionStore session_id path traversal protection."""

from pathlib import Path

import pytest

from framework.storage.session_store import SessionStore


class TestSessionStorePathValidation:
    """Ensure SessionStore rejects unsafe session identifiers."""

    @pytest.fixture
    def store(self, tmp_path: Path) -> SessionStore:
        return SessionStore(tmp_path)

    def test_get_session_path_allows_valid_session_id(self, store: SessionStore) -> None:
        session_id = "session_20260402_123456_abcd1234"
        assert store.get_session_path(session_id) == store.sessions_dir / session_id

    @pytest.mark.parametrize(
        ("session_id", "error_match"),
        [
            ("", "empty"),
            ("   ", "empty"),
            ("../../../etc/passwd", "path separators not allowed"),
            ("..\\..\\windows\\system32", "path separators not allowed"),
            ("session/../../.env", "path separators not allowed"),
            (".env", "path traversal detected"),
            ("/etc/passwd", "path separators not allowed"),
            ("C:\\Windows\\System32", "path separators not allowed"),
            ("session\x00id", "null bytes not allowed"),
            ("session`id`", "dangerous characters"),
            ("session|id", "dangerous characters"),
            ("session$1", "dangerous characters"),
        ],
    )
    def test_get_session_path_rejects_unsafe_session_id(
        self,
        store: SessionStore,
        session_id: str,
        error_match: str,
    ) -> None:
        with pytest.raises(ValueError, match=error_match):
            store.get_session_path(session_id)

    @pytest.mark.asyncio
    async def test_delete_session_rejects_path_traversal_and_preserves_external_data(
        self,
        tmp_path: Path,
    ) -> None:
        # Keep a directory outside the session root to detect accidental deletion.
        base_path = tmp_path / "agent"
        store = SessionStore(base_path)
        outside_dir = tmp_path / "outside"
        outside_dir.mkdir(parents=True)
        sentinel = outside_dir / "sentinel.txt"
        sentinel.write_text("do-not-delete", encoding="utf-8")

        with pytest.raises(ValueError):
            await store.delete_session("../../outside")

        assert outside_dir.exists()
        assert sentinel.read_text(encoding="utf-8") == "do-not-delete"

    @pytest.mark.asyncio
    async def test_read_state_rejects_path_traversal(self, store: SessionStore) -> None:
        with pytest.raises(ValueError, match="path separators not allowed"):
            await store.read_state("../../outside")

    @pytest.mark.asyncio
    async def test_session_exists_rejects_path_traversal(self, store: SessionStore) -> None:
        with pytest.raises(ValueError, match="path separators not allowed"):
            await store.session_exists("../../outside")

    @pytest.mark.asyncio
    async def test_delete_session_still_deletes_valid_session(self, store: SessionStore) -> None:
        session_id = "session_safe_delete"
        session_path = store.get_session_path(session_id)
        session_path.mkdir(parents=True)
        (session_path / "state.json").write_text("{}", encoding="utf-8")

        deleted = await store.delete_session(session_id)

        assert deleted is True
        assert not session_path.exists()
