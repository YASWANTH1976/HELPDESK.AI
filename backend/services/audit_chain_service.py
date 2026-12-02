from __future__ import annotations

import copy
from datetime import datetime, timezone
import hashlib
import json
import logging
import threading
from typing import Any, Optional
import uuid

logger = logging.getLogger(__name__)

GENESIS_HASH = "0" * 64


class AuditLedgerUnavailableError(RuntimeError):
    """Raised when persistent audit ledger storage cannot be read or written."""


class AuditChainConflictError(RuntimeError):
    """Raised when a concurrent append collides on previous_hash."""


def _get_entry_digest(entry: dict[str, Any]) -> str:
    """Return the recorded digest from `entry_hash` or `hash` consistently."""
    val = entry.get("entry_hash")
    if val is None or str(val).strip() == "":
        val = entry.get("hash")
    return str(val or "").strip()


def _canonical_json(data: Any) -> str:
    """Serialize data deterministically so key order never alters the hash."""
    return json.dumps(data if data is not None else {}, sort_keys=True, separators=(",", ":"), default=str)


def compute_entry_hash(
    *,
    entry_id: str,
    timestamp: str,
    action: str,
    resource_type: str,
    resource_id: str,
    actor_id: Optional[str],
    company_id: Optional[str],
    old_value: Optional[dict[str, Any]],
    new_value: Optional[dict[str, Any]],
    previous_hash: str,
) -> str:
    """Compute a deterministic SHA-256 digest chaining this entry to `previous_hash`."""
    canonical_payload = _canonical_json(
        {
            "entry_id": entry_id,
            "timestamp": timestamp,
            "action": action,
            "resource_type": resource_type,
            "resource_id": str(resource_id),
            "actor_id": actor_id,
            "company_id": company_id,
            "old_value": old_value,
            "new_value": new_value,
            "previous_hash": previous_hash,
        }
    )
    return hashlib.sha256(canonical_payload.encode("utf-8")).hexdigest()


def _order_chain_entries(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """
    Reconstruct deterministic append order using hash-link topology
    (GENESIS_HASH -> entry_hash -> next.previous_hash) with sequence fallback.
    Keeps duplicate rows visible so verification flags repeated logical entry IDs.
    """
    if len(entries) <= 1:
        return [copy.deepcopy(e) for e in entries]

    by_prev: dict[str, list[dict[str, Any]]] = {}
    for entry in entries:
        prev = str(entry.get("previous_hash") or "")
        by_prev.setdefault(prev, []).append(entry)

    ordered: list[dict[str, Any]] = []
    visited_row_keys: set[int] = set()
    current_prev = GENESIS_HASH

    while current_prev in by_prev:
        candidates = sorted(
            by_prev[current_prev],
            key=lambda item: (
                item.get("chain_index") if item.get("chain_index") is not None else float("inf"),
                str(item.get("timestamp") or item.get("created_at") or ""),
                str(item.get("entry_id") or item.get("id") or ""),
            ),
        )
        next_entry = None
        for candidate in candidates:
            row_key = id(candidate)
            if row_key not in visited_row_keys:
                next_entry = candidate
                visited_row_keys.add(row_key)
                break
        if next_entry is None:
            break
        ordered.append(copy.deepcopy(next_entry))
        current_prev = _get_entry_digest(next_entry)

    remaining = [
        copy.deepcopy(e)
        for e in entries
        if id(e) not in visited_row_keys
    ]
    remaining.sort(
        key=lambda item: (
            item.get("chain_index") if item.get("chain_index") is not None else float("inf"),
            str(item.get("timestamp") or item.get("created_at") or ""),
            str(item.get("entry_id") or item.get("id") or ""),
        )
    )
    ordered.extend(remaining)
    return ordered


class TicketAuditChainService:
    """Append-only SHA-256 hash-chained audit ledger for ticket mutations."""

    def __init__(
        self,
        supabase_client: Any = None,
        entries: Optional[list[dict[str, Any]]] = None,
        max_retries: int = 3,
    ):
        self.supabase = supabase_client
        self._entries: list[dict[str, Any]] = copy.deepcopy(entries) if entries is not None else []
        self._lock = threading.RLock()
        self._max_retries = max(1, max_retries)

    def _read_authoritative_entries(self, ticket_id: str) -> list[dict[str, Any]]:
        """
        Read all entries for a single per-ticket ledger from authoritative storage.
        Raises AuditLedgerUnavailableError if Supabase is configured and the read fails.
        """
        clean_ticket_id = str(ticket_id).strip()
        if self.supabase is not None:
            try:
                res = (
                    self.supabase.table("audit_logs")
                    .select("*")
                    .eq("resource_id", clean_ticket_id)
                    .execute()
                )
            except Exception as exc:
                logger.error(f"[audit_chain] Failed to read audit_logs for ticket {clean_ticket_id}: {exc}")
                raise AuditLedgerUnavailableError(
                    f"Unable to read persisted audit ledger for ticket {clean_ticket_id}"
                ) from exc

            rows = [
                copy.deepcopy(r)
                for r in (res.data or [])
                if str(r.get("resource_id") or r.get("ticket_id") or "") == clean_ticket_id
            ]
            return _order_chain_entries(rows)

        local_rows = [
            copy.deepcopy(e)
            for e in self._entries
            if str(e.get("resource_id") or e.get("ticket_id") or "") == clean_ticket_id
        ]
        return _order_chain_entries(local_rows)

    def _persist_entry(self, record: dict[str, Any], expected_chain_index: int) -> None:
        """Persist a new audit entry and detect predecessor/sequence forks."""
        if self.supabase is None:
            with self._lock:
                existing = self._read_authoritative_entries(record["resource_id"])
                expected_prev = _get_entry_digest(existing[-1]) if existing else GENESIS_HASH
                if record["previous_hash"] != expected_prev or len(existing) != expected_chain_index:
                    raise AuditChainConflictError("Concurrent append detected on in-memory ledger")
                self._entries.append(copy.deepcopy(record))
            return

        current = self._read_authoritative_entries(record["resource_id"])
        expected_prev = _get_entry_digest(current[-1]) if current else GENESIS_HASH
        if record["previous_hash"] != expected_prev or len(current) != expected_chain_index:
            raise AuditChainConflictError("Concurrent append detected before persistent insert")

        try:
            self.supabase.table("audit_logs").insert(copy.deepcopy(record)).execute()
        except Exception as exc:
            err_msg = str(exc).lower()
            if "duplicate" in err_msg or "unique" in err_msg or "conflict" in err_msg:
                raise AuditChainConflictError(f"Unique chain constraint conflict: {exc}") from exc
            logger.error(f"[audit_chain] Persistent insert failed for ticket {record['resource_id']}: {exc}")
            raise AuditLedgerUnavailableError(
                f"Failed to persist audit entry for ticket {record['resource_id']}"
            ) from exc

        try:
            after = self._read_authoritative_entries(record["resource_id"])
            same_prev = [e for e in after if e.get("previous_hash") == record["previous_hash"]]
            if len(same_prev) > 1:
                raise AuditChainConflictError("Concurrent append produced sibling entries on same previous_hash")
        except AuditChainConflictError:
            raise
        except AuditLedgerUnavailableError:
            logger.warning(
                f"[audit_chain] Audit insert committed for ticket {record['resource_id']} "
                f"(entry {record['entry_id']}), but post-insert read confirmation failed."
            )

    def record_ticket_mutation(
        self,
        *,
        ticket_id: str,
        action: str,
        old_value: Optional[dict[str, Any]] = None,
        new_value: Optional[dict[str, Any]] = None,
        actor_id: Optional[str] = None,
        company_id: Optional[str] = None,
        timestamp: Optional[str] = None,
    ) -> dict[str, Any]:
        """Append a new immutable hash-chained audit record for a ticket mutation."""
        if not ticket_id or not str(ticket_id).strip():
            raise ValueError("ticket_id is required for audit logging")
        if not action or not str(action).strip():
            raise ValueError("action is required for audit logging")

        clean_ticket_id = str(ticket_id).strip()
        clean_action = str(action).strip()
        old_snap = copy.deepcopy(old_value) if isinstance(old_value, dict) else None
        new_snap = copy.deepcopy(new_value) if isinstance(new_value, dict) else None

        last_conflict: Optional[Exception] = None
        for _attempt in range(self._max_retries):
            with self._lock:
                chain_entries = self._read_authoritative_entries(clean_ticket_id)
                chain_index = len(chain_entries)
                previous_hash = _get_entry_digest(chain_entries[-1]) if chain_entries else GENESIS_HASH

                entry_id = str(uuid.uuid4())
                ts = timestamp or datetime.now(timezone.utc).isoformat()

                entry_hash = compute_entry_hash(
                    entry_id=entry_id,
                    timestamp=ts,
                    action=clean_action,
                    resource_type="ticket",
                    resource_id=clean_ticket_id,
                    actor_id=actor_id,
                    company_id=company_id,
                    old_value=old_snap,
                    new_value=new_snap,
                    previous_hash=previous_hash,
                )

                record: dict[str, Any] = {
                    "id": entry_id,
                    "entry_id": entry_id,
                    "chain_index": chain_index,
                    "timestamp": ts,
                    "created_at": ts,
                    "action": clean_action,
                    "event_type": clean_action,
                    "resource_type": "ticket",
                    "resource_id": clean_ticket_id,
                    "ticket_id": clean_ticket_id,
                    "user_id": actor_id,
                    "performed_by": actor_id,
                    "company_id": company_id,
                    "old_value": copy.deepcopy(old_snap),
                    "new_value": copy.deepcopy(new_snap),
                    "previous_hash": previous_hash,
                    "entry_hash": entry_hash,
                    "hash": entry_hash,
                }

                try:
                    self._persist_entry(record, expected_chain_index=chain_index)
                    return copy.deepcopy(record)
                except AuditChainConflictError as conflict_err:
                    last_conflict = conflict_err
                    continue

        raise AuditChainConflictError(
            f"Could not append audit entry for ticket {clean_ticket_id} after {self._max_retries} retries"
        ) from last_conflict

    def get_chain(self, ticket_id: str) -> list[dict[str, Any]]:
        """Return detached copies of all audit entries for a ticket in deterministic append order."""
        return [copy.deepcopy(e) for e in self._read_authoritative_entries(ticket_id)]

    def verify_chain(self, ticket_id: str) -> dict[str, Any]:
        """Verify SHA-256 hash continuity and payload integrity across authoritative entries for a ticket."""
        entries = self._read_authoritative_entries(ticket_id)
        expected_prev = GENESIS_HASH
        seen_logical_ids: set[str] = set()

        for index, entry in enumerate(entries):
            logical_id = str(entry.get("entry_id") or entry.get("id") or "").strip()
            if logical_id:
                if logical_id in seen_logical_ids:
                    return {
                        "valid": False,
                        "ticket_id": str(ticket_id),
                        "total_entries": len(entries),
                        "broken_index": index,
                        "entry_id": logical_id,
                        "reason": "duplicate logical entry_id",
                    }
                seen_logical_ids.add(logical_id)

            user_alias = entry.get("user_id")
            perf_alias = entry.get("performed_by")
            if user_alias is not None and perf_alias is not None and str(user_alias) != str(perf_alias):
                return {
                    "valid": False,
                    "ticket_id": str(ticket_id),
                    "total_entries": len(entries),
                    "broken_index": index,
                    "entry_id": logical_id or None,
                    "reason": "conflicting actor aliases (user_id vs performed_by)",
                }

            actual_prev = entry.get("previous_hash")
            actual_hash = _get_entry_digest(entry)

            if actual_prev != expected_prev:
                return {
                    "valid": False,
                    "ticket_id": str(ticket_id),
                    "total_entries": len(entries),
                    "broken_index": index,
                    "entry_id": logical_id or None,
                    "reason": "previous_hash mismatch",
                }

            actor_val = user_alias if user_alias is not None else perf_alias
            recomputed = compute_entry_hash(
                entry_id=logical_id,
                timestamp=str(entry.get("timestamp") or entry.get("created_at") or ""),
                action=str(entry.get("action") or ""),
                resource_type=str(entry.get("resource_type") or "ticket"),
                resource_id=str(entry.get("resource_id") or entry.get("ticket_id") or ""),
                actor_id=actor_val,
                company_id=entry.get("company_id"),
                old_value=entry.get("old_value"),
                new_value=entry.get("new_value"),
                previous_hash=str(actual_prev or ""),
            )

            if recomputed != actual_hash:
                return {
                    "valid": False,
                    "ticket_id": str(ticket_id),
                    "total_entries": len(entries),
                    "broken_index": index,
                    "entry_id": logical_id or None,
                    "reason": "entry hash payload mismatch",
                }

            expected_prev = actual_hash

        return {
            "valid": True,
            "ticket_id": str(ticket_id),
            "total_entries": len(entries),
            "head_hash": expected_prev if entries else None,
            "reason": None,
        }


def _build_default_audit_service() -> TicketAuditChainService:
    try:
        from backend.dependencies import supabase as _supabase
    except Exception:
        _supabase = None
    return TicketAuditChainService(supabase_client=_supabase)


audit_chain_service = _build_default_audit_service()