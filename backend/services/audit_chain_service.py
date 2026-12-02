from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import logging
from typing import Any, Optional
import uuid

logger = logging.getLogger(__name__)

GENESIS_HASH = "0" * 64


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


class TicketAuditChainService:
    """Append-only SHA-256 hash-chained audit ledger for ticket mutations."""

    def __init__(self, supabase_client: Any = None, entries: Optional[list[dict[str, Any]]] = None):
        self.supabase = supabase_client
        self._entries: list[dict[str, Any]] = list(entries) if entries is not None else []

    def _get_existing_entries(self, ticket_id: Optional[str] = None, company_id: Optional[str] = None) -> list[dict[str, Any]]:
        """Fetch existing entries from Supabase (if available) merged/tracked with local chain."""
        if self._entries:
            filtered = [
                e for e in self._entries
                if (ticket_id is None or str(e.get("resource_id")) == str(ticket_id))
                and (company_id is None or str(e.get("company_id") or "") == str(company_id))
            ]
            if filtered:
                return filtered

        if self.supabase is not None:
            try:
                query = self.supabase.table("audit_logs").select("*")
                if ticket_id is not None:
                    query = query.eq("resource_id", str(ticket_id))
                if company_id is not None:
                    query = query.eq("company_id", str(company_id))
                res = query.execute()
                rows = list(res.data or [])
                if rows:
                    self._entries.extend(rows)
                    return [
                        e for e in self._entries
                        if (ticket_id is None or str(e.get("resource_id")) == str(ticket_id))
                        and (company_id is None or str(e.get("company_id") or "") == str(company_id))
                    ]
            except Exception as exc:
                logger.debug(f"[audit_chain] Could not read existing audit_logs from Supabase: {exc}")

        return [
            e for e in self._entries
            if (ticket_id is None or str(e.get("resource_id")) == str(ticket_id))
            and (company_id is None or str(e.get("company_id") or "") == str(company_id))
        ]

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
        chain_entries = self._get_existing_entries(ticket_id=clean_ticket_id, company_id=company_id)
        previous_hash = chain_entries[-1]["entry_hash"] if chain_entries else GENESIS_HASH

        entry_id = str(uuid.uuid4())
        ts = timestamp or datetime.now(timezone.utc).isoformat()
        old_snap = dict(old_value) if isinstance(old_value, dict) else None
        new_snap = dict(new_value) if isinstance(new_value, dict) else None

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
            "timestamp": ts,
            "created_at": ts,
            "action": clean_action,
            "resource_type": "ticket",
            "resource_id": clean_ticket_id,
            "ticket_id": clean_ticket_id,
            "user_id": actor_id,
            "performed_by": actor_id,
            "company_id": company_id,
            "old_value": old_snap,
            "new_value": new_snap,
            "previous_hash": previous_hash,
            "entry_hash": entry_hash,
            "hash": entry_hash,
        }

        self._entries.append(record)

        if self.supabase is not None:
            try:
                self.supabase.table("audit_logs").insert(record).execute()
            except Exception as exc:
                logger.warning(f"[audit_chain] Supabase insert skipped/failed for ticket {clean_ticket_id}: {exc}")

        return dict(record)

    def get_chain(self, ticket_id: str, company_id: Optional[str] = None) -> list[dict[str, Any]]:
        """Return all audit entries for a ticket in append order."""
        return [dict(e) for e in self._get_existing_entries(ticket_id=ticket_id, company_id=company_id)]

    def verify_chain(self, ticket_id: str, company_id: Optional[str] = None) -> dict[str, Any]:
        """Verify SHA-256 hash continuity and payload integrity across all entries for a ticket."""
        entries = self._get_existing_entries(ticket_id=ticket_id, company_id=company_id)
        expected_prev = GENESIS_HASH

        for index, entry in enumerate(entries):
            actual_prev = entry.get("previous_hash")
            actual_hash = entry.get("entry_hash") or entry.get("hash")

            if actual_prev != expected_prev:
                return {
                    "valid": False,
                    "ticket_id": str(ticket_id),
                    "total_entries": len(entries),
                    "broken_index": index,
                    "entry_id": entry.get("entry_id") or entry.get("id"),
                    "reason": "previous_hash mismatch",
                }

            recomputed = compute_entry_hash(
                entry_id=str(entry.get("entry_id") or entry.get("id") or ""),
                timestamp=str(entry.get("timestamp") or entry.get("created_at") or ""),
                action=str(entry.get("action") or ""),
                resource_type=str(entry.get("resource_type") or "ticket"),
                resource_id=str(entry.get("resource_id") or entry.get("ticket_id") or ""),
                actor_id=entry.get("user_id") or entry.get("performed_by"),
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
                    "entry_id": entry.get("entry_id") or entry.get("id"),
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