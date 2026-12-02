from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException

from backend.auth_cookie import get_current_user
from backend.dependencies import supabase
from backend.services.audit_chain_service import AuditLedgerUnavailableError, audit_chain_service

router = APIRouter(prefix="/tickets/{ticket_id}/audit-ledger", tags=["audit-ledger"])

_PRIVILEGED_ROLES = {"admin", "master_admin", "super_admin", "agent", "manager", "supervisor"}


def _is_not_found_error(exc: Exception) -> bool:
    code = str(getattr(exc, "code", "") or "").upper()
    if code == "PGRST116":
        return True
    msg = str(exc).lower()
    return "pgrst116" in msg or "0 rows" in msg or "single json object requested, multiple (or no) rows returned" in msg


def _authorize_ticket_ledger_access(ticket_id: str, user: dict) -> dict:
    """
    Verify the authenticated user is authorized to inspect the requested ticket's ledger.
    Derives tenant scope strictly from server-side user/profile context rather than caller params.
    """
    clean_ticket_id = (ticket_id or "").strip()
    if not clean_ticket_id:
        raise HTTPException(status_code=400, detail="Invalid ticket_id")

    if not isinstance(user, dict) or not user.get("id"):
        raise HTTPException(status_code=401, detail="Authentication required")

    if not supabase:
        raise HTTPException(status_code=500, detail="Database connection not initialized")

    try:
        ticket_res = (
            supabase.table("tickets")
            .select("id, company_id, user_id")
            .eq("id", clean_ticket_id)
            .single()
            .execute()
        )
    except Exception as exc:
        if _is_not_found_error(exc):
            raise HTTPException(status_code=404, detail="Ticket not found") from exc
        raise HTTPException(status_code=503, detail="Failed to verify ticket authorization") from exc

    ticket_row = ticket_res.data if ticket_res else None
    if not ticket_row:
        raise HTTPException(status_code=404, detail="Ticket not found")

    user_id = str(user.get("id") or "")
    user_role = str(user.get("role") or "").strip().lower()
    user_company_id = str(user.get("company_id") or "").strip()

    if not user_company_id or not user_role:
        try:
            profile_res = (
                supabase.table("profiles")
                .select("company_id, role")
                .eq("id", user_id)
                .single()
                .execute()
            )
            profile = (profile_res.data if profile_res else None) or {}
            user_company_id = user_company_id or str(profile.get("company_id") or "").strip()
            user_role = user_role or str(profile.get("role") or "").strip().lower()
        except Exception as exc:
            if _is_not_found_error(exc):
                raise HTTPException(status_code=403, detail="User profile not found") from exc
            raise HTTPException(status_code=503, detail="Failed to resolve user tenant scope") from exc

    if user_role == "master_admin":
        return ticket_row

    ticket_company_id = str(ticket_row.get("company_id") or "").strip()
    if not ticket_company_id or not user_company_id or ticket_company_id != user_company_id:
        raise HTTPException(status_code=404, detail="Ticket not found")

    ticket_owner_id = str(ticket_row.get("user_id") or "").strip()
    if user_role not in _PRIVILEGED_ROLES and ticket_owner_id != user_id:
        raise HTTPException(status_code=403, detail="Not authorized to access this ticket's audit ledger")

    return ticket_row


@router.get("")
async def get_ticket_audit_chain(
    ticket_id: str,
    user: dict = Depends(get_current_user),
):
    """Return the ordered SHA-256 hash-chained audit entries for an authorized ticket."""
    _authorize_ticket_ledger_access(ticket_id, user)
    try:
        entries = audit_chain_service.get_chain(ticket_id=ticket_id.strip())
    except AuditLedgerUnavailableError as exc:
        raise HTTPException(status_code=503, detail="Audit ledger storage unavailable") from exc

    return {
        "ticket_id": ticket_id.strip(),
        "count": len(entries),
        "entries": entries,
    }


@router.get("/verify")
async def verify_ticket_audit_chain(
    ticket_id: str,
    user: dict = Depends(get_current_user),
):
    """Verify hash-chain integrity and detect any tampering in ticket mutation logs."""
    _authorize_ticket_ledger_access(ticket_id, user)
    try:
        return audit_chain_service.verify_chain(ticket_id=ticket_id.strip())
    except AuditLedgerUnavailableError as exc:
        raise HTTPException(status_code=503, detail="Audit ledger storage unavailable") from exc