from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException

from backend.auth_cookie import get_current_user
from backend.services.audit_chain_service import audit_chain_service

router = APIRouter(prefix="/tickets/{ticket_id}/audit-ledger", tags=["audit-ledger"])


@router.get("")
async def get_ticket_audit_chain(
    ticket_id: str,
    company_id: str | None = None,
    user: dict = Depends(get_current_user),
):
    """Return the ordered SHA-256 hash-chained audit entries for a ticket."""
    if not ticket_id.strip():
        raise HTTPException(status_code=400, detail="Invalid ticket_id")
    entries = audit_chain_service.get_chain(ticket_id=ticket_id, company_id=company_id)
    return {
        "ticket_id": ticket_id,
        "count": len(entries),
        "entries": entries,
    }


@router.get("/verify")
async def verify_ticket_audit_chain(
    ticket_id: str,
    company_id: str | None = None,
    user: dict = Depends(get_current_user),
):
    """Verify hash-chain integrity and detect any tampering in ticket mutation logs."""
    if not ticket_id.strip():
        raise HTTPException(status_code=400, detail="Invalid ticket_id")
    return audit_chain_service.verify_chain(ticket_id=ticket_id, company_id=company_id)