import logging
import hashlib
import traceback
from typing import Any
from fastapi import APIRouter, Depends, HTTPException
from backend.auth_cookie import get_current_user
from backend.dependencies import supabase, duplicate_service
from backend.schemas import TicketSaveRequest
from backend.sanitization import sanitize_ticket_data
from backend.services.audit_chain_service import (
    AuditChainConflictError,
    AuditLedgerUnavailableError,
    audit_chain_service,
)
from backend.services.supabase_utils import (
    create_ticket as _supabase_create_ticket,
    update_ticket as _supabase_update_ticket,
)

# NOTE (Issue #3212 -> #3380): `TicketRecord` / `TICKETS_DB` previously
# imported from `backend.models` did not exist anywhere in this codebase.
# Issue #3212 temporarily stubbed them locally just to restore importability.
# Issue #3380 replaces that stub entirely: the legacy in-memory endpoints
# below (POST /tickets, PATCH /tickets/{id}) now persist to Supabase via the
# same tested helpers used elsewhere in the app, instead of mutating a
# process-local list that is not thread-safe and is wiped on every restart.


logger = logging.getLogger(__name__)

router = APIRouter(prefix="/tickets", tags=["tickets"])


def _rollback_ticket_insert(ticket_id, log) -> bool:
    """
    Compensating rollback (Issue #3212): supabase-py has no native multi-table
    transaction support, so a failure in a step AFTER the initial `tickets`
    row insert (categorization/duplicate indexing, or the initial system
    message) must be compensated for manually, or the ticket row is left as
    an orphaned, inconsistent record with no messages/indexing.
    """
    try:
        res = supabase.table("tickets").delete().eq("id", ticket_id).execute()
        if hasattr(res, "data") and res.data is not None and len(res.data) == 0:
            log.warning(f"Rollback delete matched 0 rows for ticket_id={ticket_id}.")
            return False
        log.warning(f"Rolled back ticket insert for ticket_id={ticket_id} after downstream failure.")
        return True
    except Exception as rollback_error:
        log.error(f"CRITICAL: Failed to roll back orphaned ticket_id={ticket_id}: {rollback_error}")
        return False


def _remove_jaccard_entry_safely(ticket_id: str, log) -> None:
    try:
        from backend.services.jaccard_duplicate_filter import jaccard_filter
        if hasattr(jaccard_filter, "remove_ticket"):
            jaccard_filter.remove_ticket(str(ticket_id))
    except Exception as jf_rm_err:
        log.warning(f"Failed to remove ticket {ticket_id} from Jaccard filter: {jf_rm_err}")


def _extract_authenticated_actor_id(user: Any) -> str | None:
    """Always derive mutation actor_id from authenticated session context, never request payload."""
    if isinstance(user, dict):
        actor = user.get("id") or user.get("user_id") or user.get("sub")
        return str(actor) if actor else None
    return None


@router.get("")
async def get_tickets(company_id: str | None = None, user: dict = Depends(get_current_user)):
    """Fetch persistent tickets from Supabase."""
    if not supabase:
        raise HTTPException(status_code=500, detail="Database connection not initialized")

    from backend.services.redis_cache import redis_cache

    cache_key = f"helpdesk:tickets:list:{company_id or 'all'}"
    if redis_cache.available:
        cached_data = redis_cache.get_json(cache_key)
        if cached_data is not None:
            return cached_data

    query = supabase.table("tickets").select("*").order("created_at", desc=True)
    if company_id:
        query = query.eq("company_id", company_id)

    res = query.execute()
    data = res.data

    if redis_cache.available:
        redis_cache.set_json(cache_key, data, ttl=300)

    return data


@router.post("/save")
async def save_ticket(request_body: TicketSaveRequest, user: dict = Depends(get_current_user)):
    """
    OFFICIAL PERSISTENCE: Saves the analyzed ticket to Supabase.
    This is called AFTER the user confirms the analysis results.
    """
    if not supabase:
        raise HTTPException(status_code=500, detail="Supabase connection not initialized.")

    logger = logging.getLogger(__name__)
    try:
        final_data = sanitize_ticket_data(request_body.dict())

        # Resolve tenant linkage from user profile with authorization validation.
        profile = {}
        if request_body.user_id:
            try:
                profile_res = (
                    supabase.table("profiles")
                    .select("company_id, company")
                    .eq("id", request_body.user_id)
                    .single()
                    .execute()
                )
                profile = profile_res.data or {}
                if not profile:
                    raise HTTPException(status_code=404, detail="User profile not found")
            except HTTPException:
                raise
            except Exception as profile_error:
                user_hash = hashlib.sha256(str(request_body.user_id).encode()).hexdigest()[:8]
                logger.error(f"Tenant resolution error for user {user_hash}: {profile_error}")
                raise HTTPException(status_code=503, detail="Failed to resolve tenant linkage") from profile_error

        # Validate tenant consistency and authorization.
        profile_company_id = profile.get("company_id")
        if final_data.get("company_id"):
            # User provided company_id: verify it matches their profile.
            if profile_company_id and final_data["company_id"] != profile_company_id:
                user_hash = hashlib.sha256(str(request_body.user_id).encode()).hexdigest()[:8]
                logger.warning(f"Tenant mismatch: user {user_hash} attempted {final_data['company_id']}, assigned to {profile_company_id}")
                raise HTTPException(status_code=403, detail="User not authorized for this tenant")
        elif profile_company_id:
            # Backfill company_id from profile.
            final_data["company_id"] = profile_company_id
        elif request_body.user_id:
            # User has no tenant assignment.
            raise HTTPException(status_code=400, detail="User has no tenant assignment")

        # Backfill company name if missing.
        if not final_data.get("company") and profile.get("company"):
            final_data["company"] = profile["company"]

        user_hash = hashlib.sha256(str(request_body.user_id).encode()).hexdigest()[:8]
        logger.info(f"Tenant linkage: user_hash={user_hash}, company_id={final_data.get('company_id')}")

        # ── Jaccard keyword duplicate gate (Issue #3228) ────────────────
        # Fast pre-filter: check for near-duplicate submissions using
        # keyword-based Jaccard similarity within a 24-hour window.
        try:
            from backend.services.jaccard_duplicate_filter import jaccard_filter
            dup_text = (
                (request_body.description or "").strip()
                + " "
                + (request_body.subject or "").strip()
            ).strip()
            if dup_text:
                dup_check = jaccard_filter.check_duplicate(dup_text)
                if dup_check.get("is_duplicate"):
                    raise HTTPException(
                        status_code=409,
                        detail={
                            "message": "Duplicate ticket detected",
                            "duplicate_ticket_id": dup_check["duplicate_ticket_id"],
                            "similarity": dup_check["similarity"],
                        },
                    )
        except HTTPException:
            raise
        except Exception as jf_err:
            logger.warning(f"Jaccard filter check skipped: {jf_err}")
        # ── End Jaccard gate ──────────────────────────────────────────

        res = supabase.table("tickets").insert(final_data).execute()

        if not res.data:
            raise Exception("Failed to insert ticket into database.")

        created_row = res.data[0]
        ticket_id = created_row["id"]

        try:
            duplicate_indexed = True
            duplicate_index_warning = None
            description_text = (request_body.description or "").strip()
            subject_text = (request_body.subject or "").strip()
            duplicate_text = description_text or subject_text
            if duplicate_text:
                duplicate_service.add_ticket(str(ticket_id), duplicate_text)
                try:
                    from backend.services.jaccard_duplicate_filter import jaccard_filter
                    jaccard_filter.add_ticket(str(ticket_id), duplicate_text)
                except Exception as jf_add_err:
                    logger.warning(f"Failed to add ticket to Jaccard filter: {jf_add_err}")
            else:
                duplicate_indexed = False
                duplicate_index_warning = "Duplicate index update skipped: no description or subject text was provided."
                print(f"[WARNING] {duplicate_index_warning}")

            msg = "Our Neural Engine has successfully triaged your issue and routed it to the designated team."
            if final_data.get("auto_resolve"):
                msg = "AI Auto-Resolution active: A verified solution has been identified. Please review the attached resolution steps."

            supabase.table("ticket_messages").insert({
                "ticket_id": ticket_id,
                "sender_id": "00000000-0000-0000-0000-000000000000",
                "sender_name": "AI Assistant",
                "sender_role": "admin",
                "message": msg
            }).execute()

            actor_id = _extract_authenticated_actor_id(user)
            audit_chain_service.record_ticket_mutation(
                ticket_id=str(ticket_id),
                action="ticket.created",
                old_value=None,
                new_value=created_row,
                actor_id=actor_id,
                company_id=created_row.get("company_id") or final_data.get("company_id"),
            )

        except Exception as post_insert_error:
            logger.error(f"Post-insert step failed for ticket_id={ticket_id}: {post_insert_error}")
            rolled_back = _rollback_ticket_insert(ticket_id, logger)
            if rolled_back:
                _remove_jaccard_entry_safely(str(ticket_id), logger)
                detail_msg = "Failed to fully create ticket; the operation was rolled back. Please try again."
            else:
                detail_msg = f"Failed to fully create ticket; rollback unresolved for ticket_id={ticket_id}."
            raise HTTPException(status_code=500, detail=detail_msg) from post_insert_error

        response = {"status": "success", "ticket_id": ticket_id, "duplicate_indexed": duplicate_indexed}
        if duplicate_index_warning:
            response["duplicate_index_warning"] = duplicate_index_warning
        return response

    except HTTPException:
        raise
    except Exception as e:
        traceback.print_exc()
        logger.error("Failed to create ticket", exc_info=e)
        raise HTTPException(status_code=500, detail="Failed to create ticket. Please try again later.")


@router.get("/{ticket_id}")
async def get_ticket_by_id(ticket_id: str, user: dict = Depends(get_current_user)):
    """Fetch single persistent ticket."""
    if not supabase:
        raise HTTPException(status_code=500, detail="Database connection not initialized")

    res = supabase.table("tickets").select("*").eq("id", ticket_id).single().execute()
    if not res.data:
        raise HTTPException(status_code=404, detail="Ticket not found")
    return res.data


@router.post("")
async def create_ticket(ticket: dict, user: dict = Depends(get_current_user)):
    """Persist a new ticket (Issue #3380)."""
    if not supabase:
        raise HTTPException(status_code=500, detail="Database connection not initialized")

    sanitized = sanitize_ticket_data(ticket)
    created = _supabase_create_ticket(supabase, sanitized)
    if not created:
        raise HTTPException(status_code=500, detail="Failed to create ticket.")

    created_id = str(created.get("id") or sanitized.get("id") or "")
    if created_id:
        actor_id = _extract_authenticated_actor_id(user)
        try:
            audit_chain_service.record_ticket_mutation(
                ticket_id=created_id,
                action="ticket.created",
                old_value=None,
                new_value=created,
                actor_id=actor_id,
                company_id=created.get("company_id") or sanitized.get("company_id"),
            )
        except (AuditLedgerUnavailableError, AuditChainConflictError) as audit_err:
            rolled_back = _rollback_ticket_insert(created_id, logger)
            detail_msg = (
                "Failed to persist audit record; ticket creation rolled back."
                if rolled_back
                else f"Failed to persist audit record; rollback unresolved for ticket_id={created_id}."
            )
            raise HTTPException(status_code=503, detail=detail_msg) from audit_err

    return created


@router.patch("/{ticket_id}")
async def update_ticket(ticket_id: str, updates: dict, user: dict = Depends(get_current_user)):
    """Partially update a ticket's fields (Issue #3380)."""
    if not supabase:
        raise HTTPException(status_code=500, detail="Database connection not initialized")

    try:
        existing_res = (
            supabase.table("tickets")
            .select("*")
            .eq("id", ticket_id)
            .single()
            .execute()
        )
    except Exception as read_err:
        err_text = str(read_err).lower()
        if "0 rows" in err_text or "pgrst116" in err_text or "not found" in err_text:
            raise HTTPException(status_code=404, detail="Ticket not found") from read_err
        raise HTTPException(
            status_code=503,
            detail="Unable to load current ticket snapshot before update.",
        ) from read_err

    existing_ticket = existing_res.data if existing_res else None
    if not existing_ticket:
        raise HTTPException(status_code=404, detail="Ticket not found")

    sanitized_updates = sanitize_ticket_data(updates)
    update_query = supabase.table("tickets").update(sanitized_updates).eq("id", ticket_id)
    if existing_ticket.get("updated_at") is not None:
        update_query = update_query.eq("updated_at", existing_ticket["updated_at"])

    try:
        update_res = update_query.execute()
    except Exception as write_err:
        raise HTTPException(status_code=500, detail="Failed to update ticket.") from write_err

    if not update_res or not update_res.data:
        if existing_ticket.get("updated_at") is not None:
            raise HTTPException(
                status_code=409,
                detail="Ticket was modified concurrently; please retry update.",
            )
        raise HTTPException(status_code=404, detail="Ticket not found")

    updated = update_res.data[0]
    canonical_ticket_id = str(updated.get("id") or ticket_id)
    actor_id = _extract_authenticated_actor_id(user)
    try:
        audit_chain_service.record_ticket_mutation(
            ticket_id=canonical_ticket_id,
            action="ticket.updated",
            old_value=existing_ticket,
            new_value=updated,
            actor_id=actor_id,
            company_id=updated.get("company_id") or existing_ticket.get("company_id"),
        )
    except (AuditLedgerUnavailableError, AuditChainConflictError) as audit_err:
        restored = False
        try:
            restore_payload = {k: v for k, v in existing_ticket.items() if k != "id"}
            restore_query = supabase.table("tickets").update(restore_payload).eq("id", canonical_ticket_id)
            if updated.get("updated_at") is not None:
                restore_query = restore_query.eq("updated_at", updated["updated_at"])
            restore_res = restore_query.execute()
            restored = bool(getattr(restore_res, "data", None))
        except Exception as restore_err:
            logger.error(f"CRITICAL: Failed to restore ticket {canonical_ticket_id} after audit failure: {restore_err}")

        detail_msg = (
            "Failed to persist audit record; ticket update reverted."
            if restored
            else f"Failed to persist audit record; ticket state unresolved for ticket_id={canonical_ticket_id}."
        )
        raise HTTPException(status_code=503, detail=detail_msg) from audit_err

    return updated