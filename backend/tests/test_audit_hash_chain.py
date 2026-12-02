import copy
import unittest

from backend.services.audit_chain_service import (
    AuditLedgerUnavailableError,
    GENESIS_HASH,
    TicketAuditChainService,
    compute_entry_hash,
)


class _FakeResult:
    def __init__(self, data):
        self.data = data


class _FakeAuditLogsQuery:
    def __init__(
        self,
        storage: list[dict],
        fail_read: bool = False,
        fail_insert: bool = False,
        fail_post_insert_read: bool = False,
    ):
        self._storage = storage
        self._fail_read = fail_read
        self._fail_insert = fail_insert
        self._fail_post_insert_read = fail_post_insert_read
        self._filters: dict[str, str] = {}
        self._insert_payload: dict | None = None

    def select(self, _columns: str):
        return self

    def eq(self, column: str, value: str):
        self._filters[column] = str(value)
        return self

    def insert(self, payload: dict):
        self._insert_payload = copy.deepcopy(payload)
        return self

    def execute(self):
        if self._insert_payload is not None:
            if self._fail_insert:
                raise RuntimeError("Simulated database insert failure")
            self._storage.append(copy.deepcopy(self._insert_payload))
            if self._fail_post_insert_read:
                self._fail_read = True
            return _FakeResult([copy.deepcopy(self._insert_payload)])

        if self._fail_read:
            raise RuntimeError("Simulated database read failure")

        rows = [
            copy.deepcopy(row)
            for row in self._storage
            if all(str(row.get(col) or "") == val for col, val in self._filters.items())
        ]
        return _FakeResult(rows)


class _FakeSupabaseClient:
    def __init__(
        self,
        storage: list[dict] | None = None,
        fail_read: bool = False,
        fail_insert: bool = False,
        fail_post_insert_read: bool = False,
    ):
        self.storage: list[dict] = storage if storage is not None else []
        self.fail_read = fail_read
        self.fail_insert = fail_insert
        self.fail_post_insert_read = fail_post_insert_read

    def table(self, name: str):
        if name != "audit_logs":
            raise ValueError(f"Unexpected table: {name}")
        return _FakeAuditLogsQuery(
            self.storage,
            fail_read=self.fail_read,
            fail_insert=self.fail_insert,
            fail_post_insert_read=self.fail_post_insert_read,
        )


def _make_signed_entry(
    *,
    entry_id: str,
    ticket_id: str,
    action: str,
    previous_hash: str,
    timestamp: str = "2026-12-02T10:00:00+00:00",
    user_id: str = "u1",
    performed_by: str = "u1",
    company_id: str | None = "comp-1",
    old_value: dict | None = None,
    new_value: dict | None = None,
) -> dict:
    hash_actor = user_id if user_id is not None else performed_by
    digest = compute_entry_hash(
        entry_id=entry_id,
        timestamp=timestamp,
        action=action,
        resource_type="ticket",
        resource_id=ticket_id,
        actor_id=hash_actor,
        company_id=company_id,
        old_value=old_value,
        new_value=new_value,
        previous_hash=previous_hash,
    )
    return {
        "entry_id": entry_id,
        "timestamp": timestamp,
        "action": action,
        "resource_type": "ticket",
        "resource_id": ticket_id,
        "user_id": user_id,
        "performed_by": performed_by,
        "company_id": company_id,
        "old_value": old_value,
        "new_value": new_value,
        "previous_hash": previous_hash,
        "entry_hash": digest,
    }


class TestAuditHashChain(unittest.TestCase):
    def test_valid_hash_chain_across_mutations(self):
        service = TicketAuditChainService()

        e1 = service.record_ticket_mutation(
            ticket_id="TKT-101",
            action="ticket.created",
            old_value=None,
            new_value={"status": "open", "priority": "low"},
            actor_id="user-1",
            company_id="comp-1",
            timestamp="2026-12-02T10:00:00+00:00",
        )
        e2 = service.record_ticket_mutation(
            ticket_id="TKT-101",
            action="ticket.updated",
            old_value={"status": "open", "priority": "low"},
            new_value={"status": "in_progress", "priority": "high"},
            actor_id="agent-2",
            company_id="comp-1",
            timestamp="2026-12-02T10:05:00+00:00",
        )

        self.assertEqual(e1["previous_hash"], GENESIS_HASH)
        self.assertEqual(e2["previous_hash"], e1["entry_hash"])
        self.assertNotEqual(e1["entry_hash"], e2["entry_hash"])

        verification = service.verify_chain("TKT-101")
        self.assertTrue(verification["valid"])
        self.assertEqual(verification["total_entries"], 2)
        self.assertEqual(verification["head_hash"], e2["entry_hash"])

    def test_persisted_chain_round_trip_and_tamper_detection(self):
        shared_storage: list[dict] = []
        writer_client = _FakeSupabaseClient(storage=shared_storage)
        writer_service = TicketAuditChainService(supabase_client=writer_client)

        e1 = writer_service.record_ticket_mutation(
            ticket_id="TKT-PERSIST-1",
            action="ticket.created",
            old_value=None,
            new_value={"status": "open", "subject": "VPN issue"},
            actor_id="user-10",
            company_id="comp-a",
            timestamp="2026-12-02T10:00:00+00:00",
        )
        e2 = writer_service.record_ticket_mutation(
            ticket_id="TKT-PERSIST-1",
            action="ticket.updated",
            old_value={"status": "open", "subject": "VPN issue"},
            new_value={"status": "resolved", "subject": "VPN issue"},
            actor_id="agent-20",
            company_id="comp-a",
            timestamp="2026-12-02T10:15:00+00:00",
        )

        reversed_rows = list(reversed(shared_storage))
        reader_client = _FakeSupabaseClient(storage=reversed_rows)
        restarted_service = TicketAuditChainService(supabase_client=reader_client)

        restored_chain = restarted_service.get_chain("TKT-PERSIST-1")
        self.assertEqual(len(restored_chain), 2)
        self.assertEqual(restored_chain[0]["entry_hash"], e1["entry_hash"])
        self.assertEqual(restored_chain[1]["entry_hash"], e2["entry_hash"])

        ok = restarted_service.verify_chain("TKT-PERSIST-1")
        self.assertTrue(ok["valid"])
        self.assertEqual(ok["head_hash"], e2["entry_hash"])

        reversed_rows[1]["new_value"]["status"] = "closed"
        tampered = restarted_service.verify_chain("TKT-PERSIST-1")
        self.assertFalse(tampered["valid"])
        self.assertEqual(tampered["broken_index"], 0)
        self.assertIn("mismatch", tampered["reason"])

    def test_detects_duplicate_entry_id_and_conflicting_actor_aliases(self):
        first = _make_signed_entry(
            entry_id="DUP-1",
            ticket_id="TKT-DUP",
            action="ticket.created",
            previous_hash=GENESIS_HASH,
            timestamp="2026-12-02T10:00:00+00:00",
            new_value={"status": "open"},
        )
        second = _make_signed_entry(
            entry_id="DUP-1",
            ticket_id="TKT-DUP",
            action="ticket.updated",
            previous_hash=first["entry_hash"],
            timestamp="2026-12-02T10:01:00+00:00",
            old_value={"status": "open"},
            new_value={"status": "closed"},
        )
        s1 = TicketAuditChainService(entries=[first, second])
        dup_res = s1.verify_chain("TKT-DUP")
        self.assertFalse(dup_res["valid"])
        self.assertEqual(dup_res["reason"], "duplicate logical entry_id")

        conflict_entry = _make_signed_entry(
            entry_id="ACT-1",
            ticket_id="TKT-ACT",
            action="ticket.created",
            previous_hash=GENESIS_HASH,
            user_id="user-a",
            performed_by="user-b",
            new_value={"status": "open"},
        )
        s2 = TicketAuditChainService(entries=[conflict_entry])
        act_res = s2.verify_chain("TKT-ACT")
        self.assertFalse(act_res["valid"])
        self.assertIn("conflicting actor aliases", act_res["reason"])

    def test_propagates_storage_read_and_write_failures(self):
        failing_read_service = TicketAuditChainService(
            supabase_client=_FakeSupabaseClient(fail_read=True)
        )
        with self.assertRaises(AuditLedgerUnavailableError):
            failing_read_service.verify_chain("TKT-ERR-1")

        failing_write_service = TicketAuditChainService(
            supabase_client=_FakeSupabaseClient(fail_insert=True)
        )
        with self.assertRaises(AuditLedgerUnavailableError):
            failing_write_service.record_ticket_mutation(
                ticket_id="TKT-ERR-2",
                action="ticket.created",
                new_value={"status": "open"},
            )

        shared_storage: list[dict] = []
        post_read_fail_client = _FakeSupabaseClient(
            storage=shared_storage,
            fail_post_insert_read=True,
        )
        post_read_fail_service = TicketAuditChainService(supabase_client=post_read_fail_client)
        recorded = post_read_fail_service.record_ticket_mutation(
            ticket_id="TKT-ERR-3",
            action="ticket.created",
            new_value={"status": "open"},
            timestamp="2026-12-02T10:20:00+00:00",
        )
        self.assertEqual(recorded["ticket_id"], "TKT-ERR-3")

        fresh_reader = TicketAuditChainService(supabase_client=_FakeSupabaseClient(storage=shared_storage))
        chain = fresh_reader.get_chain("TKT-ERR-3")
        self.assertEqual(len(chain), 1)
        self.assertTrue(fresh_reader.verify_chain("TKT-ERR-3")["valid"])

    def test_rejects_empty_ticket_or_action(self):
        service = TicketAuditChainService()
        with self.assertRaises(ValueError):
            service.record_ticket_mutation(ticket_id="", action="ticket.created")
        with self.assertRaises(ValueError):
            service.record_ticket_mutation(ticket_id="TKT-404", action="   ")


if __name__ == "__main__":
    unittest.main()