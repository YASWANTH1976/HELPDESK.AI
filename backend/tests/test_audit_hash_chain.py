import copy
import unittest

from backend.services.audit_chain_service import (
    AuditLedgerUnavailableError,
    GENESIS_HASH,
    TicketAuditChainService,
)


class _FakeResult:
    def __init__(self, data):
        self.data = data


class _FakeAuditLogsQuery:
    def __init__(self, storage: list[dict], fail_read: bool = False, fail_insert: bool = False):
        self._storage = storage
        self._fail_read = fail_read
        self._fail_insert = fail_insert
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
    def __init__(self, storage: list[dict] | None = None, fail_read: bool = False, fail_insert: bool = False):
        self.storage: list[dict] = storage if storage is not None else []
        self.fail_read = fail_read
        self.fail_insert = fail_insert

    def table(self, name: str):
        if name != "audit_logs":
            raise ValueError(f"Unexpected table: {name}")
        return _FakeAuditLogsQuery(
            self.storage,
            fail_read=self.fail_read,
            fail_insert=self.fail_insert,
        )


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

        # Simulate service restart / fresh instance reading stored rows in reverse order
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

        # Alter a stored payload directly in persistent storage and verify tamper detection
        reversed_rows[1]["new_value"]["status"] = "closed"
        tampered = restarted_service.verify_chain("TKT-PERSIST-1")
        self.assertFalse(tampered["valid"])
        self.assertEqual(tampered["broken_index"], 0)
        self.assertIn("mismatch", tampered["reason"])

    def test_preserves_chain_when_company_changes(self):
        service = TicketAuditChainService()
        e1 = service.record_ticket_mutation(
            ticket_id="TKT-COMP-1",
            action="ticket.created",
            new_value={"status": "open"},
            company_id=None,
            timestamp="2026-12-02T10:00:00+00:00",
        )
        e2 = service.record_ticket_mutation(
            ticket_id="TKT-COMP-1",
            action="ticket.updated",
            old_value={"status": "open"},
            new_value={"status": "assigned", "company_id": "comp-99"},
            company_id="comp-99",
            timestamp="2026-12-02T10:02:00+00:00",
        )

        self.assertEqual(e2["previous_hash"], e1["entry_hash"])
        result = service.verify_chain("TKT-COMP-1")
        self.assertTrue(result["valid"])
        self.assertEqual(result["total_entries"], 2)

    def test_detaches_nested_snapshot_mutations(self):
        service = TicketAuditChainService()
        nested_payload = {"metadata": {"status": "open"}}
        recorded = service.record_ticket_mutation(
            ticket_id="TKT-NEST-1",
            action="ticket.created",
            new_value=nested_payload,
            timestamp="2026-12-02T10:00:00+00:00",
        )

        nested_payload["metadata"]["status"] = "tampered_by_caller"
        recorded["new_value"]["metadata"]["status"] = "tampered_on_return"

        fetched = service.get_chain("TKT-NEST-1")
        self.assertEqual(fetched[0]["new_value"]["metadata"]["status"], "open")
        self.assertTrue(service.verify_chain("TKT-NEST-1")["valid"])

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

    def test_rejects_empty_ticket_or_action(self):
        service = TicketAuditChainService()
        with self.assertRaises(ValueError):
            service.record_ticket_mutation(ticket_id="", action="ticket.created")
        with self.assertRaises(ValueError):
            service.record_ticket_mutation(ticket_id="TKT-404", action="   ")


if __name__ == "__main__":
    unittest.main()