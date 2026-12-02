import unittest

from backend.services.audit_chain_service import GENESIS_HASH, TicketAuditChainService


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

        verification = service.verify_chain("TKT-101", company_id="comp-1")
        self.assertTrue(verification["valid"])
        self.assertEqual(verification["total_entries"], 2)
        self.assertEqual(verification["head_hash"], e2["entry_hash"])

    def test_detects_tampered_payload(self):
        service = TicketAuditChainService()
        service.record_ticket_mutation(
            ticket_id="TKT-202",
            action="ticket.created",
            old_value=None,
            new_value={"status": "open"},
            timestamp="2026-12-02T11:00:00+00:00",
        )
        service.record_ticket_mutation(
            ticket_id="TKT-202",
            action="ticket.updated",
            old_value={"status": "open"},
            new_value={"status": "resolved"},
            timestamp="2026-12-02T11:10:00+00:00",
        )

        service._entries[0]["new_value"] = {"status": "closed"}

        result = service.verify_chain("TKT-202")
        self.assertFalse(result["valid"])
        self.assertEqual(result["broken_index"], 0)
        self.assertIn("mismatch", result["reason"])

    def test_detects_broken_previous_hash(self):
        service = TicketAuditChainService()
        service.record_ticket_mutation(
            ticket_id="TKT-303",
            action="ticket.created",
            new_value={"status": "open"},
            timestamp="2026-12-02T12:00:00+00:00",
        )
        service.record_ticket_mutation(
            ticket_id="TKT-303",
            action="ticket.updated",
            old_value={"status": "open"},
            new_value={"status": "closed"},
            timestamp="2026-12-02T12:05:00+00:00",
        )

        service._entries[1]["previous_hash"] = "f" * 64

        result = service.verify_chain("TKT-303")
        self.assertFalse(result["valid"])
        self.assertEqual(result["broken_index"], 1)
        self.assertEqual(result["reason"], "previous_hash mismatch")

    def test_rejects_empty_ticket_or_action(self):
        service = TicketAuditChainService()
        with self.assertRaises(ValueError):
            service.record_ticket_mutation(ticket_id="", action="ticket.created")
        with self.assertRaises(ValueError):
            service.record_ticket_mutation(ticket_id="TKT-404", action="   ")


if __name__ == "__main__":
    unittest.main()