"""Handoff checks have no clock credit and cannot authorize presence or opening."""
from contextlib import ExitStack
from importlib import util
from pathlib import Path
import json
import socket
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from persistent.synthetic import Signer, fresh


class HandoffTests(unittest.TestCase):
    def fixture(self):
        self.assertIsNotNone(util.find_spec("persistent.handoff"))
        from persistent import handoff as h
        stack = self.enterContext(ExitStack())
        keys = {role: Signer(stack) for role in ("coordinator","operator","presence")}
        return h, fresh(), keys, {r:s.public for r,s in keys.items()}

    def test_current_availability_places_brett_first_without_claiming_attendance(self):
        h,scope,keys,public = self.fixture()
        record = h.Contact(scope,public)
        self.assertEqual(record.pending(), "coordinator")
        with self.assertRaises(ValueError):
            record.summary()
        for role in ("coordinator","operator","presence"):
            data = record.message(role)
            self.assertTrue(data.startswith(b"openHealthHub/persistent/handoff-only/v1\0"))
            body = json.loads(data.split(bytes(1))[-1])
            self.assertEqual(body["scope"],scope)
            self.assertEqual(body["slot"],0)
            self.assertEqual(body["purpose"],"contact")
            self.assertEqual(body["role"],role)
            record.confirm(role,keys[role].sign(data))
        self.assertEqual(record.summary(),{"contacts": 3, "grants": 0, "attendance": False, "qualification_seconds": 0})
        with self.assertRaises(ValueError):
            record.message("presence")

    def test_coordinator_cannot_use_the_witness_key_or_supply_the_operator(self):
        h,scope,keys,public = self.fixture()
        for duplicate in ("operator","presence"):
            with self.assertRaises(ValueError):
                h.Contact(scope, public | {duplicate:public["coordinator"]})
        record = h.Contact(scope,public)
        with self.assertRaises(ValueError):
            record.message("operator")
        record = h.Contact(scope,public)
        packet = record.message("coordinator")
        wrong_signature = keys["presence"].sign(packet)
        with self.assertRaises(ValueError):
            record.confirm("coordinator",wrong_signature)
        signature = keys["coordinator"].sign(packet)
        with self.assertRaises(ValueError):
            record.confirm("coordinator",signature)

    def test_old_or_replayed_contact_does_not_confirm_a_new_run(self):
        h,scope,keys,public = self.fixture()
        record = h.Contact(scope,public)
        proof = keys["coordinator"].sign(record.message("coordinator"))
        for other in (h.Contact(scope,public),h.Contact(fresh(),public)):
            with self.assertRaises(ValueError):
                other.confirm("coordinator",proof)

    def test_incomplete_key_or_expired_contact_holds_without_retry(self):
        h,scope,keys,public = self.fixture()
        for bad in (public | {"presence": b"invalid"}, {}, public | {"other":public["operator"]}):
            with self.assertRaises(ValueError):
                h.Contact(scope,bad)
        with patch.object(h,"elapsed",return_value=1000):
            record = h.Contact(scope,public)
            proof = keys["coordinator"].sign(record.message("coordinator"))
        with patch.object(h,"elapsed",return_value=1000+h.LIMIT):
            with self.assertRaises(ValueError):
                record.confirm("coordinator",proof)

    def test_holder_rejects_day_authority_relabel_and_unexpected_fields(self):
        h,scope,_,public = self.fixture()
        record=h.Contact(scope,public)
        original=record.message("coordinator")
        body = json.loads(original.split(bytes(1))[-1])
        self.assertTrue(h.inspect_contact("coordinator",public["coordinator"],scope,original))
        for field,value in (("purpose","open"),("purpose","pulse"),("slot",True),("scope",fresh()),
                            ("role","operator"),("extra",1)):
            message = h.DOMAIN+h.canonical(body | {field:value})
            with self.assertRaises(ValueError):
                h.inspect_contact("coordinator",public["coordinator"],scope,
                                  message)
        for invalid in (original.replace(b"handoff-only",b"day"), original+b" ",b"",original*8):
            with self.assertRaises(ValueError):
                h.inspect_contact("coordinator",public["coordinator"],scope,invalid)

    def test_retired_powershell_contact_cannot_launch(self):
        path = Path(__file__).with_name("handoff.ps1")
        self.assertFalse(path.exists())

    def test_contact_launch_retired_before_process_creation(self):
        h, scope, _, public = self.fixture()
        packet = h.Contact(scope, public).message("coordinator")
        with patch.object(h.subprocess, "Popen", side_effect=ValueError("spawn")), \
                patch.object(h.subprocess, "run", side_effect=ValueError("prompt")):
            self.assertRaisesRegex(ValueError, "retired", h.local, scope)
            self.assertRaisesRegex(ValueError, "retired", h.prompt, "coordinator", scope, packet)

    def test_cancelled_unavailable_or_timed_out_prompt_never_produces_proof(self):
        h,scope,keys,public = self.fixture()
        packet=h.Contact(scope,public).message("coordinator")
        for status,output in [(1,b"confirmed"),(0,b""),(0,b"denied"),(0,b"confirmed extra")]:
            with patch.object(h.subprocess,"run") as run:
                run.return_value.returncode=status
                run.return_value.stdout=output
                run.return_value.stderr=b""
                with self.assertRaises(ValueError):
                    h.prompt("coordinator",scope,packet)
        with self.assertRaises(ValueError):
            h.prompt("other",scope,packet)

    def test_shared_login_cannot_elevate_contacts_into_verified_role_custody(self):
        h,scope,_,public = self.fixture()
        self.assertFalse(hasattr(h,"qualify_day"))
        self.assertFalse(hasattr(h,"full_day"))
        self.assertFalse(hasattr(h,"grant"))
        for item in (None, {}, {"contacts":3,"grants":0}):
            with self.assertRaises(ValueError):
                h.check_channels(item,[])

    def test_readiness_only_round_trip_with_real_private_pipes_and_rejection(self):
        h,scope,keys,public = self.fixture()
        import threading
        for refuse in (False,True):
            with ExitStack() as stack:
                pipes={}
                threads=[]
                for r in keys:
                    a,b=socket.socketpair(socket.AF_UNIX,socket.SOCK_SEQPACKET)
                    pipes[r]=stack.enter_context(a)
                    stack.enter_context(b)
                    def echo(peer=b,role=r):
                        data=peer.recv(3000)
                        if data:
                            peer.send(b"x" if refuse and role=="presence" else keys[role].sign(data))
                    t=threading.Thread(target=echo)
                    t.start()
                    threads.append(t)
                action=lambda: h.exchange(h.Contact(scope,public),pipes)
                if refuse:
                    self.assertRaises(ValueError,action)
                else:
                    self.assertEqual(action()["grants"],0)
                for t in threads:
                    t.join(2)
                    self.assertFalse(t.is_alive())
                self.assertTrue(all(s.fileno()==-1 for s in pipes.values()))


if __name__ == "__main__":
    unittest.main()
