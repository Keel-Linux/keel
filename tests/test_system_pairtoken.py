# Copyright (c) 2026 KeelLinux maintainers
"""The token of a pair's check address (decision 0045, section 10 A)

The body of /.well-known/keel/primary is `keel-primary <token>`. The
token is a random value per pair: the primary makes it, and the replica
asks the other member for it on the members' channel, so that after a
move the new primary answers with the same token.
"""

import os
import stat
import unittest
from datetime import timedelta
from unittest import mock

from vip_helpers import KEYS, MESH, NOW, VIP, Pair, address

from keel.mesh import vipmsg, vipserve
from keel.mesh.vipnode import VipError
from keel.system import dbpair, pairtoken

TOKEN = "cd" * 16
OTHER = "ef" * 16


class TestTheToken(Pair):
    def state(self, index: int, role: str) -> dbpair.PairState:
        return dbpair.PairState(
            vip=VIP, own_key=KEYS[index], peer_key=KEYS[1 - index],
            peer_address=address(1 - index), role=role)

    def follow(self, index: int, role: str, now=NOW, state=None) -> list:
        here, said = self.all[index], []
        with mock.patch("keel.system.pairtoken.here_of", return_value=here):
            done = pairtoken.follow(here.root, here.node.path,
                                    state or self.state(index, role),
                                    said.append, now)
        self.assertTrue(done)
        return said

    def test_the_primary_makes_a_token_once(self):
        self.nodes()
        root = self.all[0].root
        said = self.follow(0, dbpair.PRIMARY)
        made = pairtoken.read(root)
        self.assertRegex(made, "^[0-9a-f]{32}$")
        self.assertIn("made the token", "\n".join(said))
        mode = stat.S_IMODE(os.stat(os.path.join(root,
                                                 pairtoken.TOKEN)).st_mode)
        self.assertEqual(mode, 0o600)
        self.follow(0, dbpair.PRIMARY)
        self.assertEqual(pairtoken.read(root), made)

    def test_the_replica_copies_the_primary_s_token(self):
        self.nodes()
        pairtoken.write(self.all[0].root, TOKEN)
        said = self.follow(1, dbpair.REPLICA)
        self.assertEqual(pairtoken.read(self.all[1].root), TOKEN)
        self.assertIn("copied", "\n".join(said))
        self.assertIn("check-token secret given to", self.text(0))

    def test_the_replica_makes_no_token_of_its_own(self):
        self.nodes()
        said = self.follow(1, dbpair.REPLICA)
        self.assertIsNone(pairtoken.read(self.all[1].root))
        self.assertIn("holds no token yet", "\n".join(said))

    def test_the_replica_asks_again_only_after_an_hour(self):
        self.nodes()
        pairtoken.write(self.all[0].root, TOKEN)
        self.follow(1, dbpair.REPLICA)
        pairtoken.write(self.all[0].root, OTHER)
        self.follow(1, dbpair.REPLICA, NOW + timedelta(minutes=30))
        self.assertEqual(pairtoken.read(self.all[1].root), TOKEN)
        said = self.follow(1, dbpair.REPLICA, NOW + timedelta(minutes=61))
        self.assertEqual(pairtoken.read(self.all[1].root), OTHER)
        self.assertIn("replaced", "\n".join(said))

    def test_a_replica_without_a_token_asks_at_each_run(self):
        self.nodes()
        self.follow(1, dbpair.REPLICA)
        pairtoken.write(self.all[0].root, TOKEN)
        self.follow(1, dbpair.REPLICA, NOW + timedelta(seconds=30))
        self.assertEqual(pairtoken.read(self.all[1].root), TOKEN)

    def test_an_older_peer_is_no_failure(self):
        self.nodes()
        here = self.all[1]

        def older(host, iface, data):
            from keel.mesh.memberlink import LinkError
            raise LinkError("refused: b'no shared secret is named'")
        here.exchange = older
        said = self.follow(1, dbpair.REPLICA)
        self.assertIn("older keel", "\n".join(said))

    def test_an_unreachable_peer_is_no_failure(self):
        self.nodes()
        self.down.add(address(0))
        said = self.follow(1, dbpair.REPLICA)
        self.assertIn("did not answer", "\n".join(said))

    def test_an_answer_that_is_no_token_is_refused(self):
        self.nodes()
        here = self.all[1]
        for body in (b'{"value": "short"}', b'{"value": 42}', b"not json"):
            here.exchange = lambda host, iface, data, body=body: body
            with self.assertRaisesRegex(VipError, "no token"):
                pairtoken.ask(here, VIP, address(0))
        said = self.follow(1, dbpair.REPLICA)
        self.assertIn("no token", "\n".join(said))
        self.assertIsNone(pairtoken.read(here.root))

    def test_a_member_outside_the_pair_gets_nothing(self):
        self.nodes()
        pairtoken.write(self.all[0].root, TOKEN)
        answer = vipserve.answer(self.all[0], vipmsg.signed(
            self.all[2].root, vipmsg.SECRET, MESH.hex(), KEYS[2], NOW,
            {"vip": VIP, "name": pairtoken.NAME}), KEYS[2])
        self.assertNotEqual(answer.status, 200)

    def test_a_node_without_a_token_answers_404(self):
        self.nodes()
        answer = vipserve.answer(self.all[0], vipmsg.signed(
            self.all[1].root, vipmsg.SECRET, MESH.hex(), KEYS[1], NOW,
            {"vip": VIP, "name": pairtoken.NAME}), KEYS[1])
        self.assertEqual(answer.status, 404)

    def test_no_pair_yet_and_no_role_do_nothing(self):
        self.nodes()
        state = dbpair.PairState(vip=VIP, own_key=KEYS[1])
        self.assertEqual(self.follow(1, dbpair.REPLICA, state=state), [])
        state = dbpair.PairState(vip=VIP, own_key=KEYS[1],
                                 role=dbpair.REPLICA)
        self.assertIn("keel vip pair", "\n".join(
            self.follow(1, dbpair.REPLICA, state=state)))

    def test_a_file_that_is_no_token_is_none(self):
        self.nodes()
        path = os.path.join(self.all[0].root, pairtoken.TOKEN)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as fob:
            fob.write("not a token\n")
        self.assertIsNone(pairtoken.read(self.all[0].root))

    def test_a_file_that_cannot_be_written_is_false(self):
        self.nodes()
        here = self.all[0]
        with mock.patch("keel.system.pairtoken.write",
                        side_effect=OSError("read-only file system")):
            said = []
            self.assertFalse(pairtoken.follow(
                here.root, here.node.path, self.state(0, dbpair.PRIMARY),
                said.append, NOW))
        self.assertIn("read-only", "\n".join(said))

    def test_the_same_token_is_not_written_again(self):
        self.nodes()
        pairtoken.write(self.all[0].root, TOKEN)
        pairtoken.write(self.all[1].root, TOKEN)
        said = self.follow(1, dbpair.REPLICA)
        self.assertEqual(said, [])
        self.assertIn("check-token secret given to", self.text(0))

    def test_a_record_of_the_last_ask_that_is_no_time_asks_again(self):
        self.nodes()
        pairtoken.write(self.all[0].root, TOKEN)
        pairtoken.write(self.all[1].root, OTHER)
        with open(os.path.join(self.all[1].root, pairtoken.ASKED),
                  "w") as fob:
            fob.write("not a time\n")
        self.follow(1, dbpair.REPLICA)
        self.assertEqual(pairtoken.read(self.all[1].root), TOKEN)

    def test_a_value_that_is_no_token_is_never_written(self):
        self.nodes()
        with self.assertRaises(ValueError):
            pairtoken.write(self.all[0].root, "../../etc/passwd")

    def test_this_node_speaks_on_the_channel_as_itself(self):
        self.nodes()
        here = pairtoken.here_of(self.all[0].root, self.all[0].node.path)
        self.assertEqual(here.root, self.all[0].root)

    def test_the_name_is_a_shared_secret(self):
        self.assertIn(pairtoken.NAME, vipmsg.SECRET_NAMES)


if __name__ == "__main__":
    unittest.main()
