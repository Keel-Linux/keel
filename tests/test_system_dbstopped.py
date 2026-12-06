# Copyright (c) 2026 KeelLinux maintainers
"""keel#368: the alert when the holder's statement that it commits alone
stops the other member's claim and the holder's lease is gone. The VIP
controller marks the stop in the VIP's state directory; keel database
follow sends one alert for the epoch and lease of the mark, with the
command for the operator, and keel database watch tries again when no
channel took it"""

import os
from unittest import mock

from test_system_dbpgfollow import FollowTestCase, Server
from vip_helpers import VIP

from keel.mesh import vip as vipstate
from keel.mesh import vipnode
from keel.system import dbstopped


class TestTheAlert(FollowTestCase):
    def setUp(self):
        super().setUp()
        self.pair_nodes()
        self.root = self.all[1].root
        self.epoch = vipnode.current(self.all[1], VIP).epoch

    def doc(self) -> dict:
        return self.all[1].node.document()

    def mark(self, epoch: int | None = None, lease: str = "7a") -> None:
        vipstate.mark_stopped(self.root, VIP,
                              self.epoch if epoch is None else epoch, lease)

    def alerted(self, taken: bool = True, index: int = 1) -> mock.Mock:
        said: list[str] = []
        with mock.patch("keel.monitor.alerting.alert",
                        return_value=taken) as sent:
            dbstopped.alert(self.all[index].root,
                            self.all[index].node.document(), said.append)
        self.said_lines = said
        return sent

    def test_one_alert_with_the_case_and_the_command(self):
        self.mark()
        sent = self.alerted()
        self.assertEqual(sent.call_count, 1)
        _, _, title, text, check = sent.call_args.args
        self.assertIn(VIP, title)
        self.assertIn("keel database promote --old-primary-gone", text)
        self.assertIn("limit 2", text)
        self.assertIn(f"epoch {self.epoch}", text)
        self.assertEqual(check, dbstopped.CHECK)
        # once: the next run, and the watch, send nothing
        self.assertEqual(self.alerted().call_count, 0)

    def test_a_new_lease_or_epoch_is_a_new_alert(self):
        self.mark()
        self.alerted()
        self.mark(lease="7b")
        self.assertEqual(self.alerted().call_count, 1)

    def test_an_alert_no_channel_took_is_tried_again(self):
        self.mark()
        self.assertEqual(self.alerted(taken=False).call_count, 1)
        self.assertEqual(self.alerted().call_count, 1)
        self.assertEqual(self.alerted().call_count, 0)

    def test_no_mark_no_alert(self):
        self.assertEqual(self.alerted().call_count, 0)

    def test_a_mark_of_another_epoch_is_stale_and_removed(self):
        self.mark(epoch=self.epoch + 4)
        self.assertEqual(self.alerted().call_count, 0)
        self.assertIsNone(vipstate.stopped_note(self.root, VIP))

    def test_the_holder_never_alerts(self):
        vipstate.mark_stopped(self.all[0].root, VIP, self.epoch, "7a")
        self.assertEqual(self.alerted(index=0).call_count, 0)
        self.assertIsNone(vipstate.stopped_note(self.all[0].root, VIP))

    def test_a_node_with_no_vip_does_nothing(self):
        doc = self.doc()
        doc.pop("appliance", None)
        said: list[str] = []
        with mock.patch("keel.monitor.alerting.alert") as sent:
            dbstopped.alert(self.root, doc, said.append)
        self.assertEqual(sent.call_count, 0)

    def test_the_follow_sends_it_before_its_lock(self):
        self.mark()
        with mock.patch("keel.monitor.alerting.alert",
                        return_value=True) as sent, \
                mock.patch("keel.system.dbreadonly.replication_locked",
                           side_effect=TimeoutError("locked")):
            found = self.follow(1, Server(in_recovery=True))
        self.assertEqual(sent.call_count, 1)
        self.assertIn("locked", found.problem)

    def test_a_record_that_cannot_be_written_is_said(self):
        self.mark()
        with mock.patch.object(dbstopped, "_write_record",
                               side_effect=OSError(28, "No space")):
            self.alerted()
        self.assertTrue(any("No space" in one for one in self.said_lines))

    def test_the_record_lives_under_the_database_state(self):
        self.mark()
        self.alerted()
        self.assertTrue(os.path.exists(os.path.join(self.root,
                                                    dbstopped.RECORD)))

    def test_a_damaged_vip_file_sends_nothing(self):
        self.mark()
        with mock.patch.object(vipstate, "read",
                               side_effect=ValueError("damaged")):
            self.assertEqual(self.alerted().call_count, 0)

    def test_a_mark_with_no_lease_is_no_mark(self):
        path = os.path.join(self.root, vipstate.stopped_file(VIP))
        with open(path, "w") as fob:
            fob.write(f"{vipstate.GONE_EPOCH}{self.epoch}\n")
        self.assertIsNone(vipstate.stopped_note(self.root, VIP))
        self.assertEqual(self.alerted().call_count, 0)

    def test_a_mark_removed_twice_is_no_error(self):
        vipstate.unmark_stopped(self.root, VIP)
        vipstate.unmark_stopped(self.root, VIP)
        self.assertIsNone(vipstate.stopped_note(self.root, VIP))
