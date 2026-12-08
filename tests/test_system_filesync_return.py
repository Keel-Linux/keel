# Copyright (c) 2026 KeelLinux maintainers
"""keel#383: the files of a failover

- an old primary that joins as the replica sends its files back before
  its folders receive only (keel.system.filesync_return);
- a planned stop of the primary waits for the replica's files
  (keel.system.filehold);
- the replica's file lag is recorded, alerted at a promotion, and keeps
  an unplanned claim back while the holder is reachable
  (keel.system.filesync_lag, keel.mesh.vipetcd).
"""

import json
import os
import subprocess
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest import mock

from filesync_helpers import CONTENT, MEDIA, PEER, FakeApi, doc
from test_system_filesync_flip import FlipCase, Here

from keel.system import filehold, filesync, filesync_io, filesync_lag
from keel.system import filesync_api, filesync_return

OPEN = {"remoteState": "valid", "needItems": 3, "needDeletes": 0}
CLOSED = {"remoteState": "valid", "needItems": 0, "needDeletes": 0}
GONE = {"remoteState": "notSharing", "needItems": 0, "needDeletes": 0}


def types(api: FakeApi) -> set[str]:
    return {api.folders[filesync.folder_id(p)]["type"]
            for p in (CONTENT, MEDIA)}


class Clock:
    def __init__(self, start: float = 1000.0):
        self.now = start

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.now += seconds


class ReturnCase(FlipCase):
    def setUp(self):
        super().setUp()
        self.alerts: list[tuple] = []
        patch = mock.patch("keel.monitor.alerting.alert",
                           side_effect=self.alert)
        patch.start()
        self.addCleanup(patch.stop)
        sleep = mock.patch("keel.system.filesync_return.time.sleep")
        sleep.start()
        self.addCleanup(sleep.stop)
        # a step that waits gives up at once here: the follow comes back
        inline = mock.patch.object(filesync_return, "INLINE_WAIT", 0.05)
        inline.start()
        self.addCleanup(inline.stop)

    def alert(self, root, err, title, text, check, level="critical"):
        self.alerts.append((title, check, level))
        return True

    def was(self, direction: str) -> None:
        self.put_file(filesync_io.DIRECTION, direction + "\n")

    def direction(self) -> str:
        return self.wrote(filesync_io.DIRECTION).strip()


class TestThePrimary(ReturnCase):
    def test_a_primary_sends_and_receives_and_keeps_versions(self):
        found, _, api = self.flip("primary", here=Here())
        self.assertIsNone(found.problem, found.lines)
        self.assertEqual(types(api), {"sendreceive"})
        folder = api.folders[filesync.folder_id(CONTENT)]
        self.assertEqual(folder["versioning"]["type"], "simple")
        self.assertEqual(self.direction(), "primary")
        self.assertIn(f'path="{CONTENT}" type="sendreceive"',
                      self.wrote(filesync.CONFIG))

    def test_a_replica_that_never_was_primary_receives_at_once(self):
        self.was("replica")
        found, _, api = self.flip("replica", here=Here())
        self.assertIsNone(found.problem, found.lines)
        self.assertEqual(types(api), {"receiveonly"})
        self.assertEqual(api.methods("POST"), [])
        self.assertEqual(self.direction(), "replica")
        self.assertFalse(self.exists(filesync.PENDING))

    def test_a_first_replica_with_no_record_sends_nothing_back(self):
        found, _, api = self.flip("replica", here=Here())
        self.assertEqual(types(api), {"receiveonly"})
        self.assertEqual(api.methods("POST"), [])


class Folder(FakeApi):
    """syncthing for the send-back: the local changes it reports, the
    primary's files a revert brings back, and the global entries"""

    def __init__(self, root: str, **kw):
        super().__init__(**kw)
        self.root = root
        self.changed: dict[str, list[str]] = {}
        # name -> content the primary holds (None: deleted by it)
        self.primary: dict[str, str | None] = {}
        self.reverted: list[str] = []
        self.scan_timeouts: list = []
        self.peer_has = True
        # announced by the old primary, its data lost: no device has it
        self.unavailable: set[str] = set()
        # what the folder reports after a revert (a deletion as "-NAME")
        self.after_revert: dict[str, list[str]] = {}

    def __call__(self, key, method, path, body=None, timeout=None):
        if path.startswith("/rest/db/scan"):
            self.scan_timeouts.append(timeout)
        if path.startswith("/rest/db/localchanged"):
            self.calls.append((key, method, path, body))
            folder = path.split("folder=")[1].split("&")[0]
            return {"files": [{"name": n.lstrip("-"),
                               "type": "FILE_INFO_TYPE_FILE",
                               "deleted": n.startswith("-")}
                              for n in self.changed.get(folder, [])]}
        if path.startswith("/rest/db/revert"):
            self.calls.append((key, method, path, body))
            folder = path.split("folder=")[1]
            self.reverted.append(folder)
            self.changed[folder] = list(self.after_revert.get(folder, []))
            if folder == filesync.folder_id(CONTENT):
                top = os.path.join(self.root, CONTENT.lstrip("/"))
                for name, text in self.primary.items():
                    if text is not None:
                        with open(os.path.join(top, name), "w") as fob:
                            fob.write(text)
            return None
        if path.startswith("/rest/db/file"):
            self.calls.append((key, method, path, body))
            name = path.split("file=")[1]
            here = os.path.join(self.root, CONTENT.lstrip("/"), name)
            if name in self.unavailable:
                return {"global": {"deleted": False}, "availability": []}
            if name not in self.primary:
                if not os.path.exists(here):
                    raise filesync_api.ApiError("404", 404)
                # a file given back: on the primary once it pulled it
                return {"global": {"deleted": False}, "availability":
                        [{"id": PEER}] if self.peer_has else []}
            return {"global": {"deleted": self.primary[name] is None},
                    "availability": [{"id": PEER}]}
        return super().__call__(key, method, path, body, timeout)


class TestTheSendBack(ReturnCase):
    """keel#383: the old primary only adds; it never replaces or deletes
    a file of the primary (the real test: empty files after a disk
    failure replaced 121 good copies)"""

    def setUp(self):
        super().setUp()
        self.top = os.path.join(self.root, CONTENT.lstrip("/"))
        os.makedirs(self.top, exist_ok=True)
        self.was("primary")

    def write(self, name: str, text: str) -> None:
        with open(os.path.join(self.top, name), "w") as fob:
            fob.write(text)

    def read(self, name: str) -> str | None:
        try:
            with open(os.path.join(self.top, name)) as fob:
                return fob.read()
        except FileNotFoundError:
            return None

    def folder(self) -> Folder:
        api = Folder(self.root)
        # what the old primary holds that the primary does not have,
        # or has otherwise
        self.write("only-here.txt", "acknowledged here, never sent\n")
        self.write("empty.txt", "")
        self.write("other.txt", "this node's change\n")
        self.write("same.txt", "the same\n")
        self.write("deleted.txt", "changed here, deleted there\n")
        self.write("empty-there-too.txt", "")
        api.changed[filesync.folder_id(CONTENT)] = [
            "only-here.txt", "empty.txt", "other.txt", "same.txt",
            "deleted.txt", "empty-there-too.txt", "../escape.txt"]
        api.primary = {"empty.txt": "the good copy\n",
                       "other.txt": "the primary's change\n",
                       "same.txt": "the same\n", "deleted.txt": None}
        return api

    def test_it_only_adds_and_never_replaces_the_primarys_files(self):
        api = self.folder()
        found, _, api = self.flip("replica", here=Here(), api=api)
        self.assertIsNone(found.problem, found.lines)
        # what the primary lacked is back, as a new file
        self.assertEqual(self.read("only-here.txt"),
                         "acknowledged here, never sent\n")
        # the primary's files stay: never the empty one, never this
        # node's change over the primary's
        self.assertEqual(self.read("empty.txt"), "the good copy\n")
        self.assertEqual(self.read("other.txt"), "the primary's change\n")
        conflicts = [n for n in os.listdir(self.top)
                     if ".sync-conflict-" in n]
        self.assertEqual(len(conflicts), 1, conflicts)
        self.assertTrue(conflicts[0].startswith("other.sync-conflict-"))
        self.assertTrue(conflicts[0].endswith("-KEELRET.txt"))
        self.assertEqual(self.read(conflicts[0]), "this node's change\n")
        # deleted by the primary: not brought back
        self.assertIsNone(self.read("deleted.txt"))
        self.assertIsNone(self.read("empty-there-too.txt"))
        # every held file is kept in .stversions
        held = os.path.join(self.top, ".stversions")
        kept = sorted(os.listdir(os.path.join(held, os.listdir(held)[0])))
        self.assertEqual(kept, ["deleted.txt", "empty-there-too.txt",
                                "empty.txt", "only-here.txt", "other.txt",
                                "same.txt"])
        self.assertEqual(types(api), {"receiveonly"})
        self.assertEqual(self.direction(), "replica")
        self.assertFalse(self.exists(filesync.PENDING))
        said = [line for line in found.lines if "send-back is done" in line]
        self.assertIn("6 local change(s) held, 1 given back, 1 as conflict"
                      " copies, 4 not given back", said[0])
        self.assertEqual([a[1] for a in self.alerts],
                         [filesync_return.CHECK])

    def test_the_directories_it_makes_belong_to_the_folders_owner(self):
        # the CI run of keel PR 398: keel (root) made .stversions, the
        # versioner of syncthing (its own user) could not write there,
        # and the replica never took a deletion of the primary
        api = self.folder()
        info = os.stat(self.top)
        owned = []
        with mock.patch.object(filesync_return.os, "chown",
                               lambda p, u, g: owned.append((p, u, g))):
            found, _, _ = self.flip("replica", here=Here(), api=api)
        self.assertIsNone(found.problem, found.lines)
        held = os.path.join(self.top, ".stversions")
        stamp = os.path.join(held, os.listdir(held)[0])
        for one in (held, stamp):
            self.assertIn((one, info.st_uid, info.st_gid), owned)

    def test_the_folders_receive_only_until_the_files_are_held(self):
        api = self.folder()
        self.flip("replica", here=Here(), api=api)
        reverts = [i for i, c in enumerate(api.calls)
                   if "/rest/db/revert" in c[2]]
        sends = [i for i, c in enumerate(api.calls) if c[1] == "PATCH"
                 and (c[3] or {}).get("type") == "sendreceive"]
        self.assertTrue(reverts and sends)
        self.assertLess(max(reverts), min(sends))

    def test_no_scan_call_blocks_the_send_back(self):
        # keel#383, D2: a scan of a folder that pulls answered after the
        # call's timeout, and the follow failed again and again
        api = self.folder()
        self.flip("replica", here=Here(), api=api)
        self.assertTrue(api.scan_timeouts)
        self.assertTrue(all(one <= filesync_return.SCAN_WAIT
                            for one in api.scan_timeouts))

    def test_a_scan_that_times_out_is_no_failure(self):
        api = self.folder()
        inner = Folder.__call__

        def slow(this, key, method, path, body=None, timeout=None):
            if path.startswith("/rest/db/scan"):
                raise filesync_api.ApiError("POST: no answer (timed out)")
            return inner(this, key, method, path, body, timeout)
        with mock.patch.object(Folder, "__call__", slow):
            found, _, _ = self.flip("replica", here=Here(), api=api)
        self.assertIsNone(found.problem, found.lines)
        self.assertFalse(self.exists(filesync.PENDING), found.lines)

    def test_a_folder_that_pulls_is_waited_for_by_later_follows(self):
        api = self.folder()
        api.state = "syncing"
        found, _, _ = self.flip("replica", here=Here(), api=api)
        self.assertEqual(api.reverted, [])
        self.assertTrue(self.exists(filesync.PENDING))
        self.assertEqual(self.role_of_state(), "replica")
        self.assertEqual(types(api), {"receiveonly"})
        api.state = "idle"
        found, _, _ = self.flip("replica", here=Here(), api=api)
        self.assertFalse(self.exists(filesync.PENDING), found.lines)

    def test_an_open_gap_keeps_sending_and_the_follow_comes_back(self):
        api = self.folder()
        api.completions = [OPEN]
        self.flip("replica", here=Here(), api=api)
        self.assertEqual(types(api), {"sendreceive"})
        self.assertEqual(self.role_of_state(), "returning")
        self.assertEqual(self.direction(), "primary")
        self.assertTrue(self.exists(filesync.PENDING))
        # the next follow neither holds nor restores again
        reverts = len(api.reverted)
        api.completions = [CLOSED]
        found, _, _ = self.flip("replica", here=Here(), api=api)
        self.assertEqual(len(api.reverted), reverts)
        self.assertEqual(types(api), {"receiveonly"})
        self.assertEqual(self.direction(), "replica")
        self.assertEqual(
            len([n for n in os.listdir(self.top) if "conflict" in n]), 1)

    def test_a_disconnected_primary_is_not_a_closed_gap(self):
        api = self.folder()
        api.completions = [GONE]
        self.flip("replica", here=Here(), api=api)
        self.assertTrue(self.exists(filesync.PENDING))

    def test_the_limit_alerts_once_and_the_send_back_goes_on(self):
        api = self.folder()
        api.state = "syncing"
        self.flip("replica", here=Here(), api=api)
        mark = json.loads(self.wrote(filesync_io.RETURNING_MARK))
        mark["began"] -= filesync_return.LIMIT + 1
        self.put_file(filesync_io.RETURNING_MARK, json.dumps(mark))
        self.flip("replica", here=Here(), api=api)
        self.flip("replica", here=Here(), api=api)
        self.assertEqual(self.alerts, [(filesync_return.LATE_TITLE,
                                        filesync_return.CHECK, "critical")])

    def test_nothing_held_needs_no_alert(self):
        api = Folder(self.root)
        found, _, _ = self.flip("replica", here=Here(), api=api)
        self.assertEqual(self.alerts, [])
        self.assertEqual(self.direction(), "replica")
        self.assertEqual(types(api), {"receiveonly"})

    def test_a_promotion_during_the_send_back_is_a_primary(self):
        api = self.folder()
        api.completions = [OPEN]
        self.flip("replica", here=Here(), api=api)
        found, _, api = self.flip("primary", here=Here(), api=api)
        self.assertEqual(types(api), {"sendreceive"})
        self.assertEqual(self.role_of_state(), "primary")

    def test_an_unknown_peer_waits_for_it(self):
        self.flip("replica", here=None)
        self.assertTrue(self.exists(filesync.PENDING))

    def test_a_deletion_seen_late_is_reverted_and_never_sent(self):
        # the real check with syncthing 2.1.6: a move that the watcher
        # saw after the revert became a deletion that a send-receive
        # folder would send to the primary
        api = self.folder()
        cid = filesync.folder_id(CONTENT)
        api.after_revert = {cid: ["-good.txt"]}
        found, _, _ = self.flip("replica", here=Here(), api=api)
        self.assertNotIn("sendreceive", types(api))
        self.assertTrue(self.exists(filesync.PENDING))
        self.assertEqual(filesync_return.phase(self.root), "restore")
        self.assertTrue(any("other local changes: -good.txt" in line
                            for line in found.lines), found.lines)
        api.after_revert = {}
        api.changed[cid] = []
        found, _, _ = self.flip("replica", here=Here(), api=api)
        self.assertFalse(self.exists(filesync.PENDING), found.lines)
        self.assertEqual(self.read("only-here.txt"),
                         "acknowledged here, never sent\n")

    def test_local_changes_left_after_the_revert_are_reverted_again(self):
        api = self.folder()
        api.receive_changed = 2
        found, _, _ = self.flip("replica", here=Here(), api=api)
        self.assertEqual(filesync_return.phase(self.root), "restore")
        self.assertGreaterEqual(len(api.reverted), 2 * 2)
        self.assertNotIn("sendreceive", types(api))

    def test_the_folders_send_until_the_primary_holds_each_file(self):
        # keel#383, D9: the completion said 0 before the copies were in
        # the index, the folders went receive only, and the files stayed
        # local changes, never on the primary
        api = self.folder()
        api.peer_has = False
        self.flip("replica", here=Here(), api=api)
        self.assertEqual(types(api), {"sendreceive"})
        self.assertTrue(self.exists(filesync.PENDING))
        api.peer_has = True
        found, _, _ = self.flip("replica", here=Here(), api=api)
        self.assertEqual(types(api), {"receiveonly"})
        self.assertFalse(self.exists(filesync.PENDING), found.lines)

    def test_files_no_device_can_give_never_block(self):
        # keel#383, D8: after a disk failure the new primary needed 8
        # files that the old one had announced and lost; needFiles stayed
        # 8 and the send-back never began
        api = self.folder()
        api.need = 8
        api.unavailable = {"other.txt"}
        os.remove(os.path.join(self.top, "other.txt"))
        api.primary.pop("other.txt")
        api.changed[filesync.folder_id(CONTENT)].remove("other.txt")
        found, _, _ = self.flip("replica", here=Here(), api=api)
        self.assertFalse(self.exists(filesync.PENDING), found.lines)
        self.assertEqual(types(api), {"receiveonly"})

    def test_a_held_file_whose_global_no_device_has_is_given_back(self):
        api = self.folder()
        api.unavailable = {"only-here.txt"}
        api.peer_has = True
        self.flip("replica", here=Here(), api=api)
        self.assertEqual(self.read("only-here.txt"),
                         "acknowledged here, never sent\n")
        # it is sent until the primary holds it
        self.assertEqual(filesync_return.phase(self.root), "send")
        api.unavailable = set()
        found, _, _ = self.flip("replica", here=Here(), api=api)
        self.assertFalse(self.exists(filesync.PENDING), found.lines)

    def test_the_conflict_name_is_syncthings_shape(self):
        self.assertEqual(filesync_return.conflict_name(
            "2026/12/a.tar.gz", "20261207-120000"),
            "2026/12/a.sync-conflict-20261207-120000-KEELRET.tar.gz")
        self.assertEqual(filesync_return.conflict_name(
            ".htaccess", "20261207-120000"),
            ".htaccess.sync-conflict-20261207-120000-KEELRET")


class TestMakeDirs(unittest.TestCase):
    """The directories keel makes in a folder take the folder's owner"""

    def test_each_missing_directory_takes_the_owner_of_the_nearest_one(self):
        with tempfile.TemporaryDirectory() as top:
            os.mkdir(os.path.join(top, "folder"))
            info = os.stat(os.path.join(top, "folder"))
            target = os.path.join(top, "folder", ".stversions", "a", "b")
            owned = []
            with mock.patch.object(filesync_return.os, "chown",
                                   lambda p, u, g: owned.append(p)):
                filesync_return.make_dirs(target)
            self.assertTrue(os.path.isdir(target))
            self.assertEqual(owned, [
                os.path.join(top, "folder", ".stversions"),
                os.path.join(top, "folder", ".stversions", "a"), target])
            self.assertEqual(os.stat(target).st_uid, info.st_uid)

    def test_a_directory_that_is_there_is_not_touched(self):
        with tempfile.TemporaryDirectory() as top:
            owned = []
            with mock.patch.object(filesync_return.os, "chown",
                                   lambda p, u, g: owned.append(p)):
                filesync_return.make_dirs(top)
            self.assertEqual(owned, [])


class TestTheLag(ReturnCase):
    def test_the_record_keeps_when_the_lag_began(self):
        clock = Clock()
        filesync_lag.record(self.root, True, True, 3, clock)
        clock.now += 30
        filesync_lag.record(self.root, True, True, 4, clock)
        found = filesync_lag.read(self.root)
        self.assertEqual(found["since"], 1000.0)
        filesync_lag.record(self.root, False, True, 0, clock)
        self.assertIsNone(filesync_lag.read(self.root)["since"])

    def test_a_stale_record_says_nothing(self):
        clock = Clock()
        filesync_lag.record(self.root, True, True, 3, clock)
        self.assertEqual(filesync_lag.lag(self.root, clock),
                         {"behind": True, "connected": True, "age": 0.0})
        clock.now += filesync_lag.FRESH + 1
        self.assertIsNone(filesync_lag.lag(self.root, clock))

    def test_a_promotion_with_a_lag_alerts_and_clears(self):
        filesync_lag.record(self.root, True, False, 3)
        found, _, _ = self.flip("primary", here=Here())
        self.assertEqual([a[1] for a in self.alerts], [filesync_lag.CHECK])
        self.assertIsNone(filesync_lag.read(self.root))

    def test_a_promotion_with_no_lag_does_not_alert(self):
        filesync_lag.record(self.root, False, True, 0)
        self.flip("primary", here=Here())
        self.assertEqual(self.alerts, [])

    def test_the_watch_records_the_lag_of_a_replica(self):
        from keel.system import filesync_watch
        self.put_file(filesync_io.STATE_FILE, "replica\n")
        self.put_file(filesync_io.PEER_FILE, PEER + "\n")
        with mock.patch("keel.system.filesync_api.peer_connected",
                        return_value=True):
            filesync_watch._lag(self.root, "replica", {CONTENT: 3})
        self.assertTrue(filesync_lag.read(self.root)["behind"])
        # keel#383, D8: an idle folder that needs files no device can
        # give is not behind: no wait closes it
        with mock.patch("keel.system.filesync_api.peer_connected",
                        return_value=True):
            filesync_watch._lag(self.root, "replica", {CONTENT: 9},
                                {CONTENT: {"state": "idle"}})
        self.assertFalse(filesync_lag.read(self.root)["behind"])
        with mock.patch("keel.system.filesync_api.peer_connected",
                        return_value=True):
            filesync_watch._lag(self.root, "replica", {CONTENT: 9},
                                {CONTENT: {"state": "syncing"}})
        self.assertTrue(filesync_lag.read(self.root)["behind"])
        filesync_watch._lag(self.root, "primary", {})
        self.assertIsNone(filesync_lag.read(self.root))


class HoldCase(ReturnCase):
    def hold(self, fn, state, api, limit=10, **kw):
        self.put_file(filesync_io.STATE_FILE, state + "\n")
        self.put_file(filesync_io.APIKEY, "key\n")
        self.put_file(filesync_io.PEER_FILE, PEER + "\n")
        clock = Clock()
        said: list[str] = []
        with mock.patch("keel.system.filesync_api.request", api):
            result = fn(self.root, doc(), limit, said.append, clock,
                        clock.sleep, **kw)
        return result, said, clock


class TestTheDrain(HoldCase):
    def test_the_primary_scans_then_waits_for_the_replica(self):
        api = FakeApi()
        api.completions = [OPEN, OPEN, OPEN, CLOSED]
        (left, why), said, clock = self.hold(filehold.drain, "primary", api)
        self.assertEqual(left, 0)
        posts = [c[2] for c in api.calls if c[1] == "POST"]
        gets = [c[2] for c in api.calls if "completion" in c[2]]
        self.assertTrue(all("/rest/db/scan" in p for p in posts))
        self.assertLess(api.calls.index(next(c for c in api.calls
                                             if c[1] == "POST")),
                        api.calls.index(next(c for c in api.calls
                                             if "completion" in c[2])))
        self.assertIn(f"device={PEER}", gets[0])

    def test_a_disconnected_replica_is_not_complete(self):
        api = FakeApi()
        api.completions = [GONE]
        (left, why), said, clock = self.hold(filehold.drain, "primary", api)
        self.assertIsNone(left)
        self.assertIn("not connected", why)
        self.assertGreaterEqual(clock.now, 1010)

    def test_a_replica_or_a_paused_node_holds_nothing(self):
        for state in ("replica", "paused", "returning"):
            api = FakeApi()
            (left, _), _, _ = self.hold(filehold.drain, state, api)
            self.assertEqual((left, api.calls), (0, []))

    def test_the_replica_waits_until_it_needs_no_file(self):
        api = FakeApi(need=2)
        calls = {"n": 0}
        inner = api.__call__

        def answer(key, method, path, body=None, timeout=None):
            if path.startswith("/rest/db/status"):
                calls["n"] += 1
                if calls["n"] > 4:
                    api.need = 0
            return inner(key, method, path, body)
        (left, _), _, _ = self.hold(filehold.caught_up, "replica", answer)
        self.assertEqual(left, 0)


class TestNoAnswer(HoldCase):
    def test_a_syncthing_that_gives_no_answer_is_not_waited_for(self):
        def down(key, method, path, body=None, timeout=None):
            raise filesync_api.ApiError(f"{method} {path}: no answer")
        (left, why), _, clock = self.hold(filehold.drain, "primary", down,
                                          limit=120)
        self.assertIsNone(left)
        self.assertLess(clock.now - 1000, 1)
        with mock.patch("keel.system.filesync_api.peer_connected",
                        return_value=None):
            (left, why), _, clock = self.hold(filehold.caught_up,
                                              "replica", down, limit=120)
        self.assertIsNone(left)
        self.assertLess(clock.now - 1000, 1)


class TestTheShutdownHold(HoldCase):
    def runner(self, state):
        return lambda *a, **k: subprocess.CompletedProcess(
            a[0], 0, stdout=f"{state}\n", stderr="")

    def test_a_stop_that_is_not_the_systems_holds_nothing(self):
        with mock.patch("keel.system.filehold.drain") as drain:
            code = filehold.hold_files(self.root, doc(), lambda _: None,
                                       runner=self.runner("running"))
        self.assertEqual(code, 0)
        drain.assert_not_called()

    def test_a_shutdown_drains_and_alerts_a_passed_limit(self):
        with mock.patch("keel.system.filehold.drain",
                        return_value=(4, "")) as drain:
            code = filehold.hold_files(self.root, doc(), lambda _: None,
                                       runner=self.runner("stopping"))
        self.assertEqual(code, 0)
        drain.assert_called_once()
        self.assertEqual([a[1] for a in self.alerts], [filehold.CHECK])

    def test_a_drained_shutdown_does_not_alert(self):
        with mock.patch("keel.system.filehold.drain", return_value=(0, "")):
            filehold.hold_files(self.root, doc(), lambda _: None,
                                runner=self.runner("stopping"))
        self.assertEqual(self.alerts, [])

    def test_the_unit_stops_after_the_web_server_and_before_the_vip(self):
        repo = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(repo, "debian",
                               "keel.keel-file-hold.service")) as fob:
            text = fob.read()
        after = next(line for line in text.splitlines()
                     if line.startswith("After="))
        before = next(line for line in text.splitlines()
                      if line.startswith("Before="))
        # the VIP's transient controller orders itself before the hold
        # (keel.mesh.vipbridge.start_unit): never named here
        self.assertNotIn("keel-vip-control", text)
        for unit in ("keel-vip.service", "syncthing.service",
                     "wg-quick@wg0.service"):
            self.assertIn(unit, after)
        for unit in ("nginx.service", "php8.4-fpm.service"):
            self.assertIn(unit, before)
        self.assertIn("ExecStop=/usr/bin/keel database hold-files", text)
        with open(os.path.join(repo, "debian", "rules")) as fob:
            self.assertIn("--name=keel-file-hold --no-stop-on-upgrade",
                          fob.read())


class TestTheRelease(ReturnCase):
    def test_the_release_drains_after_the_quiesce_and_never_stops(self):
        from keel.mesh import vipserve
        order: list[str] = []
        here = SimpleNamespace(root=self.root, err=lambda _: None,
                               node=SimpleNamespace(document=doc))
        with mock.patch("keel.system.filehold.drain",
                        side_effect=lambda *a, **k: order.append("drain")
                        or (None, "x")):
            vipserve.drained(here, "fd00::1")
        self.assertEqual(order, ["drain"])
        with mock.patch("keel.system.filehold.drain",
                        side_effect=RuntimeError("boom")):
            vipserve.drained(here, "fd00::1")

    def test_a_planned_promote_waits_for_the_files_first(self):
        from keel.mesh import vippromote
        said: list[str] = []
        here = SimpleNamespace(root=self.root)
        with mock.patch("keel.system.filehold.caught_up",
                        return_value=(2, "late")):
            vippromote.files_first(here, doc(), said.append)
        self.assertTrue(any("goes on before" in s for s in said))
        self.assertEqual([a[1] for a in self.alerts], [filehold.CHECK])



class TestTheBridge(unittest.TestCase):
    def test_the_lag_crosses_the_bridge(self):
        from keel.mesh import vipbridge
        ops = mock.Mock()
        ops.lag.return_value = {"behind": True, "connected": False,
                                "age": 3.0}
        found = vipbridge.answered(ops, b'{"op": "lag", "vip": "fd00::1"}')
        self.assertEqual(found, {"ok": {"behind": True, "connected": False,
                                        "age": 3.0}})
        ops.lag.assert_called_once_with("fd00::1")


if __name__ == "__main__":
    unittest.main()
