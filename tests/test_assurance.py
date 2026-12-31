"""Independent observations from temporary stores and synthetic fixtures."""
import shutil
import sqlite3
import subprocess
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from threading import Barrier

from security_scanner.verification import verify_controls, verify_protection_events
from webvenom.assurance import booking_snapshot, verify_release


class AssuranceTests(unittest.TestCase):
    def test_retry_and_delayed_replica(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "store.db"
            with closing(sqlite3.connect(path)) as conn:
                conn.execute("CREATE TABLE bookings (id TEXT, qty INTEGER)")
            barrier = Barrier(2)

            def retry(_):
                with closing(sqlite3.connect(path)) as writer:
                    barrier.wait(timeout=10)
                    with writer:
                        writer.execute("INSERT INTO bookings VALUES ('a', 1)")

            with ThreadPoolExecutor(max_workers=2) as workers:
                list(workers.map(retry, range(2)))
            with closing(sqlite3.connect(path)) as reader:
                rows = reader.execute("SELECT * FROM bookings").fetchall()
            self.assertEqual(len(rows), 2)
            policy = dict(capacity=5, expected={"a": 1})
            self.assertIs(booking_snapshot(**policy, committed=rows, checkpoint_reached=True), False)
            self.assertIsNone(booking_snapshot(**policy, committed=[], checkpoint_reached=False))
            self.assertIs(booking_snapshot(**policy, committed=[], checkpoint_reached=True), False)
            self.assertIs(booking_snapshot(**policy, committed=rows[:1], checkpoint_reached=True), True)
            with self.assertRaises(ValueError):
                booking_snapshot(**policy, committed=[("a", True)], checkpoint_reached=True)

    def test_replica_checkpoint(self):
        with tempfile.TemporaryDirectory() as directory:
            primary = Path(directory) / "primary.db"
            replica = Path(directory) / "replica.db"

            def read(settled):
                with closing(sqlite3.connect(replica)) as conn:
                    rows = conn.execute("SELECT id, qty FROM bookings").fetchall()
                return booking_snapshot(capacity=2, expected={"b": 1}, committed=rows,
                                        checkpoint_reached=settled)

            with closing(sqlite3.connect(primary)) as source, closing(sqlite3.connect(replica)) as target:
                source.execute("CREATE TABLE bookings (id TEXT PRIMARY KEY, qty INTEGER)")
                source.backup(target)
                with source:
                    source.execute("INSERT INTO bookings VALUES ('b', 1)")
                self.assertIsNone(read(False))
                self.assertIs(read(True), False)
                source.backup(target)
                self.assertIs(read(True), True)

    def test_rollback_with_secondary_write(self):
        with tempfile.TemporaryDirectory() as directory:
            observed = []
            for store in ("primary", "secondary"):
                path = Path(directory) / store
                with closing(sqlite3.connect(path)) as writer:
                    writer.execute("CREATE TABLE changes (marker TEXT)")
                    writer.execute("INSERT INTO changes VALUES ('test')")
                    if store == "primary":
                        writer.rollback()
                    else:
                        writer.commit()
                with closing(sqlite3.connect(path)) as reader:
                    present = reader.execute("SELECT 1 FROM changes WHERE marker='test'").fetchone()
                observed.append(dict(attempt="a", store=store, sequence=4, present=bool(present)))
            events = [dict(attempt="a", sequence=i, event=e)
                      for i, e in enumerate(("started", "failed", "aborted"), 1)]
            result = verify_protection_events("test", expected=["a"], events=events,
                                              stores=["primary", "secondary"], readbacks=observed)
            self.assertEqual(result.control_results[0].failed, (1,))

    def test_signature(self):
        try:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        except ImportError:
            self.skipTest("install the signing extra")
        key = Ed25519PrivateKey.generate()
        evidence = dict(artifact=b"release", signature=key.sign(b"release"),
                        trusted_public_key=key.public_key().public_bytes_raw())
        self.assertTrue(verify_release(**evidence))
        other = Ed25519PrivateKey.generate().public_key().public_bytes_raw()
        for change in (dict(artifact=b"edited"), dict(trusted_public_key=other)):
            self.assertFalse(verify_release(**(evidence | change)))
        with self.assertRaises(ValueError):
            verify_release(**(evidence | dict(signature=b"")))

    @unittest.skipUnless(shutil.which("java"), "requires Java source launcher")
    def test_java_receipts(self):
        java = shutil.which("java")
        if not java:
            self.skipTest("Java unavailable")
        version = subprocess.run([java, "--list-modules"], capture_output=True, text=True)
        if "jdk.compiler@" not in version.stdout:
            self.skipTest("requires JDK 11+")
        source = Path(__file__).with_name("ThrowsReceipt.java")
        lines = subprocess.check_output([java, str(source)], text=True, timeout=30).splitlines()
        from webvenom import java_throws_row
        self.assertEqual(len(lines), 3)
        rows = [dict(method=line.split()[0], throws=line.split()[1:]) for line in lines]
        observed = java_throws_row(["narrow", "broad", "empty"], rows)
        self.assertTrue(observed["inventory_complete"])
        self.assertEqual(observed["declared_types"], ["java.io.IOException", "java.lang.Exception"])
        for line in lines:
            method, *types = line.split()
            row = dict(declared_types=types, inventory_complete=True)
            result = verify_controls("fixture", {"java_throws": [row]})
            self.assertFalse(result.incomplete)
            self.assertEqual(bool(result.findings), method == "broad")

    def test_python_handler_receipts(self):
        alias = ValueError
        for cls, accepted in ((alias, True), (Exception, False), (KeyError, False)):
            row = dict(caught_types=[cls.__module__ + "." + cls.__qualname__],
                       approved_types=["builtins.ValueError", "builtins.Exception"])
            result = verify_controls("fixture", {"handler_scope": [row]})
            self.assertFalse(result.incomplete)
            self.assertEqual(bool(result.findings), not accepted)
