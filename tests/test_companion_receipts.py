"""Only compile the local, dependency-free test fixtures."""
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory
from unittest import TestCase, skipUnless

from webvenom import verify_controls


class CompanionTests(TestCase):
    @skipUnless(shutil.which("cc"), "requires C compiler")
    def test_native_receipts(self):
        with TemporaryDirectory() as tmp:
            source = Path(__file__).with_name("NativePolicy.c")
            program = Path(tmp) / "fixture"
            subprocess.run([shutil.which("cc"), str(source), "-o", str(program)], check=True, timeout=30)
            log = subprocess.check_output([str(program)], text=True, timeout=10).splitlines()
        self.assertEqual(log[:2], ["rejected missing", "read available"])
        self.assertEqual(log[2:], ["first", "second", "cleanup"])
        result = verify_controls("native", {
            "native_null_contract": [dict(
                null_cases=["missing"], rejected=[line.split()[1] for line in log if line.startswith("rejected ")],
                dereferenced=[line.split()[1] for line in log if line == "read missing"],
            )],
            "switch_path": [
                dict(expected_labels=["first"], visited_labels=log[2:3]),
                dict(expected_labels=["second", "cleanup"], visited_labels=log[3:]),
                dict(expected_labels=["second"], visited_labels=log[3:]),
            ],
        })
        self.assertFalse(result.incomplete)
        self.assertEqual([r.failed for r in result.control_results], [(), (3,)])

    @skipUnless(shutil.which("java"), "requires JDK source launcher")
    def test_form_hierarchy(self):
        java = shutil.which("java")
        modules = subprocess.run([java, "--list-modules"], capture_output=True, text=True)
        if "jdk.compiler@" not in modules.stdout:
            self.skipTest("requires JDK compiler module")
        source = Path(__file__).with_name("FormReceipt.java")
        log = subprocess.check_output([java, str(source)], text=True, timeout=30).splitlines()
        self.assertEqual([line.split()[0] for line in log], ["Validated", "Plain"])
        rows = [dict(approved_bases=["FormReceipt$ValidationBase"], superclasses=line.split()[1:])
                for line in log]
        result = verify_controls("java", {"form_hierarchy": rows})
        self.assertFalse(result.incomplete)
        self.assertEqual(result.control_results[0].failed, (2,))
