"""Receipt checks only. These tests do not invoke the VM or network."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from wine_guest import (
    CASES, PACKET_CASES, TARGET, build, collect_artifacts, prepare,
    reviewed_subset, selectors, verify, verify_version,
)

OK = """LAB_NETWORK_BEFORE=lo
LAB_UID=1000
wine-11.0 (debian 11.0~repack-1)
LAB_READY
LAB_BEGIN=sink
running 2 tests
test tests::empty_readiness_is_not_a_witness ... ok
test tests::loopback_confirmation_only_after_the_right_marker ... ok
successes:

successes:
    tests::empty_readiness_is_not_a_witness
    tests::loopback_confirmation_only_after_the_right_marker

test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0s
LAB_RX=sink/6
LAB_DONE=sink/0
LAB_NETWORK_AFTER=lo
LAB_EXIT=0
"""


class TestReceipts(unittest.TestCase):
    def test_cargo_output_requires_one_current_test_executable(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            exe = root / TARGET / "debug" / "build" / "test.exe"
            exe.parent.mkdir(parents=True)
            exe.write_bytes(b"fixture")
            package = "vpnte-update"
            obj = {"reason": "compiler-artifact", "profile": {"test": True},
                   "target": {"kind": ["lib"], "name": "vpnte_update"},
                   "executable": str(exe)}
            finish = {"reason": "build-finished", "success": True}

            def collect(*records):
                text = "\n".join(map(json.dumps, records))
                return collect_artifacts([package], text, root)

            self.assertEqual(collect(obj, finish), {package: exe})
            elsewhere = root / "other.exe"
            elsewhere.write_bytes(b"stale")
            for bad in [(obj,), (finish,), (obj, obj, finish),
                        (obj, finish | {"success": False}),
                        (obj | {"profile": {"test": False}}, finish),
                        (obj | {"executable": str(elsewhere)}, finish)]:
                with self.assertRaises(ValueError):
                    collect(*bad)

    def test_engine_lab_feature_tracks_only_the_selected_engine_cases(self):
        package = "vpnte-engine"
        lab_cases = [name for name in CASES[package] if name.startswith("mihomo_process::")]
        plain = next(name for name in CASES[package] if name not in lab_cases)
        self.assertEqual(len(lab_cases), 2)
        for names, expected in [(CASES[package], True), ([plain], False),
                                ([lab_cases[0]], True), ([lab_cases[1]], True)]:
            with self.subTest(count=len(names), first=names[0]), patch.dict(CASES, {package: names}), \
                    patch("wine_guest.subprocess.check_output") as cargo, \
                    patch("wine_guest.collect_artifacts"):
                build([package])
                cmd = cargo.call_args.args[0]
                self.assertEqual(cmd[:2], ["cargo", "test"])
                self.assertIn("--no-run", cmd)
                self.assertEqual(cmd.count("--features"), int(expected))
                if expected:
                    self.assertEqual(cmd[cmd.index("--features") + 1], "vpnte-engine/lab")
                build(["vpnte-service"])
                self.assertNotIn("--features", cargo.call_args.args[0])

    def test_engine_artifact_must_match_its_feature_set(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            exe = root / TARGET / "debug" / "test.exe"
            exe.parent.mkdir(parents=True)
            exe.write_bytes(b"fixture")
            package = "vpnte-engine"
            obj = {"reason": "compiler-artifact", "profile": {"test": True},
                   "target": {"kind": ["lib"], "name": "vpnte_engine"},
                   "executable": str(exe)}
            done = {"reason": "build-finished", "success": True}

            def collect(features):
                text = "\n".join(map(json.dumps, (obj | {"features": features}, done)))
                return collect_artifacts([package], text, root)

            self.assertEqual(collect(["lab"]), {package: exe})
            with self.assertRaises(ValueError):
                collect([])
            with patch.dict(CASES, {package: ["unit::ordinary"]}):
                self.assertEqual(collect([]), {package: exe})
                with self.assertRaises(ValueError):
                    collect(["lab"])

    def test_reviewed_subset_can_only_narrow_selected_suites(self):
        name = CASES["vpnte-app"][0]
        seed = {"vpnte-app": [name]}
        self.assertEqual(reviewed_subset(json.dumps(seed), seed), seed)
        for bad in [{}, [], {"vpnte-app": []}, {"vpnte-app": [1]}, {"vpnte-app": name},
                    {"vpnte-app": [name, name]}, {"vpnte-app": ["other::case"]},
                    {"vpnte-app": [CASES["vpnte-ui"][0]]}, {"vpnte-app": [name], "sink": []}]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                reviewed_subset(json.dumps(bad), seed)
        with self.assertRaises(ValueError):
            reviewed_subset('{"vpnte-app": [], ' + json.dumps(seed)[1:], seed)
        with self.assertRaises(ValueError):
            reviewed_subset(json.dumps(seed), [*seed, "sink"])

    def test_ui_loader_is_added_once_even_for_a_joint_guest(self):
        for suites in [("vpnte-ui",), ("vpnte-app",), ("vpnte-app", "vpnte-ui")]:
            arc = Mock()
            with self.subTest(suites=suites), patch.dict(CASES, {"vpnte-ui": ["tray::tests::ask"]}), \
                    patch("wine_guest.pe_bytes", return_value=b"fixture"), \
                    patch("wine_guest.webview_loader", return_value=b"import") as load:
                prepare(arc, dict.fromkeys(suites))
                load.assert_called_once_with()
                self.assertEqual([c.args for c in arc.add.call_args_list
                                  if c.args[0].endswith(".dll")], [("lab/WebView2Loader.dll", b"import")])

    def test_version_requires_a_clean_named_receipt(self):
        serial = (OK.split("LAB_BEGIN=")[0] + "LAB_VERSION_BEGIN\n2.0.0\nLAB_VERSION_DONE=0\n"
                  "LAB_NETWORK_AFTER=lo\nLAB_EXIT=0\n")
        verify_version(serial.replace("\n", "\r\n"), "2.0.0")
        for bad in [OK, "", serial + serial, serial.replace("2.0.0", "2.1.0"),
                    serial.replace("2.0.0", "2.0.0\nwarning"), serial.replace("=lo", "=eth0"),
                    serial.replace("LAB_VERSION_DONE=0", "LAB_VERSION_DONE=1")]:
            with self.assertRaises(ValueError):
                verify_version(bad, "2.0.0")

    def test_exact_cases(self):
        self.assertEqual(verify(OK.replace("\n", "\r\n"), ["sink"]), 2)
        for package in CASES:
            self.assertTrue(selectors(package))

    def test_mixed_suite_requires_packets_only_for_its_network_cases(self):
        for package, names in PACKET_CASES.items():
            self.assertLessEqual(names, set(CASES[package]))
            plain = sorted(set(CASES[package]) - names)[:2]
            self.assertEqual(len(plain), 2)

            def serial(first, packets):
                return (OK.replace("sink", package)
                        .replace("tests::empty_readiness_is_not_a_witness", first)
                        .replace("tests::loopback_confirmation_only_after_the_right_marker", plain[1])
                        .replace(f"LAB_RX={package}/6", f"LAB_RX={package}/{packets}"))

            with patch.dict(CASES, {package: plain}):
                self.assertEqual(verify(serial(plain[0], 0), [package]), 2)
            for name in names:
                with self.subTest(name=name), patch.dict(CASES, {package: [name, plain[1]]}):
                    self.assertEqual(verify(serial(name, 7), [package]), 2)
                    with self.assertRaisesRegex(ValueError, "missing loopback evidence"):
                        verify(serial(name, 0), [package])

    def test_direct_stdout_is_not_lost(self):
        noisy = OK.replace(" ... ok", " ... ordinary output\nsecond line\nok")
        self.assertEqual(verify(noisy, ["sink"]), 2)
        for bad in (noisy.replace("line\nok","line\nFAILED"),
                    noisy.replace("    tests::empty", "    tests::wrong"),
                    noisy.replace("successes:", "missing:"),
                    noisy.replace("running 2", "running 0 tests\nrunning 2")):
            with self.assertRaises(ValueError):
                verify(bad, ["sink"])

    def test_refuse_ambiguous_receipts(self):
        for before, after in (
            ("=lo", "=eth0 lo"), ("LAB_UID=1000", "LAB_UID=0"), ("wine-11", "wine-10"),
            ("2 passed", "0 passed"), ("0 ignored", "1 ignored"), ("0 failed", "1 failed"),
            ("=sink/0", "=sink/1"), ("LAB_RX=sink/6", "LAB_RX=sink/0"),
            ("LAB_EXIT=0", "LAB_EXIT=1"), ("tests::empty", "another::empty"),
            (" ... ok", " ... FAILED"), ("LAB_READY", "LAB_READY\nLAB_READY"),
            ("running 2", "skipped: unavailable\nrunning 2"), ("running 2", "running 0"),
            ("LAB_RX", "unimplemented function\nLAB_RX"),
        ):
            with self.subTest(before=before, after=after), self.assertRaises(ValueError):
                verify(OK.replace(before, after), ["sink"])
        for bad in ("", OK + OK, OK.split("LAB_DONE")[0]):
            with self.assertRaises(ValueError):
                verify(bad, ["sink"])

    def test_no_freeform_guest_arguments(self):
        for bad in ([], ["one::x", "one::x"], ["--ignored"], ["one::x;echo"], ["x::ok\n"]):
            with patch.dict(CASES, sink=bad), self.assertRaises(ValueError):
                selectors("sink")
        with self.assertRaises(ValueError):
            selectors("unknown")
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "not-a-pe.exe"
            binary.write_bytes(b"not-a-PE")
            with self.assertRaises(ValueError):
                prepare(None, {"sink": binary})


if __name__ == "__main__":
    unittest.main()
