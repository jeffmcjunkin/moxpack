import hashlib
import importlib.util
from pathlib import Path
import tempfile
import subprocess
import unittest
from unittest.mock import patch

MODULE = Path(__file__).resolve().parents[1] / "tools" / "uup_media.py"
spec = importlib.util.spec_from_file_location("uup_media", MODULE)
uup = importlib.util.module_from_spec(spec)
spec.loader.exec_module(uup)


class UupMediaTests(unittest.TestCase):
    def test_setup_boot_repair_removes_recovery_shell_and_verifies_startup(self):
        with tempfile.TemporaryDirectory() as temporary:
            wim = Path(temporary) / "boot.wim"
            wim.write_bytes(b"test")
            state = {"custom_shell": True, "updated": False, "boot_index_set": False}
            startup = b"[LaunchApps]\r\n%SYSTEMROOT%\\System32\\wpeinit.exe\r\n%SYSTEMDRIVE%\\sources\\setup.exe\r\n"
            def command(args, **kwargs):
                out = b""
                if args[0] == "chntpw":
                    if b"dv CustomShell" in kwargs["input"]:
                        state["custom_shell"] = False
                    elif state["custom_shell"]:
                        out = b"Value <CustomShell> of type REG_SZ\nX:\\sources\\recovery\\RecEnv.exe\n"
                elif args[1] == "info" and "--xml" in args:
                    out = b'<WIM><IMAGE INDEX="2"><FLAGS>2</FLAGS></IMAGE></WIM>'
                elif args[1] == "extract" and "--to-stdout" in args:
                    self.assertTrue(state["updated"])
                    out = b"hive" if "/Windows/System32/config/SOFTWARE" in args else startup
                elif args[1] == "extract":
                    destination = Path(next(a.split("=", 1)[1] for a in args if a.startswith("--dest-dir=")))
                    (destination / "SOFTWARE").write_bytes(b"hive")
                elif args[1] == "update":
                    self.assertFalse(state["custom_shell"])
                    self.assertIn(b"/Windows/System32/winpeshl.ini", kwargs["input"])
                    state["updated"] = True
                elif args[1] == "info" and "--boot" in args:
                    state["boot_index_set"] = True
                return subprocess.CompletedProcess(args, 0, stdout=out)
            with patch.object(uup, "run", side_effect=command):
                receipt = uup.setup_boot_wim(wim)
            self.assertTrue(receipt["removed_recovery_custom_shell"])
            self.assertTrue(state["boot_index_set"])

    def test_setup_boot_repair_rejects_non_setup_image(self):
        response = subprocess.CompletedProcess([], 0, stdout=b'<WIM><IMAGE INDEX="2"><FLAGS>9</FLAGS></IMAGE></WIM>')
        with patch.object(uup, "run", return_value=response) as run:
            with self.assertRaises(uup.MediaError):
                uup.setup_boot_wim(Path("boot.wim"))
            self.assertEqual(run.call_count, 1)

    def test_server_resolves_non_eval_standard_and_rejects_wrong_product(self):
        row = self.entry("20348.5870", title="Feature update to Microsoft server operating system, version 21H2")
        row["uuid"] = uup.PROFILES["server2022"]["default_id"]
        api = [{"builds": [row]}, {"editionList": ["SERVERSTANDARD"]},
               {"arch": "amd64", "build": "20348.5870", "appxPresent": False,
                "files": {"ServerStandard_en-us.esd": {"size": 5, "sha256": "a" * 64}}}]
        with tempfile.TemporaryDirectory() as tmp, patch.object(uup, "api", side_effect=api):
            lock = uup.resolve(Path(tmp) / "lock.json", profile_id="server2022")
            self.assertEqual(lock["edition"], "SERVERSTANDARD")
            self.assertEqual(lock["profile_id"], "server2022")
            self.assertEqual(uup.load_lock(Path(tmp) / "lock.json"), lock)
        row["build"] = "26100.1"
        with tempfile.TemporaryDirectory() as tmp, patch.object(uup, "api", return_value={"builds": [row]}):
            with self.assertRaises(uup.MediaError):
                uup.resolve(Path(tmp) / "lock.json", profile_id="server2022")

    def test_server_download_does_not_replace_catalog_patch_contract(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp) / "UUPs"
            directory.mkdir()
            output = uup.export_update_bundle({"profile_id": "server2025"}, directory)
            self.assertTrue(output.is_dir())
            self.assertFalse((output / "post-install-updates.json").exists())

    def entry(self, build, title="Windows 11 Insider Preview", arch="amd64", created=0):
        return {"build": build, "title": title, "arch": arch, "created": created,
                "uuid": "096acf58-d51e-463f-8d35-75b9b452800c"}

    def test_latest_is_numeric_not_date_and_keeps_complete_feature_update(self):
        rows = {
            "0": self.entry("29712.1000", created=999),
            "3": self.entry("29712.1013", "Windows 11 Insider Preview Feature Update", created=1),
            "4": self.entry("29699.9999", created=1000),
            "5": self.entry("99999.1000", arch="arm64"),
            "6": self.entry("99998.1000", title="Cumulative Update for .NET Framework for Windows 11 Insider Preview"),
            "7": self.entry("99997.1000", title="Windows 11 Version 26H2"),
        }
        self.assertEqual([x["build"] for x in uup.candidates({"builds": rows})],
                         ["29712.1013", "29712.1000", "29699.9999"])

    def test_rejects_untrusted_names_and_missing_sha256(self):
        props = {"sha256": "a" * 64, "size": 10}
        for name in ("../escape.esd", "/absolute.esd", "foo\nbar.esd", "x;whoami.esd"):
            with self.subTest(name=name), self.assertRaises(uup.MediaError):
                uup.file_manifest({name: props})
        with self.assertRaises(uup.MediaError):
            uup.file_manifest({"x.esd": {"sha1": "a" * 40, "size": 10}})
        with self.assertRaises(uup.MediaError):
            uup.file_manifest({"x.esd": props, "X.esd": props})

    def test_payload_host_validation(self):
        uup.microsoft_payload_url("http://tlu.dl.delivery.mp.microsoft.com/filestreamingservice/files/abcd")
        uup.microsoft_payload_url("https://download.windowsupdate.com/c/msdownload/a.msu")
        for url in ("https://microsoft.com.evil.test/a", "file:///tmp/a", "https://user:pass@microsoft.com/a"):
            with self.subTest(url=url), self.assertRaises(uup.MediaError):
                uup.microsoft_payload_url(url)

    def test_post_install_bundle_only_contains_verified_os_msus(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp) / "UUPs"
            directory.mkdir()
            content = b"test-payload"
            sha = hashlib.sha256(content).hexdigest()
            msu = "Windows11.0-KB5136956-x64.msu"
            (directory / msu).write_bytes(content)
            lock = {"build": "29712.1013", "source": "https://uupdump.net/selectlang.php?id=x",
                    "files": [{"name": msu, "size": len(content), "sha256": sha},
                              {"name": "Windows11.0-KB5136957-x64.cab", "size": 5, "sha256": "b" * 64}]}
            output = uup.export_update_bundle(lock, directory)
            import json
            bundle = json.loads((output / "post-install-updates.json").read_text())
            self.assertEqual(bundle["minimum_build"], "29712.1013")
            self.assertEqual(len(bundle["packages"]), 1)
            self.assertEqual(bundle["packages"][0]["kb"], "KB5136956")
            self.assertEqual((output / bundle["packages"][0]["path"]).read_bytes(), content)
            (directory / msu).write_bytes(b"corrupt")
            with self.assertRaises(uup.MediaError):
                uup.export_update_bundle(lock, directory)

    def test_existing_iso_does_not_claim_verified_metadata(self):
        with tempfile.TemporaryDirectory() as tmp:
            iso = Path(tmp) / "existing.iso"
            iso.write_bytes(b"media")
            result = uup.existing_iso(iso, Path(tmp) / "manifest.json")
            self.assertFalse(result["metadata_verified"])
            self.assertNotIn("target_build", result)

    def test_detects_upstream_uppercase_iso_suffix_and_rejects_ambiguity(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            iso = root / "29712.1000_PROFESSIONAL_X64_EN-US.ISO"
            iso.write_bytes(b"media")
            self.assertEqual(uup.generated_iso(root), iso)
            (root / "another.iso").write_bytes(b"other")
            with self.assertRaises(uup.MediaError):
                uup.generated_iso(root)

    def test_failed_conversion_workspace_preserves_generated_artifact(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(RuntimeError):
                with uup.conversion_workspace(Path(tmp)) as work:
                    iso = work / "OUTPUT.ISO"
                    iso.write_bytes(b"successful conversion")
                    raise RuntimeError("post-conversion failure")
            self.assertEqual(iso.read_bytes(), b"successful conversion")

    def test_resolve_does_not_silently_downgrade_when_latest_is_missing_edition(self):
        replies = [
            {"builds": [self.entry("29712.1013"), self.entry("29712.1000")]},
            {"editionList": ["CORE"]},
        ]
        with tempfile.TemporaryDirectory() as tmp, patch.object(uup, "api", side_effect=replies) as call:
            with self.assertRaisesRegex(uup.MediaError, "newest|Newest"):
                uup.resolve(Path(tmp) / "lock.json")
            self.assertEqual(call.call_count, 2)

    def test_resolve_rejects_cumulative_only_payload_set(self):
        replies = [
            {"builds": [self.entry("29712.1013")]},
            {"editionList": ["PROFESSIONAL"]},
            {"arch": "amd64", "build": "29712.1013", "files": {
                "Windows11.0-KB5136956-x64.msu": {"sha256": "a" * 64, "size": 10}
            }},
        ]
        with tempfile.TemporaryDirectory() as tmp, patch.object(uup, "api", side_effect=replies):
            with self.assertRaisesRegex(uup.MediaError, "complete Professional"):
                uup.resolve(Path(tmp) / "lock.json")


if __name__ == "__main__":
    unittest.main()
