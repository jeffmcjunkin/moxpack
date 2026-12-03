"""Offline tests for package selection, provenance, and cache integrity."""
import base64
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest
import urllib.parse
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("catalog_resolver", Path(__file__).with_name("resolve.py"))
resolver = importlib.util.module_from_spec(spec)
spec.loader.exec_module(resolver)


class CatalogTests(unittest.TestCase):
    def catalog_fixture(self, url, data=None):
        if url == resolver.RELEASES:
            return """<strong>Windows Server 2016 (OS build 14393)</strong>
            <table><tr><td>LTSC</td><td>Security</td><td>2027-01-12</td><td>14393.9999</td><td>KB9000000</td></tr></table>"""
        if 'Search.aspx?' in url:
            kb = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)['q'][0]
            uid = '00000000-0000-0000-0000-' + kb[2:].zfill(12)
            return "<a id='{0}_link'>Update for Windows Server 2016 for x64 ({1})</a>".format(uid, kb)
        request = json.loads(urllib.parse.parse_qs(data.decode())['updateIDs'][0])[0]
        kb = 'kb' + str(int(request['updateID'].rsplit('-', 1)[1]))
        return "downloadInformation[0].files[0].url = 'https://download.windowsupdate.com/windows10.0-{0}-x64.msu';".format(kb)

    def test_refresh_preserves_order_stages_and_baseline_builds(self):
        with patch.object(resolver, 'fetch_text', side_effect=self.catalog_fixture):
            bundle = resolver.resolve('server2016', Path('/unused'), refresh=True, metadata_only=True)
        self.assertEqual(bundle['minimum_build'], '14393.9999')
        self.assertEqual(bundle['required_kbs'], [])
        self.assertEqual(
            [(p['kb'], p['stage'], p['minimum_build']) for p in bundle['packages']],
            [('KB4132216', 'preconversion', None),
             ('KB5131083', 'preconversion', None),
             ('KB5062560', 'preconversion', '14393.8246'),
             ('KB9000000', 'final', '14393.9999')])

    def test_preconversion_without_minimum_never_inherits_final_target(self):
        source = json.loads(resolver.PROFILE_FILE.read_text())
        packages = source['profiles']['server2016']['packages']
        del packages[0]['minimum_build']
        packages[1]['minimum_build'] = None
        with tempfile.TemporaryDirectory() as directory:
            profile = Path(directory) / 'catalog.json'
            profile.write_text(json.dumps(source))
            with patch.object(resolver, 'PROFILE_FILE', profile), patch.object(resolver, 'fetch_text', side_effect=self.catalog_fixture):
                bundle = resolver.resolve('server2016', Path('/unused'), metadata_only=True)
        self.assertIsNone(bundle['packages'][0]['minimum_build'])
        self.assertIsNone(bundle['packages'][1]['minimum_build'])
        self.assertEqual(bundle['packages'][-1]['minimum_build'], '14393.9688')

    def test_invalid_stage_and_build_fail_before_catalog_access(self):
        for field, value in [('stage', '../final'), ('stage', ''), ('stage', 'FINAL'), ('stage', None), ('minimum_build', '14393'), ('minimum_build', 'wrong')]:
            with self.subTest(field=field, value=value), tempfile.TemporaryDirectory() as directory:
                source = json.loads(resolver.PROFILE_FILE.read_text())
                source['profiles']['server2016']['packages'][0][field] = value
                profile = Path(directory) / 'catalog.json'
                profile.write_text(json.dumps(source))
                with patch.object(resolver, 'PROFILE_FILE', profile), patch.object(resolver, 'fetch_text') as fetch, self.assertRaises(ValueError):
                    resolver.resolve('server2016', Path('/unused'), metadata_only=True)
                fetch.assert_not_called()

    def test_product_selection_excludes_client_and_arm(self):
        document = """
        <a id='11111111-1111-1111-1111-111111111111_link'>Update Windows 10 x64 (KB1)</a>
        <a id='22222222-2222-2222-2222-222222222222_link'>Update Windows Server 2019 for x64 (KB1)</a>
        <a id='33333333-3333-3333-3333-333333333333_link'>Update Windows Server 2019 for ARM64 (KB1)</a>
        """
        matches = resolver.catalog_matches(document, r"Windows Server 2019.*x64")
        self.assertEqual([m["update_id"] for m in matches], ["22222222-2222-2222-2222-222222222222"])

    def test_catalog_metadata_preserves_checkpoint_files(self):
        document = """
        downloadInformation[0].files[0].url = 'https://catalog.sf.dl.delivery.mp.microsoft.com/files/checkpoint.msu';
        downloadInformation[0].files[0].fileName = 'checkpoint.msu';
        downloadInformation[0].files[1].url = 'https://catalog.s.download.windowsupdate.com/files/target.msu';
        downloadInformation[0].files[1].fileName = 'target.msu';
        """
        self.assertEqual([r["filename"] for r in resolver.download_metadata(document)], ["checkpoint.msu", "target.msu"])

    def test_external_and_insecure_package_urls_are_rejected(self):
        for url in ("http://download.windowsupdate.com/a.msu", "https://download.windowsupdate.com.attacker.example/a.msu", "https://elsewhere.example/a.msu"):
            with self.subTest(url=url), self.assertRaises(ValueError):
                resolver.download_metadata("downloadInformation[0].files[0].url = '" + url + "';")

    def test_path_traversal_filename_is_rejected(self):
        with self.assertRaises(ValueError):
            resolver.download_metadata("downloadInformation[0].files[0].url = 'https://download.microsoft.com/a.msu'; downloadInformation[0].files[0].fileName = '../a.msu';")

    def test_official_history_selection_is_scoped_to_server_generation(self):
        document = """<strong>Windows Server 2025 (OS build 26100)</strong>
        <table><tr><td>LTSC</td><td>2026-11 OOB</td><td>2026-11-13</td><td>26100.33828</td><td><a>KB5136489</a></td></tr></table>
        <strong>Windows Server 2022 (OS build 20348)</strong>
        <table><tr><td>LTSC</td><td>2026-11 OOB</td><td>2026-11-13</td><td>20348.5873</td><td><a>KB5136487</a></td></tr></table>"""
        self.assertEqual(resolver.latest_release(document, 2022)["kb"], "KB5136487")
        with self.assertRaises(ValueError):
            resolver.latest_release(document, 2016)

    def test_verified_cache_reuse_and_corruption_detection(self):
        payload = b"signed Microsoft package fixture"
        metadata = {"filename": "update.msu", "digest": base64.b64encode(hashlib.sha1(payload).digest()).decode(), "url": "https://download.microsoft.com/update.msu"}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "update.msu"
            path.write_bytes(payload)
            with patch.object(resolver, "request", side_effect=AssertionError("Cache should avoid network")):
                self.assertEqual(resolver.cache_file(metadata, path), (hashlib.sha256(payload).hexdigest(), len(payload)))
                path.write_bytes(b"corrupt")
                with self.assertRaises(ValueError):
                    resolver.cache_file(metadata, path)

    def test_bad_download_is_removed_and_not_published(self):
        class Download(io.BytesIO):
            def geturl(self):
                return "https://download.microsoft.com/update.msu"
        metadata = {"filename": "update.msu", "digest": base64.b64encode(hashlib.sha1(b"expected").digest()).decode(), "url": "https://download.microsoft.com/update.msu"}
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "update.msu"
            with patch.object(resolver, "request", side_effect=lambda url:Download(b"corrupt")) as request, patch.object(resolver.time, "sleep"), self.assertRaises(ValueError):
                resolver.cache_file(metadata, target)
            self.assertEqual(request.call_count, 3)
            self.assertFalse(target.exists())
            self.assertFalse(target.with_suffix(".msu.partial").exists())

    def test_truncated_transfer_is_retried_from_scratch_and_still_hashed(self):
        payload = b"complete verified update"
        class Download(io.BytesIO):
            headers = {"Content-Length":str(len(payload))}
            status = 200
            def geturl(self):
                return "https://download.microsoft.com/update.msu"
        metadata = {"filename":"update.msu", "digest":base64.b64encode(hashlib.sha1(payload).digest()).decode(), "url":"https://download.microsoft.com/update.msu"}
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory)/"update.msu"
            with patch.object(resolver, "request", side_effect=[Download(payload[:5]), Download(payload)]), patch.object(resolver.time, "sleep"):
                actual, size = resolver.cache_file(metadata, target)
            self.assertEqual(actual,hashlib.sha256(payload).hexdigest())
            self.assertEqual(size,len(payload))
            self.assertEqual(target.read_bytes(),payload)
            self.assertFalse(target.with_suffix('.msu.partial').exists())


if __name__ == "__main__":
    unittest.main()
