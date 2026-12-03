"""Offline tests of media origin, resumable integrity checks, and image selection."""
import hashlib
import contextlib
import io
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
spec=importlib.util.spec_from_file_location('moxpack_eval_media',ROOT/'tools/eval_media.py')
media=importlib.util.module_from_spec(spec)
spec.loader.exec_module(media)


class EvaluationMediaTests(unittest.TestCase):
    def test_only_microsoft_https_origins_are_accepted(self):
        for url in ('https://go.microsoft.com/fwlink/p/?LinkID=1','https://software-static.download.prss.microsoft.com/media.iso'):
            self.assertEqual(media.microsoft_url(url),url)
        for url in ('http://download.microsoft.com/media.iso','https://download.microsoft.com.attacker.example/media.iso','https://user:pass@download.microsoft.com/media.iso','https://download.microsoft.com:8443/media.iso'):
            with self.subTest(url=url),self.assertRaises(ValueError):
                media.microsoft_url(url)

    def test_selects_desktop_standard_eval_instead_of_core_or_datacenter(self):
        def image(index,edition,kind):
            return '<IMAGE INDEX="%s"><NAME>Fixture%s</NAME><WINDOWS><EDITIONID>%s</EDITIONID><INSTALLATIONTYPE>%s</INSTALLATIONTYPE><ARCH>9</ARCH><VERSION><BUILD>14393</BUILD><SPBUILD>0</SPBUILD></VERSION><LANGUAGES><DEFAULT>en-US</DEFAULT></LANGUAGES></WINDOWS></IMAGE>'%(index,index,edition,kind)
        xml=('<WIM>'+image(1,'ServerStandardEval','Server Core')+image(2,'ServerStandardEval','Server')+image(3,'ServerDatacenterEval','Server')+'</WIM>').encode()
        images,selected=media.select_image(xml,'server2016')
        self.assertEqual(len(images),3)
        self.assertEqual(selected['index'],2)
        with self.assertRaises(ValueError):media.select_image(xml,'server2019')

    def test_resumed_download_must_match_complete_hash_and_length(self):
        payload=b'complete Microsoft ISO fixture'
        source={'profile_id':'server2016','expected_bytes':len(payload),'expected_sha256':hashlib.sha256(payload).hexdigest(),'source_url':'https://download.microsoft.com/test.iso'}
        with tempfile.TemporaryDirectory() as directory:
            iso=Path(directory)/'server2016.iso'
            partial=iso.with_suffix('.iso.partial')
            partial.write_bytes(payload[:5])
            media.private_json(iso.with_suffix('.iso.partial.json'),{'url':source['source_url'],'sha256':source['expected_sha256'],'bytes':len(payload)})
            def transfer(command,**kwargs):
                self.assertEqual(command[command.index('--continue-at')+1],'-')
                with partial.open('ab') as stream:stream.write(payload[5:])
                return types.SimpleNamespace(returncode=0)
            with patch.object(media.subprocess,'run',side_effect=transfer):
                receipt=media.download(source,iso)
            self.assertEqual(receipt['sha256'],source['expected_sha256'])
            self.assertEqual(iso.read_bytes(),payload)
            self.assertFalse(partial.exists())
            with patch.object(media.subprocess,'run',side_effect=AssertionError('Verified cache must avoid download')):
                self.assertEqual(media.download(source,iso),receipt)

    def test_wrong_source_partial_and_corrupt_complete_files_are_not_reused(self):
        source={'profile_id':'server2016','expected_bytes':4,'expected_sha256':hashlib.sha256(b'good').hexdigest(),'source_url':'https://download.microsoft.com/test.iso'}
        with tempfile.TemporaryDirectory() as directory:
            iso=Path(directory)/'server2016.iso'
            partial=iso.with_suffix('.iso.partial')
            partial.write_bytes(b'old')
            with self.assertRaisesRegex(ValueError,'Unrecognized partial'):media.download(source,iso)
            partial.unlink()
            iso.write_bytes(b'bad!')
            with self.assertRaisesRegex(ValueError,'Existing ISO'):media.download(source,iso)

    def test_bad_complete_transfer_retries_without_publishing_corruption(self):
        source={'profile_id':'server2016','expected_bytes':4,'expected_sha256':hashlib.sha256(b'good').hexdigest(),'source_url':'https://download.microsoft.com/test.iso'}
        with tempfile.TemporaryDirectory() as directory:
            iso=Path(directory)/'server2016.iso'
            attempts=[]
            def transfer(command,**kwargs):
                attempts.append(1)
                iso.with_suffix('.iso.partial').write_bytes(b'bad!' if len(attempts)==1 else b'good')
                self.assertFalse(iso.exists())
                return types.SimpleNamespace(returncode=0)
            with patch.object(media.subprocess,'run',side_effect=transfer),patch.object(media.time,'sleep'):
                media.download(source,iso)
            self.assertEqual(len(attempts),2)
            self.assertEqual(iso.read_bytes(),b'good')

    def test_interruption_after_last_byte_does_not_require_eof_range_request(self):
        payload=b'complete ISO awaiting verification'
        source={'profile_id':'server2016','expected_bytes':len(payload),'expected_sha256':hashlib.sha256(payload).hexdigest(),'source_url':'https://download.microsoft.com/test.iso'}
        with tempfile.TemporaryDirectory() as directory:
            iso=Path(directory)/'server2016.iso'
            iso.with_suffix('.iso.partial').write_bytes(payload)
            media.private_json(iso.with_suffix('.iso.partial.json'),{'url':source['source_url'],'sha256':source['expected_sha256'],'bytes':len(payload)})
            with patch.object(media.subprocess,'run',side_effect=AssertionError('Do not request an empty range from EOF')):
                receipt=media.download(source,iso)
            self.assertEqual(receipt['sha256'],source['expected_sha256'])
            self.assertEqual(iso.read_bytes(),payload)

    def test_opaque_etag_is_version_lock_not_digest_and_receipt_detects_changed_cache(self):
        payload=b'original Microsoft bytes'
        source={'profile_id':'server2016','expected_bytes':len(payload),'source_url':'https://download.microsoft.com/test.iso','etag':'"0x'+'a'*64+'"'}
        with tempfile.TemporaryDirectory() as directory:
            iso=Path(directory)/'server2016.iso'
            def transfer(command,**kwargs):
                self.assertIn('If-Match: '+source['etag'],command)
                iso.with_suffix('.iso.partial').write_bytes(payload)
                return types.SimpleNamespace(returncode=0)
            with patch.object(media.subprocess,'run',side_effect=transfer):
                receipt=media.download(source,iso)
            self.assertEqual(receipt['sha256'],hashlib.sha256(payload).hexdigest())
            self.assertNotEqual(receipt['sha256'],'a'*64)
            iso.write_bytes(b'X'*len(payload))
            with self.assertRaisesRegex(ValueError,'Existing ISO'):
                media.download(source,iso)

    def test_conversion_snippet_keeps_key_separate_and_private(self):
        with tempfile.TemporaryDirectory() as directory:
            directory=Path(directory)
            evidence={'sha256':'a'*64,'selected_image':{'name':'Fixture Standard Evaluation Desktop'}}
            media.conversion_snippet('server2016',directory/'server2016.iso',evidence,directory)
            key=(directory/'server2016.conversion-key.txt').read_text().strip()
            snippet=(directory/'server2016.media-config.json').read_text()
            self.assertNotIn(key,snippet)
            config=json.loads(snippet)['media']['server2016']
            self.assertTrue(config['evaluation'])
            self.assertEqual(config['conversion']['target_edition'],'ServerStandard')
            self.assertTrue(config['conversion']['accept_eula'])
            self.assertEqual((directory/'server2016.conversion-key.txt').stat().st_mode & 0o777,0o600)
            self.assertEqual((directory/'server2016.media-config.json').stat().st_mode & 0o777,0o600)

    def test_unstable_bytes_between_hash_reads_are_never_accepted(self):
        with patch.object(media,'file_hashes',side_effect=[{'sha256':'a'*64,'sha1':'b'*40,'bytes':4},{'sha256':'c'*64,'sha1':'d'*40,'bytes':4}]):
            with self.assertRaisesRegex(ValueError,'changed across complete hash reads'):
                media.stable_file_hashes(Path('/fixture/unstable.iso'))

    def test_cli_defaults_to_all_three_profiles_without_conversion(self):
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(sys,'argv',['eval_media.py','--output',directory]),patch.object(media.shutil,'which',return_value='/fixture/tool'),patch.object(media,'resolve_source',return_value={}) as resolve,patch.object(media,'download',return_value={'sha256':'a'*64,'bytes':4}),patch.object(media,'file_hashes',return_value={'sha256':'a'*64,'bytes':4}),patch.object(media,'inspect_iso',return_value={'selected_image':{'name':'Fixture'}}),patch.object(media,'conversion_snippet') as conversion,contextlib.redirect_stdout(io.StringIO()):
                media.main()
            self.assertEqual({call.args[0] for call in resolve.call_args_list},set(media.SOURCES))
            conversion.assert_not_called()


if __name__=='__main__':unittest.main()
