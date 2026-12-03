import base64
import copy
import hashlib
import importlib.util
from pathlib import Path
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
import zipfile

TOOLS = Path(__file__).resolve().parents[1] / "tools"
sys.path.insert(0, str(TOOLS))
import uup_apps as apps


class InboxCompositionTests(unittest.TestCase):
    def fixture(self):
        ns = apps.NS["i"]
        def sub(parent, tag, **attrs):
            return ET.SubElement(parent, "{" + ns + "}" + tag, attrs)
        root = ET.Element("{" + ns + "}CompDB", BuildArch="amd64", BuildID="same")
        features, packages = sub(root, "Features"), sub(root, "Packages")
        framework = sub(features, "Feature", FeatureID="Microsoft.Framework_publisher", Type="MSIXFramework")
        app = sub(features, "Feature", FeatureID="Microsoft.Example_publisher", Type="MSIXBundle")
        sub(sub(app, "Dependencies"), "Feature", FeatureID="Microsoft.Framework_publisher")
        license_text = '<License>  signed &amp; unchanged\n</License>'
        sub(sub(app, "CustomInformation"), "CustomInfo", Key="licensedata").text = license_text
        api = {}
        def package(feature, name, kind, version):
            reference = feature.find("i:Packages", apps.NS)
            if reference is None:
                reference = sub(feature, "Packages")
            sub(reference, "Package", ID=name, PackageType=kind)
            package = sub(packages, "Package", ID=name, Version=version)
            payload = name.encode()
            digest = hashlib.sha256(payload).digest()
            sub(sub(package, "Payload"), "PayloadItem", Path="UUP\\Apps\\" + name,
                PayloadHash=base64.b64encode(digest).decode(), PayloadSize=str(len(payload)))
            api[name] = {"sha256": digest.hex(), "size": len(payload)}
        package(framework, "framework.appx", "MSIXFrameworkPackage", "2.0.0.0")
        package(app, "example.msixbundle", "MSIXBundlePackage", "1.0.0.0")
        package(app, "example.msix", "MSIXMainPackage", "3.0.0.0")
        package(app, "example.en-us.msix", "MSIXResourcePackage", "3.0.0.0")
        edition = ET.Element("{" + ns + "}CompDB", BuildArch="amd64", BuildID="same")
        sub(sub(edition, "Features"), "Feature", FeatureID="Microsoft.Example_publisher", Group="PreinstalledApps")
        return root, edition, api, license_text

    def test_dependencies_first_signed_license_and_sparse_sidecars_preserved(self):
        root, edition, api, license_text = self.fixture()
        result, payloads, licenses = apps.composition(ET.tostring(root), ET.tostring(edition), api)
        self.assertEqual([a["name"] for a in result], ["Microsoft.Framework", "Microsoft.Example"])
        self.assertTrue(result[0]["skip_license"])
        self.assertTrue(result[0]["framework"])
        self.assertEqual(result[1]["package"]["path"], "apps/example.msixbundle")
        self.assertEqual(result[1]["package_family_name"], "Microsoft.Example_publisher")
        self.assertEqual(result[1]["version"], "3.0.0.0")
        self.assertEqual(result[1]["main_version"], "3.0.0.0")
        self.assertEqual(result[1]["provisioned_version"], "1.0.0.0")
        self.assertEqual(result[1]["bundle_version"], "1.0.0.0")
        self.assertEqual(result[1]["dependencies"][0]["path"], "apps/framework.appx")
        self.assertEqual(len(payloads), 4)
        self.assertEqual(licenses["Microsoft.Example_publisher.xml"], license_text.encode())

    def test_signed_bundle_and_main_versions_are_independent_and_both_verified(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary)
            (output/'apps').mkdir()
            def payload(name, member, content):
                path=output/'apps'/name
                with zipfile.ZipFile(path,'w') as archive:
                    archive.writestr(member,content)
                return {'path':'apps/'+name,'bytes':path.stat().st_size,'sha256':hashlib.sha256(path.read_bytes()).hexdigest()}
            main=payload('main.msix','AppxManifest.xml','<Package><Identity Name="Microsoft.WindowsStore" Version="22604.1400.0.0" ProcessorArchitecture="x64"/></Package>')
            bundle=payload('store.msixbundle','AppxMetadata/AppxBundleManifest.xml','<Bundle><Identity Name="Microsoft.WindowsStore" Version="2026.1113.647.0"/><Packages><Package Type="application" Version="22604.1400.0.0" Architecture="x64" FileName="main.msix"/></Packages></Bundle>')
            original={'name':'Microsoft.WindowsStore','package_kind':'bundle','package':bundle,'main_package':main,'main_version':'22604.1400.0.0','provisioned_version':'2026.1113.647.0','bundle_version':'2026.1113.647.0'}
            app=copy.deepcopy(original)
            apps.verify_package_versions(output,[app])
            self.assertEqual(app['version'],'22604.1400.0.0')
            self.assertEqual(app['main_architecture'],'x64')
            self.assertEqual(app['provisioned_version'],'2026.1113.647.0')
            for field in ('main_version','provisioned_version','bundle_version','name'):
                invalid=copy.deepcopy(original)
                invalid[field]='1.0.0.0'
                with self.subTest(field=field),self.assertRaises(apps.media.MediaError):
                    apps.verify_package_versions(output,[invalid])
            (output/main['path']).write_bytes(b'changed signed package')
            with self.assertRaisesRegex(apps.media.MediaError,'Unverified'):
                apps.verify_package_versions(output,[copy.deepcopy(original)])

    def test_complete_bundle_uses_its_embedded_x64_application_version(self):
        with tempfile.TemporaryDirectory() as temporary:
            output=Path(temporary)
            path=output/'clipchamp.msixbundle'
            with zipfile.ZipFile(path,'w') as archive:
                archive.writestr('AppxMetadata/AppxBundleManifest.xml','<Bundle><Identity Name="Clipchamp.Clipchamp" Version="4.5.10920.0"/><Packages><Package Type="application" Version="4.5.10921.0" Architecture="arm64" FileName="arm.msix"/><Package Type="application" Version="4.5.10922.0" Architecture="x64" FileName="x64.msix"/></Packages></Bundle>')
                archive.writestr('arm.msix',b'embedded arm package')
                archive.writestr('x64.msix',b'embedded x64 package')
            app={'name':'Clipchamp.Clipchamp','package_kind':'bundle','provisioned_version':'4.5.10920.0','bundle_version':'4.5.10920.0','main_version':None,'package':{'path':path.name,'bytes':path.stat().st_size,'sha256':hashlib.sha256(path.read_bytes()).hexdigest()}}
            apps.verify_package_versions(output,[app])
            self.assertEqual(app['main_version'],'4.5.10922.0')
            self.assertEqual(app['main_architecture'],'x64')

    def test_missing_or_mismatched_sidecar_fails(self):
        for change in ("missing", "hash", "size"):
            root, edition, api, _ = self.fixture()
            if change == "missing":
                del api["example.en-us.msix"]
            else:
                api["example.en-us.msix"]["sha256" if change == "hash" else "size"] = "a" * 64 if change == "hash" else 99
            with self.subTest(change=change), self.assertRaises(apps.media.MediaError):
                apps.composition(ET.tostring(root), ET.tostring(edition), api)

    def test_missing_dependency_and_license_fail(self):
        root, edition, api, _ = self.fixture()
        root.find("i:Features", apps.NS).remove(root.find("i:Features/i:Feature", apps.NS))
        with self.assertRaises(apps.media.MediaError):
            apps.composition(ET.tostring(root), ET.tostring(edition), api)

    def test_transitive_framework_dependencies_are_included(self):
        root, edition, api, _ = self.fixture()
        ns = "{" + apps.NS["i"] + "}"
        features = root.find("i:Features", apps.NS)
        original = features[0]
        second = ET.fromstring(ET.tostring(original))
        second.set("FeatureID", "Microsoft.SecondFramework_publisher")
        # Reusing the same payload is sufficient to test dependency closure;
        # the two feature names are separate DAG nodes.
        ET.SubElement(ET.SubElement(second, ns + "Dependencies"), ns + "Feature",
                      FeatureID="Microsoft.Framework_publisher")
        features.append(second)
        app_dependency = features[1].find("i:Dependencies/i:Feature", apps.NS)
        app_dependency.set("FeatureID", "Microsoft.SecondFramework_publisher")
        result, _, _ = apps.composition(ET.tostring(root), ET.tostring(edition), api)
        self.assertEqual(len(result[-1]["dependencies"]), 2)
        root, edition, api, _ = self.fixture()
        app = root.findall("i:Features/i:Feature", apps.NS)[1]
        app.remove(app.find("i:CustomInformation", apps.NS))
        with self.assertRaises(apps.media.MediaError):
            apps.composition(ET.tostring(root), ET.tostring(edition), api)

    def test_build_mismatch_fails(self):
        root, edition, api, _ = self.fixture()
        edition.set("BuildID", "other")
        with self.assertRaises(apps.media.MediaError):
            apps.composition(ET.tostring(root), ET.tostring(edition), api)

    def test_server_full_media_uses_preinstalled_app_features_and_filters_unrelated_fods(self):
        root, edition, api, _ = self.fixture()
        root.set("Product", "Server")
        edition.set("Product", "Server")
        for feature in root.findall("i:Features/i:Feature", apps.NS):
            feature.set("Group", "PreinstalledApps")
        feature = edition.find("i:Features/i:Feature", apps.NS)
        feature.attrib = {"FeatureID": "ServerStandard_en-us", "Type": "DesktopMediaFull", "Family": "Server"}
        api["unrelated.cab"] = {"size": 1, "sha256": "a" * 64}
        api["UNRELATED.cab"] = {"size": 1, "sha256": "b" * 64}
        result, files, _ = apps.composition(ET.tostring(root), ET.tostring(edition), api, "server2025")
        self.assertEqual([x["name"] for x in result], ["Microsoft.Framework", "Microsoft.Example"])
        self.assertEqual(len(files), 4)
        feature.set("FeatureID", "ServerStandardCore_en-us")
        with self.assertRaises(apps.media.MediaError):
            apps.composition(ET.tostring(root), ET.tostring(edition), api, "server2025")

    def test_sparse_bundle_nested_stub_alias_and_missing_payload(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            bundle = directory / "example.msixbundle"
            with zipfile.ZipFile(bundle, "w") as archive:
                archive.writestr("AppxMetadata/AppxBundleManifest.xml", '<Bundle><Packages><Package FileName="AppxMetadata\\Stub\\example.msix" /></Packages></Bundle>')
            payload = directory / "example.msix"
            payload.write_bytes(b"signed-package-placeholder")
            entries = [{"name": path.name, "size": path.stat().st_size, "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
                       for path in (bundle, payload)]
            aliases = apps.bundle_sidecars(directory, entries)
            self.assertEqual(aliases[0]["name"], "AppxMetadata/Stub/example.msix")
            self.assertEqual((directory / aliases[0]["name"]).read_bytes(), payload.read_bytes())
            with self.assertRaises(apps.media.MediaError):
                apps.bundle_sidecars(directory, entries[:1])


if __name__ == "__main__":
    unittest.main()
