import importlib.util
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest


SCRIPT = Path(__file__).with_name("verify-runtime-no-sharp.py")
SPEC = importlib.util.spec_from_file_location("verify_runtime_no_sharp", SCRIPT)
assert SPEC and SPEC.loader
VERIFY = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(VERIFY)


def docker_archive(path: Path, layer_path: str) -> None:
    layer = io.BytesIO()
    with tarfile.open(fileobj=layer, mode="w") as tar:
        member = tarfile.TarInfo(layer_path)
        member.size = 1
        tar.addfile(member, io.BytesIO(b"x"))
    with tarfile.open(path, mode="w") as archive:
        manifest = [{"Config": "config.json", "RepoTags": ["dashboard:test"], "Layers": ["layer.tar"]}]
        for name, payload in (("manifest.json", json.dumps(manifest).encode()), ("layer.tar", layer.getvalue())):
            member = tarfile.TarInfo(name)
            member.size = len(payload)
            archive.addfile(member, io.BytesIO(payload))


class RuntimeSharpVerificationTests(unittest.TestCase):
    def test_standalone_output_rejects_sharp_and_accepts_other_packages(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "node_modules/next").mkdir(parents=True)
            (root / "node_modules/next/server.js").write_text("ok")
            VERIFY.verify_standalone(root)
            (root / "node_modules/sharp").mkdir()
            with self.assertRaisesRegex(ValueError, "Sharp runtime files"):
                VERIFY.verify_standalone(root)

    def test_docker_layer_scan_rejects_and_accepts_runtime_files(self):
        with tempfile.TemporaryDirectory() as temp:
            archive = Path(temp) / "image.tar"
            docker_archive(archive, "app/node_modules/@img/sharp-libvips-linux-x64/lib/libvips.so")
            with self.assertRaisesRegex(ValueError, "image layer"):
                VERIFY.verify_docker_archive(archive)
            docker_archive(archive, "app/node_modules/next/server.js")
            VERIFY.verify_docker_archive(archive)

    def test_sbom_rejects_sharp_and_accepts_unrelated_component(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "dashboard.cdx.json"
            path.write_text(json.dumps({"bomFormat": "CycloneDX", "components": [
                {"name": "next", "purl": "pkg:npm/next@16.4.6"},
            ]}))
            VERIFY.verify_sbom(path)
            path.write_text(json.dumps({"bomFormat": "CycloneDX", "components": [
                {"name": "sharp", "purl": "pkg:npm/sharp@0.35.5"},
            ]}))
            with self.assertRaisesRegex(ValueError, "SBOM contains"):
                VERIFY.verify_sbom(path)

    def test_sbom_rejects_scoped_and_percent_encoded_sharp_packages(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "dashboard.cdx.json"
            for component in (
                {"name": "@img/sharp-libvips-linux-x64"},
                {"name": "sharp-libvips-linux-x64", "group": "@img"},
                {"name": "sharp-linux-x64", "purl": "pkg:npm/%40img/sharp-linux-x64@1.0.0"},
                {"name": "libvips", "purl": "pkg:npm/%40img%2Fsharp-libvips-linux-x64@1.0.0"},
                {"name": "sharp", "purl": None},
            ):
                path.write_text(json.dumps({"bomFormat": "CycloneDX", "components": [component]}))
                with self.subTest(component=component), self.assertRaisesRegex(ValueError, "SBOM contains"):
                    VERIFY.verify_sbom(path)

    def test_sbom_checks_component_group_and_nested_components(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "dashboard.cdx.json"
            path.write_text(json.dumps({"bomFormat": "CycloneDX", "components": [
                {"name": "next", "group": "vercel", "purl": "pkg:npm/next@16.4.6",
                 "components": [{"name": "sharp-libvips-linux-x64", "group": "@img"}]},
            ]}))
            with self.assertRaisesRegex(ValueError, "SBOM contains"):
                VERIFY.verify_sbom(path)

    def test_sbom_checks_nested_metadata_component_tree(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "dashboard.cdx.json"
            path.write_text(json.dumps({"bomFormat": "CycloneDX", "components": [
                {"name": "next", "purl": "pkg:npm/next@16.4.6"},
            ], "metadata": {"component": {"name": "dashboard", "components": [
                {"name": "sharp-libvips-linux-x64", "group": "@img"},
            ]}}}))
            with self.assertRaisesRegex(ValueError, "SBOM contains"):
                VERIFY.verify_sbom(path)

    def test_sbom_rejects_malformed_metadata_component_tree(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "dashboard.cdx.json"
            path.write_text(json.dumps({"bomFormat": "CycloneDX", "components": [],
                                       "metadata": {"component": {"name": "dashboard",
                                                                     "components": None}}}))
            with self.assertRaisesRegex(ValueError, "nested components"):
                VERIFY.verify_sbom(path)

    def test_sbom_allows_unrelated_grouped_and_nested_packages(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "dashboard.cdx.json"
            path.write_text(json.dumps({"bomFormat": "CycloneDX", "components": [
                {"name": "metadata", "group": "@img", "purl": None,
                 "components": [{"name": "sharpie", "group": "example", "purl": "pkg:npm/sharpie@1.0.0"}]},
                {"name": "unrelated", "group": "example", "purl": "pkg:npm/%40example%2Fsharp-tools@1.0.0"},
            ]}))
            VERIFY.verify_sbom(path)

    def test_sbom_rejects_malformed_nested_component_collections(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "dashboard.cdx.json"
            path.write_text(json.dumps({"bomFormat": "CycloneDX", "components": [
                {"name": "next", "components": {"name": "sharp"}},
            ]}))
            with self.assertRaisesRegex(ValueError, "nested components"):
                VERIFY.verify_sbom(path)


if __name__ == "__main__":
    unittest.main()
