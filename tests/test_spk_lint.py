from __future__ import annotations

import io
import json
import tarfile
import tempfile
import unittest
from pathlib import Path

from spk_lint.cli import (
    build_sample_png,
    lint_feed_file,
    lint_package_directory,
    lint_spk_archive,
    run_cli,
)


def _add_tar_bytes(tf: tarfile.TarFile, name: str, data: bytes, mode: int = 0o644) -> None:
    ti = tarfile.TarInfo(name=name)
    ti.size = len(data)
    ti.mode = mode
    tf.addfile(ti, io.BytesIO(data))


def create_test_spk(
    dest: Path,
    *,
    info_text: str | None = None,
    privilege_obj: dict | None = None,
    script_mode: int = 0o755,
    script_body: str = "#!/bin/sh\nexit 0\n",
    icon72_dims: tuple[int, int] = (72, 72),
    icon256_dims: tuple[int, int] | None = (256, 256),
    wizard_json: str | None = None,
) -> Path:
    if info_text is None:
        info_text = (
            'package="demoapp"\n'
            'version="1.2.0-1"\n'
            'arch="x86_64"\n'
            'description="Demo Synology DSM 7 package"\n'
            'os_min_ver="7.2-64570"\n'
            'silent_upgrade="yes"\n'
            'maintainer="Liquid Monks"\n'
            'maintainer_url="https://liquidmonks.com"\n'
        )
    if privilege_obj is None:
        privilege_obj = {"defaults": {"run-as": "package"}}

    pkg_buf = io.BytesIO()
    with tarfile.open(fileobj=pkg_buf, mode="w:gz") as inner:
        _add_tar_bytes(inner, "bin/demo", b"#!/bin/sh\necho ok\n", mode=0o755)

    with tarfile.open(dest, mode="w") as outer:
        _add_tar_bytes(outer, "INFO", info_text.encode("utf-8"))
        _add_tar_bytes(outer, "package.tgz", pkg_buf.getvalue())
        _add_tar_bytes(outer, "PACKAGE_ICON.PNG", build_sample_png(*icon72_dims))
        if icon256_dims is not None:
            _add_tar_bytes(outer, "PACKAGE_ICON_256.PNG", build_sample_png(*icon256_dims))
        _add_tar_bytes(outer, "conf/privilege", json.dumps(privilege_obj).encode("utf-8"))
        _add_tar_bytes(outer, "conf/resource", json.dumps({"port-config": {}}).encode("utf-8"))
        _add_tar_bytes(outer, "scripts/start-stop-status", script_body.encode("utf-8"), mode=script_mode)
        _add_tar_bytes(outer, "scripts/postupgrade", script_body.encode("utf-8"), mode=script_mode)
        if wizard_json is not None:
            _add_tar_bytes(outer, "WIZARD_UIFILES/install_uifile", wizard_json.encode("utf-8"))
    return dest


class SpkLintTests(unittest.TestCase):
    def test_valid_dsm7_spk_passes_with_zero_findings(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            spk = create_test_spk(
                Path(td) / "demo-1.2.0-1.spk",
                wizard_json=json.dumps([{"step_title": "Setup", "items": [{"desc": "Welcome"}]}]),
            )
            findings = lint_spk_archive(spk)
            self.assertEqual(findings, [])

            buf = io.StringIO()
            rc = run_cli(["--format", "json", "--strict", str(spk)], out=buf)
            self.assertEqual(rc, 0)
            parsed = json.loads(buf.getvalue())
            self.assertTrue(parsed["ok"])
            self.assertEqual(parsed["error_count"], 0)

    def test_root_privilege_in_dsm7_triggers_spk022_and_spk024(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            spk = create_test_spk(
                Path(td) / "bad-root.spk",
                privilege_obj={
                    "defaults": {"run-as": "root"},
                    "ctrl-script": [{"action": "postinst", "run-as": "root"}],
                },
            )
            codes = {f.code for f in lint_spk_archive(spk)}
            self.assertIn("SPK022", codes)
            self.assertIn("SPK024", codes)

    def test_non_executable_or_sudo_lifecycle_script_detected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            spk = create_test_spk(
                Path(td) / "bad-script.spk",
                script_mode=0o644,
                script_body="echo missing shebang\nsudo chown root /tmp/x\nread -p 'Confirm? ' yn\n",
            )
            codes = {f.code for f in lint_spk_archive(spk)}
            self.assertIn("SPK030", codes)
            self.assertIn("SPK031", codes)
            self.assertIn("SPK032", codes)
            self.assertIn("SPK033", codes)

    def test_private_lan_url_and_bad_icon_dimensions_flagged(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            info = (
                'package="demoapp"\n'
                'version="1.2.0"\n'
                'arch="x86_64"\n'
                'description="Demo"\n'
                'os_min_ver="6.2-23739"\n'
                'maintainer_url="http://192.168.1.50:8080"\n'
            )
            spk = create_test_spk(Path(td) / "warn.spk", info_text=info, icon72_dims=(64, 64), icon256_dims=None)
            codes = {f.code for f in lint_spk_archive(spk)}
            self.assertIn("SPK015", codes)
            self.assertIn("SPK011", codes)
            self.assertIn("SPK013", codes)
            self.assertIn("SPK004", codes)
            self.assertIn("SPK005", codes)

    def test_feed_validator_enforces_https_and_md5_format(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            feed = Path(td) / "packages-dsm7.json"
            feed.write_text(
                json.dumps(
                    {
                        "packages": [
                            {
                                "package": "demoapp",
                                "version": "1.2.0-1",
                                "dname": "Demo App",
                                "desc": "Valid HTTPS entry",
                                "link": "https://packages.example.com/demo-1.2.0-1.spk",
                                "md5": "d41d8cd98f00b204e9800998ecf8427e",
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            self.assertEqual(lint_feed_file(feed), [])

            bad_feed = Path(td) / "bad-feed.json"
            bad_feed.write_text(
                json.dumps(
                    {
                        "packages": [
                            {
                                "package": "demoapp",
                                "version": "1.2.0-1",
                                "dname": "Demo App",
                                "desc": "HTTP LAN link",
                                "link": "http://10.0.0.5/demo.spk",
                                "md5": "not-an-md5",
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            bad_codes = {f.code for f in lint_feed_file(bad_feed)}
            self.assertIn("FEED004", bad_codes)
            self.assertIn("FEED005", bad_codes)
            self.assertIn("FEED006", bad_codes)

    def test_unpacked_directory_mode(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "INFO.sh").write_text("#!/bin/sh\n", encoding="utf-8")
            (root / "PACKAGE_ICON.PNG").write_bytes(build_sample_png(72, 72))
            (root / "PACKAGE_ICON_256.PNG").write_bytes(build_sample_png(256, 256))
            (root / "conf").mkdir()
            (root / "conf" / "privilege").write_text('{"defaults":{"run-as":"package"}}', encoding="utf-8")
            (root / "scripts").mkdir()
            sss = root / "scripts" / "start-stop-status"
            sss.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            sss.chmod(0o755)
            self.assertEqual(lint_package_directory(root), [])


if __name__ == "__main__":
    unittest.main()
