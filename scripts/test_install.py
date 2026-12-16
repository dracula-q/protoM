"""Check release archives and compatibility with existing installations."""
import hashlib
import io
import json
from pathlib import Path
import tarfile
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import install


class ReleaseArchiveTest(unittest.TestCase):
    def test_short_and_versioned_server_archives(self):
        payload = b"test server"
        for folder, suffix, mode in [
            ("protom-server-linux-amd64", ".tar.gz", "w:gz"),
            ("protom-server-linux-amd64", ".tar", "w"),
            ("protom-server-v0.5-linux-amd64", ".tar.gz", "w:gz"),
        ]:
            with self.subTest(suffix=suffix), TemporaryDirectory() as directory:
                root = Path(directory)
                stage = root / "stage"
                stage.mkdir()
                archive = root / (folder + suffix)
                with tarfile.open(archive, mode) as tar:
                    member = tarfile.TarInfo(folder + "/protom-server")
                    member.size = len(payload)
                    tar.addfile(member, io.BytesIO(payload))
                digest = hashlib.sha256(archive.read_bytes()).hexdigest()
                (root / "SHA256SUMS").write_text(f"{digest}  {archive.name}\n")
                with patch.object(install, "__file__", str(root / "install.py")), \
                     patch("builtins.input", return_value=""), \
                     patch.object(install.subprocess, "run") as check:
                    downloaded, actual = install.fetch_release(stage, "amd64")
                self.assertEqual((downloaded.name, actual), (archive.name, digest))
                self.assertEqual((stage / install.PROGRAM).read_bytes(), payload)
                check.assert_called_once_with([stage / install.PROGRAM, "-version"], check=True)
                self.assertFalse(install.archive_matches(archive.name, "arm64"))


class ShieldUpgradeTest(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.cfg = root / "server.json"
        self.stage = root / "stage"
        self.stage.mkdir()
        (root / install.PROGRAM).touch()
        self.config = {"listen": "127.0.0.1:443", "epoch": "test"}
        self.with_shield = "protom://example.org:443?epoch=test"
        self.without_shield = self.with_shield + "&shield=off"

    def test_preserve_legacy_links_once(self):
        target = self.stage.parent / "settings.json"
        install.write_json(target, self.config)
        target.chmod(0o640)
        self.cfg.symlink_to(target)
        with patch.object(install.subprocess, "check_output",
                          side_effect=[self.without_shield, self.with_shield]) as links:
            updated = install.upgrade_config(self.cfg, self.stage)
            self.assertEqual([call.args[0][0] for call in links.call_args_list],
                             [self.stage / install.PROGRAM, self.cfg.parent / install.PROGRAM])
        self.assertEqual(updated, {**self.config, "opening_shield": True})
        install.save_upgrade_config(self.cfg, updated)
        self.assertTrue(self.cfg.is_symlink())
        self.assertEqual(json.loads(target.read_text()), updated)
        self.assertEqual(target.stat().st_mode & 0o777, 0o640)
        with patch.object(install.subprocess, "check_output", return_value=self.with_shield) as links:
            self.assertIsNone(install.upgrade_config(self.cfg, self.stage))
            links.assert_called_once()

    def test_keep_matching_defaults_and_explicit_choices(self):
        for setting, outputs in [(None, [self.without_shield, self.without_shield]),
                                 (None, [""]), (False, [self.without_shield]), (True, [self.with_shield])]:
            with self.subTest(setting=setting, outputs=outputs):
                cfg = self.config.copy()
                if setting is not None:
                    cfg["opening_shield"] = setting
                install.write_json(self.cfg, cfg)
                with patch.object(install.subprocess, "check_output", side_effect=outputs):
                    self.assertIsNone(install.upgrade_config(self.cfg, self.stage))


class ConfigureIPv6Test(unittest.TestCase):
    def test_ipv6_public_host_binds_ipv6(self):
        with TemporaryDirectory() as directory:
            stage = Path(directory)

            def fake_init(cmd, **kwargs):
                cfg_path = Path(cmd[2])
                install.write_json(cfg_path, {"listen": "0.0.0.0:443", "udp_listen": "0.0.0.0:8443", "epoch": "2026-12"})
                install.write_json(stage / "users.json", [{"name": "default", "id": "0011223344556677", "psk": "11" * 32}])

            with patch.object(install.subprocess, "run", side_effect=fake_init), \
                 patch.object(install.subprocess, "check_output", return_value="protom://0011223344556677:" + "11" * 32 + "@[2001:db8::1]:443?epoch=2026-12&secret=" + "22" * 32 + "&shield=off\n"), \
                 patch("builtins.input", side_effect=["443", "8443", "2001:db8::1", "default", ""]), \
                 patch.object(install.getpass, "getpass", return_value=""):
                install.configure(stage)

            cfg = json.loads((stage / "server.json").read_text())
            self.assertEqual(cfg["listen"], "[::]:443")
            self.assertEqual(cfg["udp_listen"], "[::]:8443")


if __name__ == "__main__":
    unittest.main()
