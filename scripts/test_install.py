"""Check release archives and compatibility with existing installations."""
import hashlib
import io
import json
from pathlib import Path
import subprocess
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
            self.assertTrue((stage / "clients" / "default.json").is_file())


class PortSpecAndClientFilenamesTest(unittest.TestCase):
    def test_parse_port_spec_valid_and_invalid(self):
        self.assertEqual(install.parse_port_spec("443"), "443")
        self.assertEqual(install.parse_port_spec("20000-20100"), "20000-20100")
        self.assertEqual(install.parse_port_spec("20000-21023"), "20000-21023")  # exactly 1024 ports
        self.assertEqual(install.parse_port_spec("443-443"), "443")
        self.assertEqual(install.parse_port_spec("0", minimum=0), "0")

        for bad, minimum in [
            ("0", 1),
            ("0-100", 0),
            ("0-100", 1),
            ("20100-20000", 1),
            ("20000-21024", 1),  # 1025 ports (> 1024 limit)
            ("65536", 1),
            ("65500-65536", 1),
            ("1-2-3", 1),
            ("-443", 1),
            ("abc", 1),
            ("", 1),
        ]:
            with self.subTest(bad=bad, minimum=minimum):
                with self.assertRaises(ValueError):
                    install.parse_port_spec(bad, minimum=minimum)

    def test_port_prompt_retries_until_valid_range(self):
        with patch("builtins.input", side_effect=["20100-20000", "20000-21024", "20000-20100"]), \
             patch("builtins.print"):
            self.assertEqual(install.port("TCP", "443"), "20000-20100")

    def test_client_config_filename_slug_fallback_and_dedup(self):
        used = set()
        self.assertEqual(install.client_config_filename("anna", 1, used), "anna.json")
        self.assertEqual(install.client_config_filename("../Bob / Admin!", 2, used), "Bob-Admin.json")
        self.assertEqual(install.client_config_filename("///!!!", 3, used), "client-3.json")
        self.assertEqual(install.client_config_filename("anna!", 4, used), "anna-2.json")
        self.assertEqual(install.client_config_filename("Anna?", 5, used), "Anna-3.json")

    def test_configure_port_ranges_disable_udp_and_named_clients(self):
        with TemporaryDirectory() as directory:
            stage = Path(directory)

            def fake_init(cmd, **kwargs):
                cfg_path = Path(cmd[2])
                install.write_json(cfg_path, {"listen": "0.0.0.0:443", "udp_listen": "0.0.0.0:8443", "epoch": "2026-12"})
                install.write_json(stage / "users.json", [{"name": "default", "id": "0011223344556677", "psk": "11" * 32}])

            fake_links = "\n".join([
                "protom://u1@example.org:20000?ports=20000-20100",
                "protom://u2@example.org:20000?ports=20000-20100",
                "protom://u3@example.org:20000?ports=20000-20100",
                "protom://u4@example.org:20000?ports=20000-20100",
            ]) + "\n"

            with patch.object(install.subprocess, "run", side_effect=fake_init), \
                 patch.object(install.subprocess, "check_output", return_value=fake_links), \
                 patch("builtins.input", side_effect=[
                     "20000-20100",  # TCP range
                     "0",            # UDP disabled
                     "example.org",  # host
                     "anna",         # user 1 -> anna.json
                     "../Bob / 1",   # user 2 -> Bob-1.json
                     "!!!",          # user 3 -> client-3.json
                     "anna!",        # user 4 -> anna-2.json
                     "",             # done
                 ]), \
                 patch.object(install.getpass, "getpass", return_value=""), \
                 patch("builtins.print"):
                install.configure(stage)

            cfg = json.loads((stage / "server.json").read_text())
            self.assertEqual(cfg["listen"], "0.0.0.0:20000-20100")
            self.assertNotIn("udp_listen", cfg)
            files = sorted(p.name for p in (stage / "clients").iterdir())
            self.assertEqual(files, ["Bob-1.json", "anna-2.json", "anna.json", "client-3.json"])


class ConfigureServiceTest(unittest.TestCase):
    def _completed(self, stdout="", returncode=0):
        return subprocess.CompletedProcess(args=[], returncode=returncode, stdout=stdout, stderr="")

    def test_prompts_use_english_yN_and_accept_en_and_ru_answers(self):
        for answer in ("y", "yes", "д", "да"):
            with self.subTest(answer=answer), TemporaryDirectory() as directory:
                dest = Path(directory)
                unit_bytes = b"[Unit]\nDescription=protoM\n"
                asked = []

                def fake_input(prompt_text):
                    asked.append(prompt_text)
                    return answer

                calls = []

                def fake_run(cmd, **kwargs):
                    calls.append((cmd, kwargs))
                    if cmd[:2] == ["systemctl", "show"]:
                        return self._completed(stdout="not-found\n", returncode=0)
                    return self._completed(returncode=0)

                with patch.object(install.Path, "is_dir", return_value=True), \
                     patch.object(install.shutil, "which", side_effect=lambda name: f"/usr/bin/{name}"), \
                     patch.object(install.os, "geteuid", return_value=1000), \
                     patch.object(install.subprocess, "run", side_effect=fake_run), \
                     patch.object(install.subprocess, "check_output", return_value=unit_bytes), \
                     patch("builtins.input", side_effect=fake_input), \
                     patch("builtins.print"):
                    install.configure_service(dest)

                self.assertEqual(len(asked), 1)
                self.assertIn("[y/N]", asked[0])
                self.assertNotIn("[д/Н]", asked[0])
                cmds = [c[0] for c in calls]
                self.assertIn(["sudo", "tee", "/etc/systemd/system/protom-server.service"], cmds)
                self.assertIn(["sudo", "chmod", "644", "/etc/systemd/system/protom-server.service"], cmds)
                self.assertIn(["sudo", "systemctl", "daemon-reload"], cmds)
                self.assertIn(["sudo", "systemctl", "enable", "--now", "protom-server.service"], cmds)
                self.assertIn(["systemctl", "is-active", "--quiet", "protom-server.service"], cmds)
                tee_kwargs = [kw for cmd, kw in calls if cmd[:2] == ["sudo", "tee"]][0]
                self.assertEqual(tee_kwargs["input"], unit_bytes)

    def test_non_root_with_sudo_restart_existing_service(self):
        with TemporaryDirectory() as directory:
            dest = Path(directory)
            binary = dest / install.PROGRAM
            cfg = dest / "server.json"
            calls = []

            def fake_run(cmd, **kwargs):
                calls.append(cmd)
                if cmd[:2] == ["systemctl", "show"]:
                    key = cmd[3]
                    if key == "LoadState":
                        return self._completed(stdout="loaded\n")
                    if key == "ExecStart":
                        return self._completed(stdout=f"{{ path={binary} ; argv[]={binary} -config {cfg} ; }}\n")
                return self._completed()

            asked = []
            with patch.object(install.Path, "is_dir", return_value=True), \
                 patch.object(install.shutil, "which", side_effect=lambda name: f"/usr/bin/{name}"), \
                 patch.object(install.os, "geteuid", return_value=1000), \
                 patch.object(install.subprocess, "run", side_effect=fake_run), \
                 patch("builtins.input", side_effect=lambda p: (asked.append(p), "y")[1]), \
                 patch("builtins.print"):
                install.configure_service(dest)

            self.assertEqual(len(asked), 1)
            self.assertIn("[y/N]", asked[0])
            self.assertIn(["sudo", "systemctl", "restart", "protom-server.service"], calls)
            self.assertIn(["systemctl", "is-active", "--quiet", "protom-server.service"], calls)

    def test_non_root_decline_sudo_prints_copy_paste_commands(self):
        with TemporaryDirectory() as directory:
            dest = Path(directory)
            printed = []

            def fake_run(cmd, **kwargs):
                if cmd[:2] == ["systemctl", "show"]:
                    return self._completed(stdout="not-found\n")
                raise AssertionError(f"unexpected command: {cmd}")

            with patch.object(install.Path, "is_dir", return_value=True), \
                 patch.object(install.shutil, "which", side_effect=lambda name: f"/usr/bin/{name}"), \
                 patch.object(install.os, "geteuid", return_value=1000), \
                 patch.object(install.subprocess, "run", side_effect=fake_run), \
                 patch("builtins.input", return_value="n"), \
                 patch("builtins.print", side_effect=lambda *a: printed.append(" ".join(map(str, a)))):
                install.configure_service(dest)

            output = "\n".join(printed)
            self.assertIn("sudo tee /etc/systemd/system/protom-server.service", output)
            self.assertIn("sudo systemctl daemon-reload", output)
            self.assertIn("sudo systemctl enable --now protom-server.service", output)

    def test_non_root_without_sudo_prints_exact_root_commands(self):
        with TemporaryDirectory() as directory:
            dest = Path(directory)
            printed = []

            def fake_run(cmd, **kwargs):
                if cmd[:2] == ["systemctl", "show"]:
                    return self._completed(stdout="not-found\n")
                raise AssertionError(f"unexpected command: {cmd}")

            def fake_which(name):
                return "/usr/bin/systemctl" if name == "systemctl" else None

            with patch.object(install.Path, "is_dir", return_value=True), \
                 patch.object(install.shutil, "which", side_effect=fake_which), \
                 patch.object(install.os, "geteuid", return_value=1000), \
                 patch.object(install.subprocess, "run", side_effect=fake_run), \
                 patch("builtins.input", side_effect=AssertionError("should not prompt without sudo")), \
                 patch("builtins.print", side_effect=lambda *a: printed.append(" ".join(map(str, a)))):
                install.configure_service(dest)

            output = "\n".join(printed)
            self.assertIn("> /etc/systemd/system/protom-server.service", output)
            self.assertIn("chmod 644 /etc/systemd/system/protom-server.service", output)
            self.assertIn("systemctl daemon-reload", output)
            self.assertIn("systemctl enable --now protom-server.service", output)


if __name__ == "__main__":
    unittest.main()
