#!/usr/bin/env python3
"""Verify DirectRoute-1.3.1.pkg payload, CDHash pinning, code signatures, Apple-only dylibs, plists, and shell syntax."""

from __future__ import annotations

import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PKG_PATH = ROOT / "DirectRoute-1.3.1.pkg"


def run_cmd(cmd: list[str], cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        capture_output=True,
        text=True,
        check=False,
    )


def parse_otool_libs(binary_path: Path) -> list[str]:
    proc = run_cmd(["otool", "-L", str(binary_path)])
    if proc.returncode != 0:
        raise AssertionError(f"otool -L failed for {binary_path}: {proc.stderr}")
    lines = proc.stdout.splitlines()[1:]
    libs: list[str] = []
    for line in lines:
        stripped = line.strip()
        if not stripped:
            continue
        libs.append(stripped.split()[0])
    return libs


class TestPackageVerification(unittest.TestCase):
    def test_pkg_exists_and_payload_integrity(self) -> None:
        self.assertTrue(PKG_PATH.is_file(), f"Missing package: {PKG_PATH}")
        self.assertGreater(PKG_PATH.stat().st_size, 100_000, "Package size unexpectedly small")

        with tempfile.TemporaryDirectory(dir="/tmp", prefix="drpkg-verify-") as tmpdir:
            expanded = Path(tmpdir) / "expanded"
            expand = run_cmd(["pkgutil", "--expand-full", str(PKG_PATH), str(expanded)])
            self.assertEqual(expand.returncode, 0, f"pkgutil --expand-full failed: {expand.stderr}")

            payload = expanded / "Payload"
            scripts = expanded / "Scripts"

            app_bundle = payload / "Applications" / "DirectRoute.app"
            app_bin = app_bundle / "Contents" / "MacOS" / "DirectRoute"
            app_plist = app_bundle / "Contents" / "Info.plist"
            daemon_bin = payload / "Library" / "PrivilegedHelperTools" / "co.directroute.daemon"
            egress_bin = payload / "Library" / "PrivilegedHelperTools" / "direct-egress"
            daemon_plist = payload / "Library" / "LaunchDaemons" / "co.directroute.daemon.plist"
            newsyslog_conf = payload / "etc" / "newsyslog.d" / "co.directroute.conf"
            preinstall = scripts / "preinstall"
            postinstall = scripts / "postinstall"

            for p in (
                app_bundle,
                app_bin,
                app_plist,
                daemon_bin,
                egress_bin,
                daemon_plist,
                newsyslog_conf,
                preinstall,
                postinstall,
            ):
                self.assertTrue(p.exists(), f"Missing expected package entry: {p}")

            self.assertEqual(
                newsyslog_conf.stat().st_mode & 0o777,
                0o644,
                f"Expected mode 0644 on {newsyslog_conf}",
            )
            newsyslog_text = newsyslog_conf.read_text(encoding="utf-8")
            self.assertIn("/var/log/co.directroute/daemon.err.log", newsyslog_text)
            self.assertIn("/var/run/co.directroute/directrouted.pid", newsyslog_text)

            # 1. Verify codesign --verify --deep --strict on app & privileged helpers
            for target in (app_bundle, daemon_bin, egress_bin):
                cs = run_cmd(["codesign", "--verify", "--deep", "--strict", str(target)])
                self.assertEqual(
                    cs.returncode,
                    0,
                    f"codesign --verify failed for {target}: {cs.stdout}\n{cs.stderr}",
                )

            # 2. Extract CDHash from DirectRoute.app and match embedded main.pinnedAppCDHash in co.directroute.daemon
            cs_info = run_cmd(["codesign", "-d", "--verbose=4", str(app_bundle)])
            self.assertEqual(cs_info.returncode, 0, f"codesign -d failed: {cs_info.stderr}")
            combined_cs = cs_info.stdout + "\n" + cs_info.stderr
            m = re.search(r"^CDHash=([0-9a-fA-F]{40})$", combined_cs, re.MULTILINE)
            self.assertIsNotNone(m, f"Could not extract 40-hex CDHash from codesign output:\n{combined_cs}")
            app_cdhash = m.group(1).lower()

            go_meta = run_cmd(["go", "version", "-m", str(daemon_bin)])
            self.assertEqual(go_meta.returncode, 0, f"go version -m failed: {go_meta.stderr}")
            pin_match = re.search(
                r"main\.pinnedAppCDHash=([0-9a-fA-F]{40}|DEV_UNPINNED)",
                go_meta.stdout,
            )
            self.assertIsNotNone(
                pin_match,
                f"main.pinnedAppCDHash ldflag not found in go version -m output:\n{go_meta.stdout}",
            )
            daemon_pinned = pin_match.group(1).lower()
            self.assertNotEqual(daemon_pinned, "dev_unpinned", "Daemon built with DEV_UNPINNED")
            self.assertEqual(
                daemon_pinned,
                app_cdhash,
                f"CDHash mismatch: DirectRoute.app={app_cdhash} vs daemon={daemon_pinned}",
            )

            # Also verify the 40-hex CDHash bytes are present in the compiled daemon binary
            # and DEV_UNPINNED is not set as an active default in source.
            daemon_bytes = daemon_bin.read_bytes()
            self.assertIn(
                app_cdhash.encode("ascii"),
                daemon_bytes.lower(),
                "Embedded CDHash string not present in co.directroute.daemon binary",
            )
            main_go = (ROOT / "daemon" / "cmd" / "directrouted" / "main.go").read_text(encoding="utf-8")
            self.assertNotRegex(
                main_go,
                r'var\s+pinnedAppCDHash\s*=\s*"DEV_UNPINNED"',
                "DEV_UNPINNED must not be the active default in main.go",
            )
            self.assertIn(
                "ParsePinnedCDHash(pinnedAppCDHash, false)",
                main_go,
                "Production daemon must fail closed when pinnedAppCDHash is empty/DEV_UNPINNED",
            )

            # 3. Verify otool -L links only Apple system libraries
            for binary in (app_bin, daemon_bin, egress_bin):
                libs = parse_otool_libs(binary)
                self.assertGreater(len(libs), 0, f"No dynamic libraries reported for {binary}")
                for lib in libs:
                    self.assertTrue(
                        lib.startswith(("/usr/lib/", "/System/Library/")),
                        f"Non-Apple library dependency in {binary.name}: {lib}",
                    )

            # 4. Verify plutil -lint on plists
            for plist in (app_plist, daemon_plist):
                pl = run_cmd(["plutil", "-lint", str(plist)])
                self.assertEqual(pl.returncode, 0, f"plutil -lint failed for {plist}: {pl.stderr}")

            plist_text = daemon_plist.read_text(encoding="utf-8")
            self.assertIn("/Library/PrivilegedHelperTools/co.directroute.daemon", plist_text)
            self.assertIn("co.directroute.v3", plist_text)

            # 5. Verify bash -n on package scripts & repo shell scripts
            for script in (
                preinstall,
                postinstall,
                ROOT / "build-pkg.sh",
                ROOT / "Uninstall.command",
            ):
                bn = run_cmd(["bash", "-n", str(script)])
                self.assertEqual(bn.returncode, 0, f"bash -n failed for {script}: {bn.stderr}")


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    unittest.main(verbosity=2)
