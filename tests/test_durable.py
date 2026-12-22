# SPDX-License-Identifier: MIT
"""Unit tests for durable-open, durable-close, and durable-run cleanup & locking invariants."""
import os
from pathlib import Path
import shutil
import signal
import subprocess
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parent.parent
OVERLAY = ROOT / 'platform/rootfs/overlay'
DURABLE_OPEN = OVERLAY / 'usr/sbin/durable-open'
DURABLE_CLOSE = OVERLAY / 'usr/sbin/durable-close'
DURABLE_RUN = OVERLAY / 'usr/sbin/durable-run'
STORAGE_CONF = OVERLAY / 'etc/w1700k/storage.conf'


class DurableStorageScripts(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(prefix='w1700k-durable-test-'))
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.bin = self.dir / 'bin'
        self.bin.mkdir()
        self.sys = self.dir / 'sys'
        self.mtd = self.sys / 'class/mtd/mtd6'
        self.mtd.mkdir(parents=True)
        (self.mtd / 'name').write_text('durable\n')
        (self.mtd / 'offset').write_text('44040192\n')   # 0x2a00000
        (self.mtd / 'size').write_text('29360128\n')     # 0x1c00000
        (self.sys / 'class/ubi').mkdir(parents=True)
        self.lock = self.dir / 'run/durable.lock'
        self.lock.parent.mkdir()
        self.mountpoint = self.dir / 'durable'
        self.mountpoint.mkdir()
        self.mounts = self.dir / 'proc_mounts'
        self.mounts.write_text('overlay / overlay rw 0 0\n')
        self.log = self.dir / 'ops.log'
        self.volume_name = 'durable'
        self._install_fakes()

    def _write_exe(self, name, body):
        path = self.bin / name
        path.write_text('#!/bin/sh\n' + body)
        path.chmod(0o755)
        return path

    def _install_fakes(self):
        self._write_exe('ubiattach', f'''\
echo "ubiattach $*" >> "{self.log}"
[ ! -e "{self.dir}/fail-attach" ] || exit 1
mkdir -p "{self.sys}/class/ubi/ubi1" "{self.sys}/class/ubi/ubi1_0"
cat "{self.dir}/vol_name" > "{self.sys}/class/ubi/ubi1_0/name"
''')
        (self.dir / 'vol_name').write_text('durable\n')
        self._write_exe('ubidetach', f'''\
echo "ubidetach $*" >> "{self.log}"
[ ! -e "{self.dir}/fail-detach" ] || exit 1
rm -rf "{self.sys}/class/ubi/ubi1" "{self.sys}/class/ubi/ubi1_0"
''')
        self._write_exe('mount', f'''\
echo "mount $*" >> "{self.log}"
[ ! -e "{self.dir}/fail-mount" ] || exit 1
echo "/dev/ubi1_0 {self.mountpoint} ubifs rw,noatime 0 0" >> "{self.mounts}"
if [ -e "{self.dir}/signal-during-mount" ]; then
    sig=$(cat "{self.dir}/signal-during-mount")
    kill -"$sig" "$PPID"
    sleep 0.1
fi
''')
        self._write_exe('umount', f'''\
echo "umount $*" >> "{self.log}"
[ ! -e "{self.dir}/fail-umount" ] || exit 1
grep -Fv " {self.mountpoint} ubifs " "{self.mounts}" > "{self.mounts}.new" || true
mv "{self.mounts}.new" "{self.mounts}"
''')
        self._write_exe('sync', f'echo "sync" >> "{self.log}"\n')

    def env(self):
        return {
            **os.environ,
            'PATH': f'{self.bin}:{os.environ.get("PATH", "/usr/bin:/bin")}',
            'W1700K_DURABLE_CONF': str(STORAGE_CONF),
            'W1700K_DURABLE_LOCK': str(self.lock),
            'W1700K_DURABLE_MOUNT': str(self.mountpoint),
            'W1700K_DURABLE_SYS': str(self.sys),
            'W1700K_DURABLE_MOUNTS': str(self.mounts),
            'W1700K_DURABLE_OPEN': str(DURABLE_OPEN),
            'W1700K_DURABLE_CLOSE': str(DURABLE_CLOSE),
        }

    def _restore_signals(self):
        for sig in (signal.SIGINT, signal.SIGHUP, signal.SIGTERM, signal.SIGPIPE):
            signal.signal(sig, signal.SIG_DFL)

    def run_cmd(self, script, *args, input_text=None):
        return subprocess.run(['sh', str(script), *args], env=self.env(), input=input_text,
                              capture_output=True, text=True, preexec_fn=self._restore_signals)

    def test_open_and_close_round_trip(self):
        opened = self.run_cmd(DURABLE_OPEN)
        self.assertEqual(opened.returncode, 0, opened.stderr)
        self.assertTrue(self.lock.is_dir())
        self.assertTrue((self.sys / 'class/ubi/ubi1').exists())
        self.assertIn(f' {self.mountpoint} ubifs ', self.mounts.read_text())
        closed = self.run_cmd(DURABLE_CLOSE)
        self.assertEqual(closed.returncode, 0, closed.stderr)
        self.assertFalse(self.lock.exists())
        self.assertFalse((self.sys / 'class/ubi/ubi1').exists())
        self.assertNotIn(f' {self.mountpoint} ubifs ', self.mounts.read_text())

    def test_durable_run_preserves_stdin_and_exit_status(self):
        out = self.run_cmd(DURABLE_RUN, 'sh', '-c', 'cat; exit 7', input_text='payload-line\n')
        self.assertEqual(out.returncode, 7)
        self.assertIn('payload-line\n', out.stdout)
        self.assertFalse(self.lock.exists())
        self.assertFalse((self.sys / 'class/ubi/ubi1').exists())

    def test_signal_right_after_mount_unmounts_detaches_and_clears_lock(self):
        """Regression for Pull B: a signal arriving during mount before shell flags update
        must still unmount /durable, detach ubi1, and release the lock."""
        for sig in ('TERM', 'HUP', 'INT'):
            with self.subTest(sig=sig):
                (self.dir / 'signal-during-mount').write_text(sig)
                res = self.run_cmd(DURABLE_OPEN)
                self.assertNotEqual(res.returncode, 0)
                self.assertNotIn(f' {self.mountpoint} ubifs ', self.mounts.read_text())
                self.assertFalse((self.sys / 'class/ubi/ubi1').exists())
                self.assertFalse(self.lock.exists())

    def test_failed_cleanup_keeps_lock_instead_of_orphaning_mount(self):
        """If umount fails inside durable-open cleanup, the lock must NOT be removed while
        /durable stays mounted (so later callers see 'durable is already open' and durable-close
        can still recover it)."""
        (self.dir / 'signal-during-mount').write_text('TERM')
        (self.dir / 'fail-umount').touch()
        res = self.run_cmd(DURABLE_OPEN)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn(f' {self.mountpoint} ubifs ', self.mounts.read_text())
        self.assertTrue(self.lock.is_dir(), 'lock must stay while /durable is still mounted')
        # Once the busy condition clears, durable-close cleanly recovers everything.
        (self.dir / 'fail-umount').unlink()
        closed = self.run_cmd(DURABLE_CLOSE)
        self.assertEqual(closed.returncode, 0, closed.stderr)
        self.assertFalse(self.lock.exists())
        self.assertFalse((self.sys / 'class/ubi/ubi1').exists())

    def test_existing_foreign_ubi_is_not_detached_on_validation_failure(self):
        (self.sys / 'class/ubi/ubi1').mkdir()
        res = self.run_cmd(DURABLE_OPEN)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn('ubi1 is already in use', res.stderr)
        self.assertTrue((self.sys / 'class/ubi/ubi1').exists(), 'must not detach a foreign ubi1')
        self.assertFalse(self.lock.exists())

    def test_durable_close_recovers_after_partial_close_detach_failure(self):
        self.assertEqual(self.run_cmd(DURABLE_OPEN).returncode, 0)
        (self.dir / 'fail-detach').touch()
        first = self.run_cmd(DURABLE_CLOSE)
        self.assertNotEqual(first.returncode, 0)
        self.assertTrue(self.lock.is_dir())
        self.assertNotIn(f' {self.mountpoint} ubifs ', self.mounts.read_text())
        # Retry succeeds even though mountpoint is already unmounted.
        (self.dir / 'fail-detach').unlink()
        second = self.run_cmd(DURABLE_CLOSE)
        self.assertEqual(second.returncode, 0, second.stderr)
        self.assertFalse(self.lock.exists())
        self.assertFalse((self.sys / 'class/ubi/ubi1').exists())

    def test_durable_run_closes_on_sigterm_and_sigpipe(self):
        with subprocess.Popen(
            ['sh', str(DURABLE_RUN), 'sh', '-c', f'touch "{self.dir}/ready"; sleep 30'],
            env=self.env(), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            preexec_fn=self._restore_signals,
        ) as proc:
            deadline = time.monotonic() + 5
            while not (self.dir / 'ready').exists() and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertTrue((self.dir / 'ready').exists())
            proc.send_signal(signal.SIGTERM)
            proc.wait(timeout=5)
            self.assertNotEqual(proc.returncode, 0)
        self.assertFalse(self.lock.exists())
        self.assertFalse((self.sys / 'class/ubi/ubi1').exists())
        self.assertNotIn(f' {self.mountpoint} ubifs ', self.mounts.read_text())

        # SIGPIPE: closing the reader while durable-run's child writes closes durable cleanly.
        with subprocess.Popen(
            ['sh', str(DURABLE_RUN), 'sh', '-c', 'while :; do echo hi; done'],
            env=self.env(), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            preexec_fn=self._restore_signals,
        ) as proc2:
            proc2.stdout.readline()
            proc2.stdout.close()
            proc2.wait(timeout=5)
        self.assertFalse(self.lock.exists())
        self.assertFalse((self.sys / 'class/ubi/ubi1').exists())
        self.assertNotIn(f' {self.mountpoint} ubifs ', self.mounts.read_text())

    def test_durable_run_signal_while_durable_open_is_mid_flight(self):
        """Regression for step 3 hardware catch: TERM/HUP/INT sent to durable-run alone while
        durable-open is mid-mount must unwind durable-open and leave storage clean."""
        self._write_exe('mount', f'''\
echo "mount $*" >> "{self.log}"
echo "/dev/ubi1_0 {self.mountpoint} ubifs rw,noatime 0 0" >> "{self.mounts}"
touch "{self.dir}/in-mount"
sleep 1
''')
        for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
            with self.subTest(sig=sig.name):
                marker = self.dir / 'in-mount'
                if marker.exists():
                    marker.unlink()
                with subprocess.Popen(
                    ['sh', str(DURABLE_RUN), 'sh', '-c', 'echo should-not-run'],
                    env=self.env(), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                    preexec_fn=self._restore_signals,
                ) as proc:
                    deadline = time.monotonic() + 5
                    while not marker.exists() and time.monotonic() < deadline:
                        time.sleep(0.02)
                    self.assertTrue(marker.exists())
                    proc.send_signal(sig)
                    out, _ = proc.communicate(timeout=5)
                    self.assertEqual(proc.returncode, 125)
                    self.assertNotIn('should-not-run', out)
                self.assertFalse(self.lock.exists())
                self.assertFalse((self.sys / 'class/ubi/ubi1').exists())
                self.assertNotIn(f' {self.mountpoint} ubifs ', self.mounts.read_text())
                # Follow-up open succeeds cleanly.
                self._install_fakes()
                self.assertEqual(self.run_cmd(DURABLE_OPEN).returncode, 0)
                self.assertEqual(self.run_cmd(DURABLE_CLOSE).returncode, 0)
                self._write_exe('mount', f'''\
echo "mount $*" >> "{self.log}"
echo "/dev/ubi1_0 {self.mountpoint} ubifs rw,noatime 0 0" >> "{self.mounts}"
touch "{self.dir}/in-mount"
sleep 1
''')

    def test_durable_run_signal_when_opener_completes_zero_still_closes(self):
        """If durable-run is signalled right as durable-open finishes and exits 0 (ignoring
        TERM after clearing its trap), durable-run waits for it and calls durable-close."""
        fake_open = self._write_exe('slow-open', f'''\
trap '' TERM
mkdir "{self.lock}"
mkdir -p "{self.sys}/class/ubi/ubi1"
echo "/dev/ubi1_0 {self.mountpoint} ubifs rw,noatime 0 0" >> "{self.mounts}"
touch "{self.dir}/opened"
sleep 0.2
exit 0
''')
        env = {**self.env(), 'W1700K_DURABLE_OPEN': str(fake_open)}
        with subprocess.Popen(
            ['sh', str(DURABLE_RUN), 'sh', '-c', 'echo should-not-run'],
            env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            preexec_fn=self._restore_signals,
        ) as proc:
            deadline = time.monotonic() + 5
            while not (self.dir / 'opened').exists() and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertTrue((self.dir / 'opened').exists())
            proc.send_signal(signal.SIGTERM)
            out, _ = proc.communicate(timeout=5)
            self.assertEqual(proc.returncode, 125)
            self.assertNotIn('should-not-run', out)
        self.assertFalse(self.lock.exists())
        self.assertFalse((self.sys / 'class/ubi/ubi1').exists())
        self.assertNotIn(f' {self.mountpoint} ubifs ', self.mounts.read_text())

    def test_durable_close_refuses_while_durable_open_is_in_progress(self):
        """durable-close must not remove /run/durable.lock out from under an in-flight opener."""
        self._write_exe('mount', f'''\
echo "mount $*" >> "{self.log}"
touch "{self.dir}/in-mount"
sleep 0.4
echo "/dev/ubi1_0 {self.mountpoint} ubifs rw,noatime 0 0" >> "{self.mounts}"
''')
        with subprocess.Popen(
            ['sh', str(DURABLE_OPEN)], env=self.env(),
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            preexec_fn=self._restore_signals,
        ) as proc:
            deadline = time.monotonic() + 5
            while not (self.dir / 'in-mount').exists() and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertTrue((self.dir / 'in-mount').exists())
            raced = self.run_cmd(DURABLE_CLOSE)
            self.assertNotEqual(raced.returncode, 0)
            self.assertIn('still in progress', raced.stderr)
            self.assertTrue(self.lock.is_dir())
            proc.communicate(timeout=5)
            self.assertEqual(proc.returncode, 0)
        self.assertEqual(self.run_cmd(DURABLE_CLOSE).returncode, 0)
        self.assertFalse(self.lock.exists())

    def test_durable_close_recovers_stale_opening_sentinel_after_sigkill(self):
        """If durable-open was SIGKILLed mid-open leaving $lock/opening with a dead PID,
        durable-close clears the stale sentinel and recovers /durable cleanly."""
        self.lock.mkdir()
        (self.lock / 'opening').write_text('999999\n')
        (self.sys / 'class/ubi/ubi1').mkdir()
        with self.mounts.open('a') as f:
            f.write(f'/dev/ubi1_0 {self.mountpoint} ubifs rw,noatime 0 0\n')
        res = self.run_cmd(DURABLE_CLOSE)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertFalse(self.lock.exists())
        self.assertFalse((self.sys / 'class/ubi/ubi1').exists())
        self.assertNotIn(f' {self.mountpoint} ubifs ', self.mounts.read_text())


if __name__ == '__main__':
    unittest.main()
