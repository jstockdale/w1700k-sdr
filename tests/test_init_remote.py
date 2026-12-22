# SPDX-License-Identifier: MIT
"""init/flash --rootfs --ssh (init/initkit/remote.py) against a simulated unit: what it sends over
ssh and in which order, and what it makes of a unit that takes the new root, does not come back,
or comes back on the old one."""
import argparse
import hashlib
import io
import os
import tarfile
from pathlib import Path
import sys
import tempfile
import time
import unittest
import urllib.error
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'init')]
from initkit import bundle, config, provision, remote, seal  # noqa: E402
from initkit.console import StepFailed  # noqa: E402

OLD = hashlib.sha256(b'the root that runs').hexdigest()


def proc_mtd(geometry=None):
    """/proc/mtd of a unit laid out as `geometry` (default: this tree's)."""
    geometry = geometry or config.partitions.GEOMETRY
    return 'dev:    size   erasesize  name\n' + ''.join(
        f'mtd{n}: {size:08x} 00020000 "{name}"\n' for n, (name, (_, size)) in enumerate(geometry.items()))


HOST_KEY_CALLS = ('sh -s -- keep', 'sh -s -- list', 'cat /proc/cmdline')    # and `sh -s -- set ...`


def host_key_answer(unit, command, data):
    """What a unit answers about its own keys, or None for another command. The programs are
    sent as this tree has them, and which one a call ran goes to `unit.key_calls`.
    `hostkey_kept`, `login_kept`: (status, output) of `w1700k-hostkey keep` and `w1700k-login
    keep`; `login_listed`: of `w1700k-login list`, which a root from before the list left the
    root cannot answer (the default); `hostkey_said`, `login_said`: what its loader says on the
    kernel command line, None for a loader from before."""
    if command in ('sh -s -- keep', 'sh -s -- list') or command.startswith('sh -s -- set '):
        which = {remote.HOSTKEY.read_bytes(): 'hostkey', remote.LOGIN.read_bytes(): 'login',
                 remote.NETWORK.read_bytes(): 'network'}[data]
        if which == 'network':
            # `network_own`: the settings the unit has of its own (from an old root, or stored).
            words = command.split()[4:]
            unit.__dict__.setdefault('network_calls', []).append(words or 'keep')
            if words:
                unit.network_own = words
            if getattr(unit, 'network_fails', False):
                return 1, 'w1700k-network: the settings could not be stored\n'
            own = getattr(unit, 'network_own', [])
            return 0, ''.join(f'own {word}\n' for word in own) + f'own={len(own)}\nchanged=no\n'
        unit.__dict__.setdefault('key_calls', []).append((which, command.split()[-1]))
        if which == 'hostkey':
            return getattr(unit, 'hostkey_kept', (0, 'durable-open: /durable mounted from mtd6\n'
                                                     'hostkey ssh-ed25519 AAAAHOST\ndurable-close: /durable closed\n'))
        if command.endswith('list'):
            return getattr(unit, 'login_listed', (1, 'w1700k-login: no record of the list (w1700k-login boot has not run)\n'))
        return getattr(unit, 'login_kept', (0, 'durable-open: /durable mounted from mtd6\ndurable-close: /durable closed\n'
                                               'login installer ssh-ed25519 AAAALOGIN\n'))
    if command == 'cat /proc/cmdline':
        said, login, net = (getattr(unit, name, 'handed') for name in ('hostkey_said', 'login_said', 'net_said'))
        return 0, ('console=ttyS0,115200 ro w1700k.keyslot=empty' + (f' w1700k.hostkey={said}' if said else '')
                   + (f' w1700k.login={login}' if login else '') + (f' w1700k.net={net}' if net else '') + '\n')
    return None


class Unit:
    """A unit as remote.Link reaches it. `takes`: the loader writes a staged root; `boots`: the
    new root comes up; a root that does not is undone when the operator power-cycles, which the
    simulation does after `patience` unanswered calls."""

    def __init__(self, loader='applies', takes=True, boots=True, storage='W1700K_STORAGE_READY\n', patience=20):
        self.address = '192.168.1.1'
        self.loader, self.takes, self.boots, self.storage, self.patience = loader, takes, boots, storage, patience
        self.running, self.boot = OLD, 'installed'
        self.staged = self.previous = self.tried = self.failed = ''
        self.files, self.calls, self.down, self.unanswered = {}, [], 0, 0
        self.reachable = True

    def call(self, command, data=None, timeout=120):
        if not self.reachable:
            return 255, ''
        if self.down:
            self.unanswered += 1
            if self.down == 'dead' and self.unanswered < self.patience:
                return 255, ''
            if self.down == 'dead':                 # the power cycle: the loader goes back
                self.running, self.tried, self.failed, self.down = self.previous, '', self.staged, 0
            elif self.unanswered > 3:
                self.down = 0
            if self.down:
                return 255, ''
        self.calls.append(command)
        answer = host_key_answer(self, command, data)
        if answer:
            return answer
        if command == '/usr/sbin/w1700k-keyslot status':
            keyslot = getattr(self, 'keyslot', None)
            return (0, keyslot) if keyslot else (127, 'sh: /usr/sbin/w1700k-keyslot: not found\n')
        if command == 'true':
            return 0, ''
        if command.startswith('cat > '):
            self.files[command.split()[2]] = data
            return 0, ''
        if command == 'reboot':
            self.reboot()
            return 255, ''
        if command == '/usr/sbin/verify-storage':
            return (0 if 'READY' in self.storage else 1), self.storage
        if command == 'cat /proc/mtd':
            return 0, proc_mtd(getattr(self, 'geometry', None))
        assert command.startswith('sh -s -- ') and data == remote.SCRIPT.read_bytes(), command
        verb, *arguments = command.split()[3:]
        if verb == 'status':
            return 0, ''.join(f'{k}={v}\n' for k, v in (
                ('running', self.running), ('boot', self.boot), ('loader', 'applies' if self.loader == 'applies'
                                                                 else 'serial-only'),
                ('staged', self.staged), ('previous', self.previous), ('tried', self.tried), ('failed', self.failed)))
        if verb == 'stage':
            path, digest = arguments
            moved = self.files.get(path + '.part')
            if moved is not None:
                self.files[path] = moved
            assert hashlib.sha256(self.files[path]).hexdigest() == digest
            self.staged, self.previous = digest, self.running
            return 0, 'system-update: staged\n'
        if verb == 'confirm':
            if self.running != self.staged:
                return 1, 'system-update: the staged root does not run\n'
            self.staged = self.previous = ''
            return 0, 'system-update: settled\n'
        if verb == 'cancel':
            self.staged = self.previous = ''
            return 0, 'system-update: nothing is staged\n'
        raise AssertionError(command)

    def reboot(self):
        self.down, self.unanswered = 'rebooting', 0
        if not self.staged:                         # settled: the loader forgets its note
            self.tried = self.failed = ''
        elif self.tried == self.staged:             # never confirmed: back
            self.running, self.tried, self.failed = self.previous, '', self.staged
        elif self.takes and self.failed != self.staged:
            self.running, self.tried = self.staged, self.staged
            if not self.boots:
                self.down = 'dead'


class Remote(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.image = Path(work.name) / 'rootfs.squashfs'
        self.image.write_bytes(b'hsqs the new root' * 1000)
        self.new = hashlib.sha256(self.image.read_bytes()).hexdigest()
        self.settings = argparse.Namespace(device_ip='192.168.1.1', data_dir=Path(work.name))
        self.now = 0.0
        for patcher in (mock.patch.object(config, 'require_images'),
                        mock.patch.object(config, 'pick_unit', return_value='SERIAL'),
                        mock.patch.object(provision, 'provision', return_value=self.image),
                        mock.patch('builtins.print')):
            self.printed = patcher.start()
            self.addCleanup(patcher.stop)

    def run_update(self, unit, **options):
        def sleep(seconds):
            self.now += seconds
        return remote.run(self.settings, link=unit, clock=lambda: self.now, sleep=sleep, **options)

    def said(self):
        return ' '.join(str(call.args[0]) for call in self.printed.call_args_list if call.args)

    def verbs(self, unit):
        return [c.split()[3] if c.startswith('sh -s') else c.split()[0] for c in unit.calls
                if c not in ('true', 'cat /proc/mtd') + HOST_KEY_CALLS and not c.startswith('sh -s -- set ')]

    def test_the_new_root_is_staged_written_by_the_loader_checked_and_confirmed(self):
        unit = Unit()
        self.assertEqual(self.run_update(unit), 0)
        self.assertEqual((unit.running, unit.staged), (self.new, ''))
        self.assertEqual(self.verbs(unit),
                         ['status', 'cat', 'stage', 'reboot', '/usr/sbin/verify-storage', 'status', 'confirm'],
                         'the storage check before anything opens durable storage again')
        self.assertIn('runs and is confirmed', self.said())
        unit.reboot()
        self.assertEqual((unit.running, unit.tried), (self.new, ''), 'and it stays')

    def test_the_units_host_key_is_kept_on_the_unit_before_a_root_without_one_is_staged(self):
        unit = Unit()
        self.assertEqual(self.run_update(unit), 0)
        calls = [c for c in unit.calls if c != 'true']
        self.assertLess(calls.index('sh -s -- keep'), calls.index('sh -s -- stage /work/system-update.squashfs ' + self.new))
        self.assertLess(calls.index('cat /proc/cmdline'), calls.index('sh -s -- stage /work/system-update.squashfs ' + self.new))

    def test_a_root_is_not_sent_to_a_unit_whose_key_could_not_be_kept(self):
        for kept in ((1, 'w1700k-hostkey: the host keys could not be written\n'),
                     (0, 'durable-open: /durable mounted from mtd6\ndurable-close: /durable closed\n')):
            unit = Unit()
            unit.hostkey_kept = kept
            with self.subTest(kept=kept), self.assertRaisesRegex(StepFailed, 'host key'):
                self.run_update(unit)
            self.assertEqual((unit.staged, unit.running), ('', OLD))
            self.assertNotIn('stage', self.verbs(unit))

    def test_a_root_alone_is_not_sent_under_a_loader_that_hands_no_host_key_over(self):
        unit = Unit()
        unit.hostkey_said = None                # a loader from before host keys left the root
        with self.assertRaisesRegex(StepFailed, 'does not hand the unit.s ssh host key to the system.*init/flash --ssh'):
            self.run_update(unit)
        self.assertEqual((unit.staged, unit.running), ('', OLD), 'it would come up as another unit, and be undone')
        self.assertNotIn('stage', self.verbs(unit))
        for said in ('handed', 'none'):
            unit = Unit()
            unit.hostkey_said = said
            self.assertEqual(self.run_update(unit), 0)

    def test_a_root_with_no_login_key_goes_to_a_unit_that_has_its_own_key(self):
        unit = Unit()
        unit.keyslot = 'slot=on\npersist=1\n'
        self.assertEqual(self.run_update(unit, no_login_key=True), 0)
        self.assertEqual(self.verbs(unit)[:3], ['status', '/usr/sbin/w1700k-keyslot', 'cat'], 'asked before anything is sent')
        self.assertNotIn(('login', 'keep'), unit.key_calls, 'the key built into the old root is not carried across')
        self.assertIn(('hostkey', 'keep'), unit.key_calls)
        self.assertEqual(unit.running, self.new)

    def test_with_no_login_key_a_unit_that_has_a_list_needs_no_paperclip_key(self):
        unit = Unit()
        unit.login_listed = (0, 'login desk ssh-ed25519 AAAADESK\n')
        self.assertEqual(self.run_update(unit, no_login_key=True), 0)
        self.assertNotIn('/usr/sbin/w1700k-keyslot', self.verbs(unit))
        self.assertNotIn(('login', 'keep'), unit.key_calls)

    def test_a_root_with_no_login_key_is_not_sent_where_it_would_lock_the_unit(self):
        for keyslot, why in (('slot=off\npersist=1\n', 'switched off'), ('slot=empty\npersist=1\n', 'not set'),
                             ('slot=on\npersist=0\n', 'loader does not keep one'), (None, 'unknown to its root')):
            with self.subTest(keyslot):
                unit = Unit()
                unit.keyslot = keyslot
                with self.assertRaisesRegex(StepFailed, f'no login key in its list.*no way in.*{why}.*init/key'):
                    self.run_update(unit, no_login_key=True)
                self.assertEqual(self.verbs(unit), ['status', '/usr/sbin/w1700k-keyslot'], 'nothing sent')
                self.assertEqual(unit.running, OLD)

    def test_by_default_an_old_roots_login_key_is_carried_into_the_units_list_before_anything_is_staged(self):
        unit = Unit()
        self.assertEqual(self.run_update(unit), 0)
        self.assertEqual(unit.key_calls, [('hostkey', 'keep'), ('login', 'keep')])
        calls = [c for c in unit.calls if c != 'true']
        self.assertLess(len(calls) - 1 - calls[::-1].index('sh -s -- keep'),
                        calls.index('sh -s -- stage /work/system-update.squashfs ' + self.new))
        self.assertNotIn('/usr/sbin/w1700k-keyslot', self.verbs(unit), 'it has a key in its list: its slot is not asked about')
        self.assertEqual(provision.provision.call_args.kwargs, {'address': '192.168.1.1'}, 'no key goes into a root')

    def test_a_unit_whose_list_would_be_empty_needs_its_paperclip_key(self):
        empty = (0, 'durable-open: /durable mounted from mtd6\ndurable-close: /durable closed\n')
        unit = Unit()
        unit.login_kept = empty
        with self.assertRaisesRegex(StepFailed, 'no login key in its list.*no way in.*init/key'):
            self.run_update(unit)
        self.assertEqual((unit.staged, unit.running), ('', OLD))
        unit = Unit()
        unit.login_kept, unit.keyslot = empty, 'slot=on\npersist=1\n'
        self.assertEqual(self.run_update(unit), 0)

    def test_a_root_is_not_sent_to_a_unit_whose_login_keys_could_not_be_kept(self):
        unit = Unit()
        unit.login_kept = (1, 'w1700k-login: the list could not be written\n')
        with self.assertRaisesRegex(StepFailed, 'login keys could not be kept'):
            self.run_update(unit)
        self.assertEqual((unit.staged, unit.running), ('', OLD))

    def test_a_unit_on_the_defaults_is_asked_what_an_old_root_set_and_needs_nothing_handed_over(self):
        unit = Unit()
        unit.net_said = None                    # a loader from before settings left the root
        self.assertEqual(self.run_update(unit), 0)
        self.assertEqual(unit.network_calls, ['keep'])

    def test_settings_an_old_root_had_are_carried_and_need_a_loader_that_hands_them_over(self):
        unit = Unit()
        unit.network_own, unit.net_said = ['MGMT_IF=lan4'], None
        with self.assertRaisesRegex(StepFailed, 'does not hand the unit.s network settings to the system'):
            self.run_update(unit)
        self.assertEqual((unit.staged, unit.running), ('', OLD), 'it would come up at another address')
        unit = Unit()
        unit.network_own = ['MGMT_IF=lan4']
        self.assertEqual(self.run_update(unit), 0)

    def test_a_network_conf_in_the_units_directory_is_sent_to_the_unit(self):
        directory = config.unit_dir(self.settings.data_dir, 'SERIAL')
        directory.mkdir(parents=True, exist_ok=True)
        (directory / provision.NETWORK).write_text('# bench\nMGMT_IF=lan4\nMGMT_ADDRESS=10.0.0.1/24\n')
        unit = Unit()
        self.assertEqual(self.run_update(unit), 0)
        self.assertEqual(unit.network_calls, [['MGMT_IF=lan4', 'MGMT_ADDRESS=10.0.0.1/24']])
        calls = [c for c in unit.calls if c != 'true']
        self.assertLess(calls.index('sh -s -- set MGMT_IF=lan4 MGMT_ADDRESS=10.0.0.1/24'),
                        calls.index('sh -s -- stage /work/system-update.squashfs ' + self.new))
        for text in ('MGMT_IF=lan4; reboot\n', 'DNS=1.1.1.1\n', 'MGMT_IF\n', 'MGMT_IF=$(reboot)\n'):
            (directory / provision.NETWORK).write_text(text)
            unit = Unit()
            with self.subTest(text=text), self.assertRaises(provision.ProvisionError):
                self.run_update(unit)
            self.assertFalse(getattr(unit, 'network_calls', []), 'nothing of it reaches a shell on the unit')

    def test_a_root_is_not_sent_to_a_unit_whose_settings_could_not_be_kept(self):
        unit = Unit()
        unit.network_fails = True
        with self.assertRaisesRegex(StepFailed, 'network settings could not be kept'):
            self.run_update(unit)
        self.assertEqual((unit.staged, unit.running), ('', OLD))

    def test_a_root_alone_is_not_sent_under_a_loader_that_hands_no_login_keys_over(self):
        unit = Unit()
        unit.login_said = None                  # it knows of host keys, and not yet of the list
        with self.assertRaisesRegex(StepFailed, 'does not hand the unit.s login keys to the system.*init/flash --ssh'):
            self.run_update(unit)
        self.assertEqual((unit.staged, unit.running), ('', OLD), 'nobody could log in to confirm it')

    def test_a_root_that_already_runs_is_left_alone(self):
        unit = Unit()
        unit.running = self.new
        self.assertEqual(self.run_update(unit), 0)
        self.assertEqual(self.verbs(unit), ['status'])
        self.assertIn('already current', self.said())

    def test_a_loader_that_does_not_apply_updates_is_named_before_anything_is_sent(self):
        unit = Unit(loader='old')
        with self.assertRaisesRegex(StepFailed, 'init/flash --loader'):
            self.run_update(unit)
        self.assertEqual(self.verbs(unit), ['status'])

    def test_a_unit_that_does_not_answer(self):
        unit = Unit()
        unit.reachable = False
        with self.assertRaisesRegex(StepFailed, 'does not answer over ssh'):
            self.run_update(unit)

    def test_a_root_that_never_comes_up_is_undone_by_the_power_cycle_it_asks_for(self):
        unit = Unit(boots=False, patience=200)
        with self.assertRaisesRegex(StepFailed, 'previous root .* back, and it runs'):
            self.run_update(unit)
        self.assertIn('POWER-CYCLE THE UNIT NOW', self.said())
        self.assertEqual((unit.running, unit.staged), (OLD, ''), 'the old root runs, and nothing is left staged')

    def test_a_loader_that_wrote_nothing(self):
        unit = Unit(takes=False)
        with self.assertRaisesRegex(StepFailed, 'did not write the new root'):
            self.run_update(unit)
        self.assertEqual((unit.running, unit.staged), (OLD, ''))

    def test_a_new_root_whose_storage_check_fails_is_not_confirmed(self):
        unit = Unit(storage='W1700K_STORAGE_FAILED: ubi0 is not read-only\n')
        with self.assertRaisesRegex(StepFailed, 'storage check fails'):
            self.run_update(unit)
        self.assertEqual(unit.staged, self.new, 'left unconfirmed')
        unit.reboot()
        self.assertEqual(unit.running, OLD, 'so the next boot goes back')

    def test_a_run_that_was_interrupted_before_confirming_is_finished_by_the_next(self):
        unit = Unit()
        unit.running = unit.staged = unit.tried = self.new
        unit.previous = OLD
        self.assertEqual(self.run_update(unit), 0)
        self.assertEqual(self.verbs(unit), ['status', 'confirm'])
        self.assertEqual(unit.staged, '')

    def test_an_earlier_update_left_staged_is_cleared_first(self):
        unit = Unit()
        unit.staged, unit.previous = 'f' * 64, OLD
        self.assertEqual(self.run_update(unit), 0)
        self.assertEqual(self.verbs(unit)[:3], ['status', 'cancel', 'cat'])
        self.assertEqual(unit.running, self.new)

    def test_unsettled_rollback_marks_refuse_update_before_writing(self):
        unit = Unit()
        unit.failed = 'f' * 64
        with self.assertRaisesRegex(StepFailed, 'unsettled rollback marks remain from an earlier rollback.*reboot'):
            self.run_update(unit)
        self.assertEqual(self.verbs(unit), ['status'], 'nothing written or cancelled')
        # With the failed staged request still present, the message names cancel + reboot.
        unit.staged, unit.previous = 'f' * 64, OLD
        unit.calls.clear()
        with self.assertRaisesRegex(StepFailed, 'unsettled rollback marks.*system-update cancel.*reboot'):
            self.run_update(unit)
        self.assertEqual(self.verbs(unit), ['status'], 'nothing written or cancelled')



class LoaderUnit:
    """A unit as remote.Link reaches it, for its loader's update. `takes`: the first loader
    writes the staged second loader and starts it; `boots`: the system comes up under it; one
    that does not is removed by the first loader when the operator power-cycles."""

    def __init__(self, second='', takes=True, boots=True, storage='W1700K_STORAGE_READY\n', patience=20):
        self.address = '192.168.1.1'
        self.second, self.takes, self.boots, self.storage, self.patience = second, takes, boots, storage, patience
        self.staged = self.tried = self.booted = self.failed = ''
        self.files, self.calls, self.down, self.unanswered = {}, [], 0, 0

    def call(self, command, data=None, timeout=120):
        if self.down:
            self.unanswered += 1
            if self.down == 'dead' and self.unanswered < self.patience:
                return 255, ''
            if self.down == 'dead':                 # the power cycle: the first loader removes it
                self.second, self.tried, self.booted, self.failed, self.down = '', '', '', self.staged, 0
            elif self.unanswered > 3:
                self.down = 0
            if self.down:
                return 255, ''
        self.calls.append(command)
        answer = host_key_answer(self, command, data)
        if answer:
            return answer
        if command == '/usr/sbin/w1700k-keyslot status':
            keyslot = getattr(self, 'keyslot', None)
            return (0, keyslot) if keyslot else (127, 'sh: /usr/sbin/w1700k-keyslot: not found\n')
        if command == 'true':
            return 0, ''
        if command.startswith('cat > '):
            self.files[command.split()[2]] = data
            return 0, ''
        if command == 'reboot':
            self.reboot()
            return 255, ''
        if command == '/usr/sbin/verify-storage':
            return (0 if 'READY' in self.storage else 1), self.storage
        if command == 'cat /proc/mtd':
            return 0, proc_mtd(getattr(self, 'geometry', None))
        assert command.startswith('sh -s -- ') and data == remote.SCRIPT.read_bytes(), command
        verb, *arguments = command.split()[3:]
        if verb == 'status':
            return 0, ''.join(f'{k}={v}\n' for k, v in (
                ('running', OLD), ('boot', 'installed'), ('loader', 'applies'), ('staged', ''), ('previous', ''),
                ('tried', ''), ('failed', ''), ('second_loader', self.second), ('loader_staged', self.staged),
                ('loader_tried', self.tried), ('loader_booted', self.booted), ('loader_failed', self.failed)))
        if verb == 'stage-loader':
            path, digest = arguments
            moved = self.files.get(path + '.part')
            if moved is not None:
                self.files[path] = moved
            assert hashlib.sha256(self.files[path]).hexdigest() == digest
            self.staged = digest
            return 0, 'system-update: staged the loader\n'
        if verb == 'confirm':
            if not self.staged or self.booted != self.staged or self.second != self.staged:
                return 1, 'system-update: the staged loader did not start this boot\n'
            self.staged = ''
            return 0, 'system-update: settled\n'
        if verb == 'cancel':
            self.staged = ''
            return 0, 'system-update: nothing is staged\n'
        raise AssertionError(command)

    def reboot(self):
        self.down, self.unanswered = 'rebooting', 0
        if not self.staged:                         # settled: the notes are forgotten
            self.tried = self.booted = self.failed = ''
        elif self.tried == self.staged:             # never confirmed: removed
            self.second, self.tried, self.booted, self.failed = '', '', '', self.staged
        elif self.takes and self.failed != self.staged:
            self.second, self.tried = self.staged, self.staged
            if self.boots:
                self.booted = self.staged
            else:
                self.down = 'dead'


class RemoteLoader(unittest.TestCase):
    """init/flash --loader --ssh: the second loader, delivered, started and confirmed."""

    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.image = Path(work.name) / 'w1700k-loader-b.itb'
        self.image.write_bytes(b'\xd0\x0d\xfe\xed a second loader' * 500)
        self.new = hashlib.sha256(self.image.read_bytes()).hexdigest()
        self.settings = argparse.Namespace(device_ip='192.168.1.1', data_dir=Path(work.name))
        self.now = 0.0
        for patcher in (mock.patch.object(config, 'require_images'),
                        mock.patch.object(config, 'pick_unit', return_value='SERIAL'),
                        mock.patch.object(config, 'LOADER_B', self.image),
                        mock.patch('builtins.print')):
            self.printed = patcher.start()
            self.addCleanup(patcher.stop)

    def run_update(self, unit):
        def sleep(seconds):
            self.now += seconds
        return remote.run_loader(self.settings, link=unit, clock=lambda: self.now, sleep=sleep)

    def said(self):
        return ' '.join(str(call.args[0]) for call in self.printed.call_args_list if call.args)

    def verbs(self, unit):
        return [c.split()[3] if c.startswith('sh -s') else c.split()[0] for c in unit.calls
                if c not in ('true', 'cat /proc/mtd') + HOST_KEY_CALLS and not c.startswith('sh -s -- set ')]

    def test_the_new_loader_is_staged_started_checked_and_confirmed(self):
        unit = LoaderUnit()
        self.assertEqual(self.run_update(unit), 0)
        self.assertEqual((unit.second, unit.staged), (self.new, ''))
        self.assertEqual(self.verbs(unit), ['status', 'cat', 'stage-loader', 'reboot', '/usr/sbin/verify-storage',
                                            'status', 'confirm'])
        self.assertIn(f'loader {self.new[:12]} runs and is confirmed', self.said())
        unit.reboot()
        self.assertEqual((unit.second, unit.tried), (self.new, ''), 'and it stays')

    def test_a_loader_already_in_place_is_left_alone(self):
        unit = LoaderUnit(second=self.new)
        self.assertEqual(self.run_update(unit), 0)
        self.assertEqual(self.verbs(unit), ['status'])
        self.assertIn('already current', self.said())

    def test_a_unit_whose_loader_starts_no_second_one_is_sent_nothing(self):
        unit = LoaderUnit(second='unsupported')
        with self.assertRaisesRegex(StepFailed, 'starts no second loader.*serial console'):
            self.run_update(unit)
        self.assertEqual(self.verbs(unit), ['status'])

    def test_a_loader_under_which_the_system_does_not_come_up_is_removed(self):
        unit = LoaderUnit(boots=False, patience=200)
        with self.assertRaisesRegex(StepFailed, 'not kept: the first loader has removed it'):
            self.run_update(unit)
        self.assertIn('POWER-CYCLE THE UNIT NOW', self.said())
        self.assertEqual((unit.second, unit.staged), ('', ''), 'removed, and the request cleared')

    def test_a_loader_the_first_one_did_not_start_is_reported(self):
        unit = LoaderUnit(takes=False)
        with self.assertRaisesRegex(StepFailed, 'did not start; the unit runs on what it had'):
            self.run_update(unit)
        self.assertEqual(unit.staged, '')

    def test_a_loader_is_not_confirmed_over_a_failed_storage_check(self):
        unit = LoaderUnit(storage='W1700K_STORAGE_FAILED\n')
        with self.assertRaisesRegex(StepFailed, 'storage check fails; it is left unconfirmed'):
            self.run_update(unit)
        self.assertEqual(unit.staged, self.new, 'left for the next reboot to remove')
        unit.reboot()
        self.assertEqual((unit.second, unit.failed), ('', self.new))

    def test_a_run_that_did_not_get_to_confirm_is_finished_by_the_next(self):
        unit = LoaderUnit(second=self.new)
        unit.staged = unit.tried = unit.booted = self.new
        self.assertEqual(self.run_update(unit), 0)
        self.assertEqual(self.verbs(unit), ['status', 'confirm'])

    def test_unsettled_rollback_marks_refuse_loader_update_before_writing(self):
        unit = LoaderUnit()
        unit.failed = self.new
        with self.assertRaisesRegex(StepFailed, 'unsettled rollback marks remain from an earlier rollback.*reboot.*retry'):
            self.run_update(unit)
        self.assertEqual(self.verbs(unit), ['status'], 'nothing written, staged, or cancelled')
        unit.reboot()
        unit.down = 0
        unit.calls.clear()
        self.assertEqual(self.run_update(unit), 0)
        self.assertEqual(unit.second, self.new)



class JointUnit:
    """A unit that takes a second loader and a root in one reboot. `loader_takes`, `root_takes`:
    its loaders write and start what is staged."""

    def __init__(self, loader_takes=True, root_takes=True, geometry=None):
        self.address, self.geometry = '192.168.1.1', geometry
        self.loader_takes, self.root_takes = loader_takes, root_takes
        self.running, self.second = OLD, ''
        self.staged = self.previous = self.tried = self.failed = ''
        self.lstaged = self.ltried = self.lbooted = self.lfailed = ''
        self.files, self.calls, self.down, self.unanswered = {}, [], 0, 0

    def call(self, command, data=None, timeout=120):
        if self.down:
            self.unanswered += 1
            if self.unanswered > 3:
                self.down = 0
            else:
                return 255, ''
        self.calls.append(command)
        answer = host_key_answer(self, command, data)
        if answer:
            return answer
        if command == '/usr/sbin/w1700k-keyslot status':
            keyslot = getattr(self, 'keyslot', None)
            return (0, keyslot) if keyslot else (127, 'sh: /usr/sbin/w1700k-keyslot: not found\n')
        if command == 'true':
            return 0, ''
        if command == 'cat /proc/mtd':
            return 0, proc_mtd(self.geometry)
        if command.startswith('cat > '):
            self.files[command.split()[2]] = data
            return 0, ''
        if command == 'reboot':
            self.reboot()
            return 255, ''
        if command == '/usr/sbin/verify-storage':
            return 0, 'W1700K_STORAGE_READY\n'
        assert command.startswith('sh -s -- ') and data == remote.SCRIPT.read_bytes(), command
        verb, *arguments = command.split()[3:]
        if verb == 'status':
            return 0, ''.join(f'{k}={v}\n' for k, v in (
                ('running', self.running), ('boot', 'installed'), ('loader', 'applies'), ('staged', self.staged),
                ('previous', self.previous), ('tried', self.tried), ('failed', self.failed),
                ('second_loader', self.second), ('loader_staged', self.lstaged), ('loader_tried', self.ltried),
                ('loader_booted', self.lbooted), ('loader_failed', self.lfailed)))
        if verb in ('stage', 'stage-loader'):
            path, digest = arguments
            self.files[path] = self.files.get(path + '.part', self.files.get(path))
            assert hashlib.sha256(self.files[path]).hexdigest() == digest
            if verb == 'stage':
                self.staged, self.previous = digest, self.running
            else:
                self.lstaged = digest
            return 0, 'system-update: staged\n'
        if verb == 'confirm':
            if (self.staged and self.running != self.staged) or \
                    (self.lstaged and (self.lbooted != self.lstaged or self.second != self.lstaged)):
                return 1, 'system-update: not what was staged\n'
            self.staged = self.previous = self.lstaged = ''
            return 0, 'system-update: settled\n'
        if verb == 'cancel':
            if (self.staged and self.running == self.staged) or (self.lstaged and self.second == self.lstaged):
                return 1, 'system-update: not cancelled: staged image is written and runs, unconfirmed\n'
            self.staged = self.previous = self.lstaged = ''
            return 0, 'system-update: nothing is staged\n'
        raise AssertionError(command)

    def reboot(self):
        self.down, self.unanswered = 'rebooting', 0
        self.lbooted = ''
        if self.lstaged and self.ltried == self.lstaged:        # never confirmed: removed
            self.second, self.ltried, self.lfailed = '', '', self.lstaged
        elif self.lstaged and self.loader_takes and self.lfailed != self.lstaged:
            self.second = self.ltried = self.lbooted = self.lstaged
        if self.staged and self.tried == self.staged:           # never confirmed: back
            self.running, self.tried, self.failed = self.previous, '', self.staged
        elif self.staged and self.root_takes and self.failed != self.staged:
            self.running = self.tried = self.staged
        if not self.staged and not self.lstaged:                # settled
            self.tried = self.failed = self.ltried = self.lfailed = ''


class RemoteJoint(unittest.TestCase):
    """init/flash --ssh and --bundle: the loader and the root together, with one reboot."""

    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.work = Path(work.name)
        self.root_image = self.work / 'rootfs.squashfs'
        self.root_image.write_bytes(b'hsqs the new root' * 1000)
        self.loader_image = self.work / 'w1700k-loader-b.itb'
        self.loader_image.write_bytes(b'\xd0\x0d\xfe\xed a second loader' * 500)
        self.root = hashlib.sha256(self.root_image.read_bytes()).hexdigest()
        self.loader = hashlib.sha256(self.loader_image.read_bytes()).hexdigest()
        self.settings = argparse.Namespace(device_ip='192.168.1.1', data_dir=self.work)
        self.now = 0.0
        self.provisioned = []

        def provisioned(directory, address=None, generic=None):
            """As provision.provision: the root as built, whichever unit it is for."""
            self.provisioned.append(Path(generic).read_bytes() if generic else None)
            return generic or self.root_image
        for patcher in (mock.patch.object(config, 'require_images'),
                        mock.patch.object(config, 'pick_unit', return_value='SERIAL'),
                        mock.patch.object(config, 'LOADER_B', self.loader_image),
                        mock.patch.object(provision, 'provision', side_effect=provisioned),
                        mock.patch('builtins.print')):
            self.printed = patcher.start()
            self.addCleanup(patcher.stop)

    def run_update(self, unit, bundle_path=None, **options):
        def sleep(seconds):
            self.now += seconds
        return remote.run_joint(self.settings, bundle_path=bundle_path, link=unit, clock=lambda: self.now,
                                sleep=sleep, **options)

    def said(self):
        return ' '.join(str(call.args[0]) for call in self.printed.call_args_list if call.args)

    def verbs(self, unit):
        return [c.split()[3] if c.startswith('sh -s') else c.split()[0] for c in unit.calls
                if c not in ('true', 'cat /proc/mtd') + HOST_KEY_CALLS and not c.startswith('sh -s -- set ')]

    def test_both_are_staged_and_one_reboot_brings_up_both(self):
        unit = JointUnit()
        self.assertEqual(self.run_update(unit), 0)
        self.assertEqual((unit.running, unit.second), (self.root, self.loader))
        self.assertEqual(self.verbs(unit), ['status', 'cat', 'stage-loader', 'cat', 'stage', 'reboot',
                                            '/usr/sbin/verify-storage', 'status', 'confirm'])
        self.assertEqual((unit.staged, unit.lstaged), ('', ''))
        self.assertIn(f'loader {self.loader[:12]} and root {self.root[:12]} run and are confirmed', self.said())
        self.assertEqual(self.provisioned, [None], "this build's root")

    def test_a_root_goes_with_the_loader_that_will_hand_its_host_key_over(self):
        unit = JointUnit()
        unit.hostkey_said = None                # the loader it runs now knows nothing of host keys
        self.assertEqual(self.run_update(unit), 0)
        calls = [c for c in unit.calls if c != 'true']
        self.assertLess(calls.index('sh -s -- keep'), calls.index('cat > /work/system-update.loader.part && mv '
                                                                  '/work/system-update.loader.part /work/system-update.loader'),
                        'the key is in durable storage before anything is staged')
        self.assertEqual((unit.running, unit.second), (self.root, self.loader))

    def test_a_root_without_its_loader_needs_one_that_hands_the_key_over(self):
        unit = JointUnit()
        unit.second, unit.lbooted = self.loader, self.loader      # the loader is this build's already,
        unit.hostkey_said = None                                    # yet says nothing: it cannot be
        with self.assertRaisesRegex(StepFailed, 'does not hand'):
            self.run_update(unit)
        self.assertEqual((unit.staged, unit.lstaged, unit.running), ('', '', OLD))

    def test_a_loader_alone_asks_nothing_of_host_keys(self):
        unit = JointUnit()
        unit.running = self.root
        unit.hostkey_kept = (1, 'must not be asked\n')
        self.assertEqual(self.run_update(unit), 0)
        self.assertNotIn('sh -s -- keep', unit.calls)

    def test_both_with_no_login_key_only_where_the_unit_has_its_own(self):
        unit = JointUnit()
        with self.assertRaisesRegex(StepFailed, 'no way in'):
            self.run_update(unit, no_login_key=True)
        self.assertEqual((unit.staged, unit.lstaged, unit.running), ('', '', OLD), 'neither part was sent')
        unit = JointUnit()
        unit.keyslot = 'slot=on\npersist=1\n'
        self.assertEqual(self.run_update(unit, no_login_key=True), 0)
        self.assertNotIn(('login', 'keep'), unit.key_calls)
        self.assertEqual((unit.running, unit.second), (self.root, self.loader))

    def test_an_archive_brings_the_same_two_files(self):
        archive = self.work / 'w1700k-update.tar'
        generic = b'hsqs the root as built, without keys'
        bundle.write(archive, self.loader_image.read_bytes(), generic, config.partitions.GEOMETRY)
        unit = JointUnit()
        self.assertEqual(self.run_update(unit, archive), 0)
        self.assertEqual(self.provisioned, [generic])
        self.assertEqual((unit.running, unit.second), (hashlib.sha256(generic).hexdigest(), self.loader),
                         "the archive's root goes to the unit as it is")
        self.assertEqual(self.verbs(unit).count('reboot'), 1)

    def test_an_archive_for_another_layout_is_not_sent(self):
        archive = self.work / 'w1700k-update.tar'
        other = dict(config.partitions.GEOMETRY, system=(0x800000, 0x2200000))
        bundle.write(archive, self.loader_image.read_bytes(), b'hsqs', other)
        unit = JointUnit()
        with self.assertRaisesRegex(StepFailed, 'not laid out as these images expect \\(system\\).*init/install --force'):
            self.run_update(unit, archive)
        self.assertEqual(self.verbs(unit), ['status'])

    def test_a_unit_installed_under_an_older_layout_is_not_sent_this_build(self):
        older = {name: span for name, span in config.partitions.GEOMETRY.items() if name != 'loader-b'}
        older.update(loader=(0x600000, 0x200000), system=(0x800000, 0x2200000))
        unit = JointUnit(geometry=older)
        with self.assertRaisesRegex(StepFailed, 'not laid out as these images expect'):
            self.run_update(unit)
        self.assertEqual(self.verbs(unit), ['status'])

    def test_an_archive_that_does_not_hold_together_is_refused(self):
        archive = self.work / 'w1700k-update.tar'
        bundle.write(archive, self.loader_image.read_bytes(), b'hsqs', config.partitions.GEOMETRY)
        data = bytearray(archive.read_bytes())
        at = data.index(b'a second loader')
        data[at] ^= 1
        archive.write_bytes(bytes(data))
        unit = JointUnit()
        with self.assertRaisesRegex(StepFailed, 'is not the file its manifest lists'):
            self.run_update(unit, archive)
        (self.work / 'other.tar').write_bytes(b'not an archive')
        with self.assertRaisesRegex(StepFailed, 'cannot be read as an update archive'):
            self.run_update(unit, self.work / 'other.tar')
        self.assertEqual(unit.calls, [])

    def test_only_what_differs_is_sent(self):
        unit = JointUnit()
        unit.running = self.root
        self.assertEqual(self.run_update(unit), 0)
        self.assertEqual(self.verbs(unit), ['status', 'cat', 'stage-loader', 'reboot', '/usr/sbin/verify-storage',
                                            'status', 'confirm'])
        self.assertIn('rootfs: already current', self.said())
        unit.calls.clear()
        self.assertEqual(self.run_update(unit), 0)
        self.assertEqual(self.verbs(unit), ['status'], 'nothing left to do')

    def test_a_part_that_did_not_take_leaves_nothing_confirmed(self):
        # Neither part took: request is cleared.
        unit = JointUnit(root_takes=False, loader_takes=False)
        with self.assertRaisesRegex(StepFailed, 'the new loader did not start.*the new root does not run.*Nothing was confirmed'):
            self.run_update(unit)
        self.assertEqual((unit.staged, unit.lstaged), ('', ''), 'neither part written: request is cleared')
        # One part written unconfirmed, the other did not take: request MUST stay so the next
        # reboot undoes the unconfirmed half (cancel would refuse on the unit).
        unit = JointUnit(root_takes=False)
        with self.assertRaisesRegex(StepFailed, 'the new root does not run.*Nothing was confirmed'):
            self.run_update(unit)
        self.assertEqual((unit.staged, unit.lstaged), (self.root, self.loader))
        unit = JointUnit(loader_takes=False)
        with self.assertRaisesRegex(StepFailed, 'the new loader did not start.*Nothing was confirmed'):
            self.run_update(unit)
        self.assertEqual((unit.staged, unit.lstaged), (self.root, self.loader))

    def test_unsettled_rollback_marks_refuse_joint_update_until_reboot_settles(self):
        """Finding 3: an update requested straight after a rollback (unsettled loader_failed /
        failed marks) refuses before touching the unit; after one plain reboot settles the marks,
        the exact same update succeeds."""
        unit = JointUnit()
        unit.lfailed = self.loader
        unit.failed = 'e' * 64
        with self.assertRaisesRegex(StepFailed, 'unsettled rollback marks remain from an earlier rollback.*reboot.*retry'):
            self.run_update(unit)
        self.assertEqual(self.verbs(unit), ['status'], 'nothing written, staged, or cancelled')
        self.assertEqual((unit.staged, unit.lstaged, unit.running, unit.second), ('', '', OLD, ''))
        # One plain reboot with nothing staged settles the marks, and the retry succeeds.
        unit.reboot()
        unit.down = 0
        unit.calls.clear()
        self.assertEqual(self.run_update(unit), 0)
        self.assertEqual((unit.running, unit.second), (self.root, self.loader))


def keys_list(stamp, *rows):
    """A list of test keys: `rows` are (key number, scope, name); `stamp` is its (epoch,
    generation), or the generation alone, in epoch 1."""
    stamp = stamp if isinstance(stamp, tuple) else (1, stamp)
    return seal.parse_list(seal.format_list(stamp, [(seal.signer(bytes((number,)) * 32)[0], scope, name)
                                                    for number, scope, name in rows]))


USUAL = ((5, 'root', 'the-root'), (6, 'keys', 'the-keys'), (1, 'release', 'primary'))


class ReleaseUnit(JointUnit):
    """A keyed unit: system-update's rules for its list of keys and for staging, as the script
    has them (tests/test_release.py runs the script itself)."""

    def __init__(self, held, floor=0, kind=None, **options):
        super().__init__(**options)
        self.held, self.floor, self.settled = held, floor, ''
        self.kind = kind or ('keyed' if held else 'unkeyed')
        self.verified = self.noted = None
        self.flags = {}
        self.statement = None               # the newest statement of what is current it was shown
        self.knows_statements = True        # False: a root from before there were any

    def call(self, command, data=None, timeout=120):
        if not command.startswith('sh -s -- ') or self.down:
            return super().call(command, data, timeout)
        verb, *arguments = command.split()[3:]
        lost = 'system-update: this unit was given a list of keys and holds none that reads\n'
        if verb == 'status':
            code, text = super().call(command, data, timeout)
            return code, text + (f'keys={self.kind}\nkey_list={"good" if self.held else "none"}\n'
                                 f'key_generation={self.held.label if self.held else ""}\n'
                                 f'release_keys={len(self.held.release_keys()) if self.held else 0}\n'
                                 f'release={self.floor}\nrelease_manifest={self.settled}\n'
                                 + (f'current={self.now()}\ncurrent_statement={self.statement.number if self.statement else ""}\n'
                                    f'current_list={self.statement.label if self.statement else ""}\n'
                                    f'current_release={self.statement.release if self.statement else ""}\n'
                                    f'current_manifest={self.statement.manifest_sha256 if self.statement else ""}\n'
                                    f'current_sealed={self.statement.sealed_ms if self.statement else ""}\n'
                                    f'current_until={self.statement.until_ms if self.statement else ""}\n'
                                    if self.knows_statements else ''))
        if verb == 'current':
            self.calls.append(command)
            try:
                offered, _ = seal.read_statement(self.held, self.files[arguments[0]])
                if seal.standing(self.held, offered) == 'older' or (self.statement and offered.number < self.statement.number):
                    raise seal.Refused('it is older than what this unit holds or keeps')
            except seal.Refused as error:
                return 1, f'w1700k-release: {error}\nsystem-update: not a statement this unit takes\n'
            self.statement = offered
            return 0, f'system-update: what is current, as this unit was shown: statement={offered.number}\n'
        if verb == 'keys':
            self.calls.append(command)
            return (0, self.held.text.decode()) if self.held else (1, 'system-update: this unit holds no list\n')
        if verb == 'rotate':
            self.calls.append(command)
            if self.kind != 'keyed':
                return 1, lost
            try:
                self.held, _ = seal.rotated(self.held, self.files[arguments[0]])
            except seal.Refused as error:
                return 1, f'w1700k-release: {error}\nsystem-update: not a list this unit takes\n'
            return 0, f'system-update: the list of keys is now generation={self.held.label}\n'
        if verb == 'release':
            self.calls.append(command)
            if self.kind != 'keyed':
                return 1, lost
            if self.now() == 'behind':
                return 1, f'system-update: this unit has been shown that list {self.statement.label} is current\n'
            try:
                number, body, _ = seal.unseal(self.files[arguments[0]], self.held.release_keys())
            except seal.Refused:
                return 1, 'system-update: not a release this unit takes\n'
            if number < self.floor:
                return 1, f'w1700k-release: release {number} is older than release {self.floor}\n'
            self.verified = (number, body.decode())
            return 0, f'system-update: release {number} verified\n'
        if verb in ('stage', 'stage-loader') and self.kind != 'unkeyed':
            path, digest, *flags = arguments
            self.flags[verb] = flags
            listed = self.verified and f'"{digest}"' in self.verified[1]
            if not (flags == ['--unsigned'] or (self.kind == 'keyed' and not flags and listed)):
                self.calls.append(command)
                return 1, lost if self.kind == 'lost' else 'system-update: this unit takes releases: verify one first\n'
            if flags != ['--unsigned'] and self.verified:
                self.noted, self.noted_manifest = self.verified
            return super().call(' '.join(command.split()[:6]), data, timeout)
        code, text = super().call(command, data, timeout)
        if verb == 'confirm' and code == 0 and self.noted:
            if self.noted > self.floor:
                self.floor, self.settled = self.noted, hashlib.sha256(self.noted_manifest.encode()).hexdigest()
        if verb in ('confirm', 'cancel'):
            self.noted = None
        return code, text

    def now(self):
        """What the unit makes of the statement it keeps, with the list it holds now."""
        if not self.statement or not self.held:
            return 'none'
        standing = seal.standing(self.held, self.statement)
        return 'none' if standing == 'older' else standing

    def reboot(self):
        super().reboot()
        self.verified = None                # /run does not outlive a reboot


class Releases(RemoteJoint):
    """A keyed unit takes over ssh what a release key of its list sealed, and nothing else
    without the owner's word; and its list moves on with the rotations a release carries."""

    def setUp(self):
        super().setUp()
        try:
            self.primary, self.sign = seal.signer(bytes((1,)) * 32)
            self.stranger, self.sign_stranger = seal.signer(bytes((3,)) * 32)
            self.signers = {number: seal.signer(bytes((number,)) * 32)[1] for number in (1, 3, 5, 6, 8)}
        except seal.Refused as error:
            if os.environ.get('W1700K_REQUIRE_CRYPTO') not in (None, '', '0'):
                raise AssertionError(f'W1700K_REQUIRE_CRYPTO is set, but {error}') from None
            self.skipTest(str(error))
        self.held = keys_list(1, *USUAL)
        self.plain = self.work / 'w1700k-update.tar'
        bundle.write(self.plain, self.loader_image.read_bytes(), self.root_image.read_bytes(),
                     config.partitions.GEOMETRY)

    def release(self, number, sign=None, carried=()):
        path = self.work / f'w1700k-release-{number}.tar'
        path.unlink(missing_ok=True)
        bundle.sign(self.plain, path, number, sign or self.sign, carried=carried)
        return path

    def turn(self, keys, by):
        return seal.seal_list(keys.text, self.signers[by])

    def test_a_release_is_checked_here_then_by_the_unit_and_then_sent(self):
        unit = ReleaseUnit(self.held)
        self.assertEqual(self.run_update(unit, self.release(4)), 0)
        self.assertEqual(self.verbs(unit), ['status', 'keys', 'cat', 'release', 'cat', 'stage-loader', 'cat',
                                            'stage', 'reboot', '/usr/sbin/verify-storage', 'status', 'confirm'])
        self.assertEqual(unit.flags, {'stage-loader': [], 'stage': []},
                         'both are in the manifest, and the unit checks both')
        self.assertEqual((unit.running, unit.second, unit.floor), (self.root, self.loader, 4))
        self.assertIn('release 4, sealed by ' + seal.fingerprint(self.primary), self.said())

    def test_a_unit_with_network_settings_of_its_own_takes_the_same_release_and_checks_it(self):
        directory = config.unit_dir(self.settings.data_dir, 'SERIAL')
        directory.mkdir(parents=True, exist_ok=True)
        (directory / provision.NETWORK).write_text('MGMT_ADDRESS=10.0.0.1/24   # mine\nEXPORT_MTU=9000\n')
        unit = ReleaseUnit(self.held)
        self.assertEqual(self.run_update(unit, self.release(4)), 0)
        self.assertEqual(unit.network_calls, [['MGMT_ADDRESS=10.0.0.1/24', 'EXPORT_MTU=9000']], 'sent to the unit, not put in a root')
        self.assertEqual(unit.flags, {'stage-loader': [], 'stage': []})
        self.assertEqual((unit.running, unit.second, unit.floor), (self.root, self.loader, 4))

    def test_a_release_whose_root_was_changed_on_its_way_is_refused_by_the_unit_itself(self):
        """What the test on a unit showed staged, before roots went to units untouched: a root
        that is not the release's, offered as the release's. The host tool would not send it; a
        dishonest one that does is refused."""
        unit = ReleaseUnit(self.held)
        manifest, files, sealed = bundle.read_release(self.release(4))
        unit.call(f'cat > {remote.RELEASE_STAGING}', data=sealed)
        self.assertEqual(remote.tool(unit, 'release', remote.RELEASE_STAGING)[0], 0)
        changed = files[bundle.ROOT] + b'one more byte'
        unit.call(f'cat > {remote.STAGING}', data=changed)
        code, said = remote.tool(unit, 'stage', remote.STAGING, hashlib.sha256(changed).hexdigest())
        self.assertNotEqual(code, 0)
        self.assertIn('takes releases', said)
        code, _ = remote.tool(unit, 'stage', remote.STAGING, hashlib.sha256(changed).hexdigest(), '--from-release')
        self.assertNotEqual(code, 0, 'and there is no word of the host\'s that makes it one')

    def test_an_unsigned_archive_or_build_is_not_sent_without_the_owners_word(self):
        for archive in (self.plain, None):
            with self.subTest(archive=archive):
                unit = ReleaseUnit(self.held)
                with self.assertRaisesRegex(StepFailed, 'takes only releases sealed by a release key of its '
                                                        'list.*--unsigned'):
                    self.run_update(unit, archive)
                self.assertEqual(self.verbs(unit), ['status', 'keys'], 'its keys were read; nothing was sent')
                self.assertEqual(self.run_update(unit, archive, unsigned=True), 0)
                self.assertEqual(unit.flags, {'stage-loader': ['--unsigned'], 'stage': ['--unsigned']})
                self.assertEqual(unit.floor, 0, 'a build of the owner\'s moves no floor')
                self.assertIn('as a build of your own', self.said())

    def test_a_release_sealed_by_a_stranger_or_an_authority_is_refused_before_anything_is_sent(self):
        for by in (3, 5, 6):
            with self.subTest(by=by):
                unit = ReleaseUnit(self.held)
                with self.assertRaisesRegex(StepFailed, "not a release this unit takes.*none of the release keys'"):
                    self.run_update(unit, self.release(4, self.signers[by]))
                self.assertEqual(self.verbs(unit), ['status', 'keys'])
                self.assertEqual(unit.files, {})

    def test_a_release_older_than_the_units_is_refused_before_anything_is_sent(self):
        unit = ReleaseUnit(self.held, floor=9)
        with self.assertRaisesRegex(StepFailed, 'release 4; this unit has settled on release 9'):
            self.run_update(unit, self.release(4))
        self.assertEqual(unit.files, {})
        self.assertEqual(self.run_update(unit, self.release(9)), 0, 'the same release again is no step back')

    def test_an_archive_the_unit_would_refuse_is_refused_even_when_it_has_all_of_it(self):
        unit = ReleaseUnit(self.held, floor=9)
        unit.running, unit.second = self.root, self.loader
        for archive, why in ((self.release(4), 'settled on release 9'),
                             (self.release(12, self.sign_stranger), 'none of the release keys'),
                             (self.plain, 'takes only releases')):
            with self.subTest(why), self.assertRaisesRegex(StepFailed, why):
                self.run_update(unit, archive)
        self.assertEqual(self.run_update(unit, self.release(12)), 0)
        self.assertIn('already current', self.said())

    def test_the_units_own_refusal_stops_the_update_too(self):
        unit = ReleaseUnit(self.held)
        archive = self.release(4)
        # The host believes a key the unit does not act on: the unit's word is the last.
        with mock.patch.object(seal, 'unseal', side_effect=[(4, b'', self.primary), seal.Refused('no')]):
            with self.assertRaisesRegex(StepFailed, 'the unit does not take this release'):
                self.run_update(unit, archive)
        self.assertEqual((unit.staged, unit.lstaged), ('', ''))

    def test_an_unkeyed_unit_takes_a_release_as_any_archive_and_is_told_nothing_checks_it(self):
        chain = [self.turn(self.held, 5)]
        for unit in (JointUnit(), ReleaseUnit(None)):
            with self.subTest(type(unit).__name__):
                self.assertEqual(self.run_update(unit, self.release(4, self.sign_stranger, chain)), 0)
                self.assertIn('holds no list of keys: nothing checks the seal', self.said())
                self.assertFalse({'release', 'rotate', 'keys'} & set(self.verbs(unit)),
                                 'and it is given no list: that is done at the bench')

    def test_a_keyed_unit_that_lost_its_list_takes_nothing_sealed_and_says_so_loudly(self):
        unit = ReleaseUnit(None, kind='lost')
        with self.assertRaisesRegex(StepFailed, 'WAS GIVEN A LIST OF KEYS AND HOLDS NONE THAT READS.*'
                                                'at the bench.*--unsigned'):
            self.run_update(unit, self.release(4, carried=[self.turn(self.held, 5)]))
        self.assertEqual(self.verbs(unit), ['status'], 'nothing was sent, and no list either')
        self.assertEqual(self.run_update(unit, self.plain, unsigned=True), 0)
        self.assertIn('HOLDS NONE THAT READS', self.said())
        self.assertEqual(unit.flags, {'stage-loader': ['--unsigned'], 'stage': ['--unsigned']})

    def test_the_rotations_a_release_carries_reach_the_unit_first_and_the_release_is_judged_by_them(self):
        """The release key was replaced: the unit learns that from the release itself."""
        second = keys_list(2, USUAL[0], USUAL[1], (3, 'release', 'second'))
        third = keys_list((2, 1), USUAL[0], (8, 'keys', 'new-keys'), (3, 'release', 'second'))
        chain = [self.turn(self.held, 5), self.turn(second, 6), self.turn(third, 5)]
        unit = ReleaseUnit(self.held)
        self.assertEqual(self.run_update(unit, self.release(4, self.sign_stranger, chain)), 0)
        self.assertEqual(unit.held.text, third.text)
        self.assertEqual(self.verbs(unit)[:10], ['status', 'keys', 'cat', 'rotate', 'cat', 'rotate', 'status',
                                                 'keys', 'cat', 'release'],
                         'the first list is the one it holds and is not sent again')
        self.assertIn('keys: list 1.2, sealed by the-keys (keys', self.said())
        self.assertIn('keys: list 2.1, sealed by the-root (root', self.said())
        # The old release key seals nothing for it now, whatever the archive carries.
        with self.assertRaisesRegex(StepFailed, "none of the release keys'"):
            self.run_update(unit, self.release(5, carried=chain))
        # A unit that already holds the last list is sent none.
        self.assertEqual(self.run_update(unit, self.release(5, self.sign_stranger, chain)), 0)
        self.assertNotIn('rotate', self.verbs(unit)[-12:])

    def test_rotations_reach_a_unit_that_already_has_everything_else(self):
        second = keys_list(2, USUAL[0], USUAL[1], (3, 'release', 'second'))
        unit = ReleaseUnit(self.held)
        unit.running, unit.second = self.root, self.loader
        self.assertEqual(self.run_update(unit, self.release(4, self.sign_stranger,
                                                            [self.turn(self.held, 5), self.turn(second, 6)])), 0)
        self.assertIn('already current', self.said())
        self.assertEqual(unit.held.text, second.text)

    def test_a_rotation_the_unit_would_refuse_is_said_and_never_sent_and_stops_nothing_else(self):
        second = keys_list(2, USUAL[0], USUAL[1], (3, 'release', 'second'))
        for name, chain, why in (
                ('sealed by a release key', [self.turn(keys_list(2, *USUAL[:2], (3, 'release', 'second')), 1)],
                 'not sealed by a root or keys key'),
                ('a keys key changing the root', [self.turn(keys_list(2, (8, 'root', 'new-root'), *USUAL[1:]), 6)],
                 'stays in epoch 1'),
                ('another list of the generation held', [self.turn(keys_list(1, *USUAL[:2]), 5)],
                 'ANOTHER list 1.1'),
                ('an epoch a keys key starts', [self.turn(keys_list((2, 1), *USUAL), 6)],
                 'only a root key of the list held starts one')):
            with self.subTest(name):
                unit = ReleaseUnit(self.held)
                self.assertEqual(self.run_update(unit, self.release(4, carried=chain)), 0,
                                 'the release is one its own list takes')
                self.assertRegex(self.said(), 'KEYS: a rotation with this update is NOT one this unit takes.*' + why)
                self.assertNotIn('rotate', self.verbs(unit))
                self.assertEqual(unit.held.text, self.held.text)
        # One it does not take does not stand before one it does.
        unit = ReleaseUnit(self.held)
        chain = [self.turn(keys_list(1, *USUAL[:2]), 5), self.turn(second, 6)]
        self.assertEqual(self.run_update(unit, self.release(4, self.sign_stranger, chain)), 0)
        self.assertEqual(unit.held.text, second.text)

    def test_a_release_names_the_rotations_it_carries_and_is_not_itself_without_them(self):
        second = keys_list(2, USUAL[0], USUAL[1], (3, 'release', 'second'))
        chain = [self.turn(self.held, 5), self.turn(second, 6)]
        release = self.release(4, self.sign_stranger, chain)
        manifest = bundle.read_release(release)[0]
        self.assertEqual(manifest['rotations'], {'1.1': hashlib.sha256(chain[0]).hexdigest(),
                                                 '1.2': hashlib.sha256(chain[1]).hexdigest()})

        def remade(name, keep, also=()):
            with tarfile.open(release) as source, tarfile.open(self.work / name, 'w') as target:
                for member in source.getmembers():
                    if keep(member.name):
                        target.addfile(member, source.extractfile(member))
                for member_name, data in also:
                    info = tarfile.TarInfo(member_name)
                    info.size = len(data)
                    target.addfile(info, io.BytesIO(data))
            return self.work / name
        third = self.turn(keys_list(3, USUAL[0], USUAL[1], (1, 'release', 'primary')), 6)
        for name, archive in (('one taken away', remade('less.tar', lambda member: member != 'keys/1.2.wms2')),
                              ('all taken away', remade('none.tar', lambda member: not member.startswith('keys/'))),
                              ('one added', remade('more.tar', lambda member: True, [('keys/1.3.wms2', third)])),
                              ('one changed', remade('other.tar', lambda member: member != 'keys/1.2.wms2',
                                                     [('keys/1.2.wms2', self.turn(second, 5))]))):
            with self.subTest(name):
                unit = ReleaseUnit(self.held)
                with self.assertRaisesRegex(StepFailed, 'one was added, taken away or changed'):
                    self.run_update(unit, archive)
                self.assertEqual((unit.calls, unit.held.text), ([], self.held.text), 'the unit is not even asked')

    def test_another_release_under_the_number_settled_on_is_refused_though_the_unit_has_its_images(self):
        unit = ReleaseUnit(self.held)
        self.assertEqual(self.run_update(unit, self.release(4)), 0)
        self.assertEqual(unit.settled, hashlib.sha256(bundle.read_release(self.release(4))[2][40:-64]).hexdigest())
        self.assertEqual(self.run_update(unit, self.release(4)), 0, 'the same release again is itself')
        other = self.work / 'other-4.tar'
        bundle.sign(self.plain, other, 4, self.sign, source='cd' * 20)
        with self.assertRaisesRegex(StepFailed, 'ANOTHER release 4 than the one this unit settled on'):
            self.run_update(unit, other)
        self.assertEqual(self.verbs(unit)[-2:], ['status', 'keys'], 'nothing was sent')

    def test_a_release_number_the_unit_cannot_read_stops_a_release(self):
        unit = ReleaseUnit(self.held, floor='unreadable')
        with self.assertRaisesRegex(StepFailed, 'does not read.*at the bench'):
            self.run_update(unit, self.release(4))
        self.assertEqual(unit.files, {})

    def test_the_units_word_on_a_rotation_is_the_last(self):
        second = keys_list(2, USUAL[0], USUAL[1], (3, 'release', 'second'))
        unit = ReleaseUnit(self.held)
        with mock.patch.object(seal, 'rotated', side_effect=[(second, second.keys[1]), seal.Refused('no')]):
            with self.assertRaisesRegex(StepFailed, 'the unit does not take the rotation to list 1.2'):
                self.run_update(unit, self.release(4, self.sign_stranger, [self.turn(second, 6)]))
        self.assertEqual(unit.held.text, self.held.text)

    def test_the_root_alone_and_the_loader_alone_need_the_word_as_well(self):
        def sleep(seconds):
            self.now += seconds
        for run, verb in ((remote.run, 'stage'), (remote.run_loader, 'stage-loader')):
            with self.subTest(verb), mock.patch.object(config, 'ROOTFS', self.root_image):
                unit = ReleaseUnit(self.held)
                with self.assertRaisesRegex(StepFailed, 'takes only releases'):
                    run(self.settings, link=unit, clock=lambda: self.now, sleep=sleep)
                self.assertEqual(run(self.settings, link=unit, clock=lambda: self.now, sleep=sleep,
                                     unsigned=True), 0)
                self.assertEqual(unit.flags[verb], ['--unsigned'])



class WhatIsCurrent(Releases):
    """A keyed unit and its update are held to the statement of what is current (remote.consult):
    the newest list and release there are, sealed by a timestamp key of the unit's own list.
    Nothing about it locks an owner out; only a statement that is good stops an update."""
    NOW = (11, 'timestamp', 'now')

    def setUp(self):
        super().setUp()
        self.signers[11] = seal.signer(bytes((11,)) * 32)[1]
        self.held = keys_list(1, *USUAL, self.NOW)
        self.clock = int(time.time() * 1000)

    def statement(self, number, keys=None, release=4, manifest='ab' * 32, sealed=-60_000, good_for=86_400_000, by=11,
                  archive=None):
        """A statement in a file: `keys` is current (default: the unit's list), sealed `sealed` ms
        from now and good for `good_for` ms from then. Given `archive`, names its release and manifest."""
        if archive is not None:
            _, _, sealed_manifest = bundle.read_release(archive)
            release = seal.release_number(sealed_manifest)
            manifest = hashlib.sha256(seal.body_of(sealed_manifest)).hexdigest()
        text = seal.format_statement(number, 'development', keys or self.held, release, manifest if release else None,
                                     self.clock + sealed, self.clock + sealed + good_for)
        path = self.work / f'current-{number}.wms2'
        path.write_bytes(seal.seal_statement(text, self.signers[by]))
        return path

    def test_a_good_statement_is_said_shown_to_the_unit_and_the_update_goes_on(self):
        unit = ReleaseUnit(self.held)
        archive = self.release(4)
        self.assertEqual(self.run_update(unit, archive, current=self.statement(7, archive=archive)), 0)
        self.assertIn('current: list 1.1, release 4 (statement 7', self.said())
        self.assertNotIn('CURRENT:', self.said())
        self.assertEqual(unit.statement.number, 7, 'the unit keeps it')
        self.assertEqual((unit.running, unit.floor), (self.root, 4))
        self.assertLess(self.verbs(unit).index('current'), self.verbs(unit).index('release'), 'before the release is judged')

    def test_a_unit_that_keeps_this_statement_is_not_shown_it_again(self):
        unit = ReleaseUnit(self.held)
        archive = self.release(4)
        stmt = self.statement(7, archive=archive)
        unit.statement = seal.read_statement(self.held, stmt.read_bytes())[0]
        self.assertEqual(self.run_update(unit, archive, current=stmt), 0)
        self.assertNotIn('current', self.verbs(unit))
        self.assertNotIn('CURRENT:', self.said())
        self.assertIn('current: list 1.1, release 4 (statement 7', self.said())

    def test_a_statement_older_than_the_one_the_unit_keeps_says_nothing_however_good_its_dates(self):
        """A stale copy of the statement must not put the host's judgement back: the newest shown
        is the system's, not the unit's alone."""
        unit = ReleaseUnit(self.held)
        unit.statement = seal.read_statement(self.held, self.statement(9).read_bytes())[0]
        stale = self.statement(7, release=6)        # within its day, and it would stop this archive
        self.assertEqual(self.run_update(unit, self.release(4), current=stale), 0)
        self.assertIn('CURRENT: ', self.said())
        self.assertIn('is statement 7, and this unit keeps statement 9', self.said())
        self.assertIn('AN OLDER ONE', self.said())
        self.assertNotIn('current: list', self.said(), 'nothing of it is said as what is current')
        self.assertNotIn('current', self.verbs(unit))
        self.assertEqual((unit.statement.number, unit.floor), (9, 4))
        # The other way about, the stale copy cannot make a superseded unit look current either.
        newer = keys_list(2, *USUAL, self.NOW)
        unit = ReleaseUnit(self.held)
        unit.statement = seal.read_statement(self.held, self.statement(9, newer).read_bytes())[0]
        self.printed.reset_mock()
        with self.assertRaisesRegex(StepFailed, 'does not take this release'):
            self.run_update(unit, self.release(4), current=self.statement(7))
        self.assertIn('AN OLDER ONE', self.said())
        self.assertEqual(unit.now(), 'behind', 'the unit holds its own line whatever the host was handed')

    def test_another_statement_under_the_number_the_unit_keeps_hard_stops_releases(self):
        unit = ReleaseUnit(self.held)
        unit.statement = seal.read_statement(self.held, self.statement(7).read_bytes())[0]
        for name, options in (('another release', {'release': 6}), ('other dates', {'good_for': 3_600_000}),
                              ('another manifest digest', {'manifest': 'cd' * 32}),
                              ('another sealed timestamp', {'sealed': -30_000, 'good_for': 86_370_000})):
            with self.subTest(name):
                self.printed.reset_mock()
                (self.work / 'current-7.wms2').unlink()
                forked = self.statement(7, **options)
                with self.assertRaisesRegex(StepFailed, 'ANOTHER statement 7 than the one this unit keeps'):
                    self.run_update(unit, self.release(4), current=forked)
                self.assertNotIn('current', self.verbs(unit))
                self.assertEqual((unit.staged, unit.lstaged, unit.running), ('', '', OLD))
                self.assertEqual(unit.floor, 0)
        # Owner's explicit --unsigned build is warned loudly and not locked out.
        self.printed.reset_mock()
        (self.work / 'current-7.wms2').unlink()
        self.assertEqual(self.run_update(unit, unsigned=True, current=self.statement(7, release=6)), 0)
        self.assertIn('ANOTHER statement 7 than the one this unit keeps', self.said())
        self.assertNotIn('current', self.verbs(unit))
        self.assertEqual(unit.running, self.root)

    def test_a_forked_statement_naming_another_list_under_the_held_stamp_hard_stops_releases(self):
        forked_list = keys_list(1, *USUAL[:2], (3, 'release', 'stranger'), self.NOW)
        forked_stmt = self.statement(7, forked_list)
        unit = ReleaseUnit(self.held)
        with self.assertRaisesRegex(StepFailed, 'ANOTHER list 1.1 than the one held: two lists were sealed as one'):
            self.run_update(unit, self.release(4), current=forked_stmt)
        self.assertEqual((unit.staged, unit.lstaged, unit.running), ('', '', OLD))
        # Owner's explicit --unsigned build is warned loudly and not locked out.
        self.printed.reset_mock()
        self.assertEqual(self.run_update(unit, unsigned=True, current=forked_stmt), 0)
        self.assertIn('ANOTHER list 1.1 than the one held', self.said())
        self.assertEqual(unit.running, self.root)

    def test_malformed_current_statement_number_in_unit_status_raises_step_failed(self):
        unit = ReleaseUnit(self.held)
        orig_call = unit.call

        def corrupt_status(command, data=None, timeout=120):
            code, text = orig_call(command, data, timeout)
            if command.startswith('sh -s -- status'):
                text = text.replace('current_statement=\n', 'current_statement=corrupt\n')
            return code, text
        unit.call = corrupt_status
        with self.assertRaisesRegex(StepFailed, 'current statement number does not read'):
            self.run_update(unit, self.release(4), current=self.statement(7))

    def test_transfer_failure_after_staging_loader_cancels_the_staged_loader(self):
        unit = ReleaseUnit(None)
        orig_call = unit.call

        def fail_root_transfer(command, data=None, timeout=120):
            if f'cat > {remote.STAGING}.part' in command:
                return 1, 'no space left on device'
            return orig_call(command, data, timeout)
        unit.call = fail_root_transfer
        with self.assertRaisesRegex(StepFailed, 'the rootfs image did not reach the unit'):
            self.run_update(unit, self.plain)
        self.assertIn('cancel', self.verbs(unit))
        self.assertEqual((unit.staged, unit.lstaged), ('', ''))

    def test_an_archive_older_than_the_current_release_is_not_sent(self):
        unit = ReleaseUnit(self.held)
        with self.assertRaisesRegex(StepFailed, 'the archive is release 4, and release 6 is current'):
            self.run_update(unit, self.release(4), current=self.statement(7, release=6))
        self.assertEqual((unit.staged, unit.lstaged, unit.running), ('', '', OLD))
        rel6 = self.release(6)
        self.assertEqual(self.run_update(unit, rel6, current=self.statement(8, archive=rel6)), 0)
        unit = ReleaseUnit(self.held)
        self.assertEqual(self.run_update(unit, self.release(9), current=self.statement(7, release=6)), 0,
                         'a release newer than the statement knows of is no older than current')
        self.assertIn('newer than release 6', self.said())

    def test_another_release_under_the_current_number_is_not_sent(self):
        unit = ReleaseUnit(self.held)
        rel4 = self.release(4)
        with self.assertRaisesRegex(StepFailed, 'ANOTHER release 4 than the one the statement of what is current names'):
            self.run_update(unit, rel4, current=self.statement(7, release=4, manifest='cd' * 32))
        self.assertEqual((unit.staged, unit.lstaged, unit.running), ('', '', OLD))

    def test_a_unit_whose_list_is_superseded_is_given_the_list_or_nothing(self):
        newer = keys_list(2, *USUAL[:2], (3, 'release', 'stranger'), self.NOW)     # the primary key is dropped
        unit = ReleaseUnit(self.held)
        with self.assertRaisesRegex(StepFailed, 'list 1.2 is current, and this unit holds list 1.1.*superseded'):
            self.run_update(unit, self.release(4), current=self.statement(7, newer))
        self.assertEqual((unit.staged, unit.lstaged, unit.running), ('', '', OLD), 'nothing sealed by the dropped key is sent')
        self.assertEqual(unit.statement.number, 7, 'and the unit has been shown: it now refuses by itself')
        code, said = remote.tool(unit, 'release', remote.RELEASE_STAGING)
        self.assertEqual(code, 1)
        # A release that carries the list brings the unit up to it, and is judged by the new keys.
        turn = self.turn(newer, 6)
        rel5 = self.release(5, self.sign_stranger, [turn])
        self.assertEqual(self.run_update(unit, rel5, current=self.statement(8, newer, archive=rel5)), 0)
        self.assertEqual((unit.held.label, unit.floor, unit.now()), ('1.2', 5, 'current'))

    def test_a_build_of_the_owners_goes_to_a_superseded_unit_on_the_owners_word(self):
        newer = keys_list(2, *USUAL, self.NOW)
        unit = ReleaseUnit(self.held)
        self.assertEqual(self.run_update(unit, unsigned=True, current=self.statement(7, newer)), 0)
        self.assertIn('CURRENT: list 1.2 is current and this unit holds 1.1; this is a build of your own', self.said())
        self.assertEqual(unit.running, self.root)

    def test_a_statement_out_of_date_is_said_loudly_and_stops_nothing(self):
        newer = keys_list(2, *USUAL, self.NOW)
        for name, options, word in (('expired', {'sealed': -2 * 86_400_000}, 'THE STATEMENT IS OUT OF DATE'),
                                    ('from the future', {'sealed': 3_600_000}, 'THE CLOCK OR THE STATEMENT IS WRONG')):
            with self.subTest(name):
                unit = ReleaseUnit(self.held)
                unit.knows_statements = False           # so that only the host's own judgement is seen here
                self.printed.reset_mock()
                self.assertEqual(self.run_update(unit, self.release(4), current=self.statement(7, newer, release=9, **options)), 0)
                self.assertIn('CURRENT: ', self.said())
                self.assertIn(word, self.said())
                self.assertEqual((unit.running, unit.floor), (self.root, 4))

    def test_an_out_of_date_statement_is_still_shown_to_the_unit_which_has_no_clock(self):
        newer = keys_list(2, *USUAL, self.NOW)
        unit = ReleaseUnit(self.held)
        with self.assertRaisesRegex(StepFailed, 'does not take this release'):
            self.run_update(unit, self.release(4), current=self.statement(7, newer, sealed=-2 * 86_400_000))
        self.assertEqual(unit.now(), 'behind', 'that a newer list exists does not stop being true')

    def test_no_statement_or_one_that_says_nothing_to_this_unit_is_said_and_stops_nothing(self):
        other = keys_list(1, *USUAL, (12, 'timestamp', 'someone-elses'))
        self.signers[12] = seal.signer(bytes((12,)) * 32)[1]
        missing, garbage = self.work / 'absent.wms2', self.work / 'garbage.wms2'
        garbage.write_bytes(b'not a statement')
        older = keys_list((2, 1), *USUAL, self.NOW)
        cases = (('none asked for', None, 'NOTHING WAS ASKED', self.held),
                 ('not there', missing, 'COULD NOT BE HAD', self.held),
                 ('not one', garbage, 'SAYS NOTHING TO THIS UNIT', self.held),
                 ("another key's", self.statement(7, other, by=12), 'SAYS NOTHING TO THIS UNIT', self.held),
                 ('a release key sealed it', self.statement(8, by=1), 'SAYS NOTHING TO THIS UNIT', self.held),
                 ('of a list the unit has moved past', self.statement(9), 'OUT OF DATE and says nothing', older))
        for name, where, word, held in cases:
            with self.subTest(name):
                unit = ReleaseUnit(held)
                self.printed.reset_mock()
                self.assertEqual(self.run_update(unit, self.release(4), current=where), 0)
                self.assertIn('CURRENT: ', self.said())
                self.assertIn(word, self.said())
                self.assertIsNone(unit.statement)
                self.assertEqual(unit.floor, 4)

    def test_a_unit_that_was_never_keyed_is_asked_nothing_about_what_is_current(self):
        unit = ReleaseUnit(None)
        self.assertEqual(self.run_update(unit, self.plain, current=self.statement(7)), 0)
        self.assertNotIn('urrent', self.said().replace('already current', ''))

    def test_a_unit_on_a_root_from_before_statements_is_judged_by_the_host_alone(self):
        unit = ReleaseUnit(self.held)
        unit.knows_statements = False
        with self.assertRaisesRegex(StepFailed, 'release 6 is current'):
            self.run_update(unit, self.release(4), current=self.statement(7, release=6))
        self.assertNotIn('current', self.verbs(unit))

    def test_the_statement_comes_from_a_file_or_a_web_address_and_says_nothing_of_the_unit(self):
        sealed = self.statement(7).read_bytes()
        self.assertEqual(remote.fetch_statement(self.work / 'current-7.wms2'), (sealed, None))
        asked = []

        class Answer:
            def __enter__(self): return self
            def __exit__(self, *exc): return False
            def read(self, most): return sealed[:most]

        def opener(request, timeout):
            asked.append((request.full_url, dict(request.header_items()), request.data, request.get_method()))
            return Answer()
        self.assertEqual(remote.fetch_statement('https://example.org/w1700k/current.wms2', opener=opener), (sealed, None))
        self.assertEqual(asked, [('https://example.org/w1700k/current.wms2', {'User-agent': 'w1700k-sdr'}, None, 'GET')])

        def refuses(request, timeout):
            raise urllib.error.URLError('no route')
        self.assertEqual(remote.fetch_statement('http://example.org/x', opener=refuses)[0], None)
        big = self.work / 'big.wms2'
        big.write_bytes(bytes(remote.STATEMENT_MOST + 1))
        self.assertIn('not a statement', remote.fetch_statement(big)[1])
        self.assertIsNone(remote.fetch_statement(self.work / 'nothing-here')[0])

    def test_flash_cli_rejects_explicit_current_for_single_part_modes(self):
        import subprocess
        result = subprocess.run([sys.executable, str(ROOT / 'init/flash'), '--rootfs', '--ssh',
                                 '--current', '/tmp/current.wms2'], capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('--current is only used with --bundle or --ssh', result.stderr)

    def test_flash_cli_rejects_unsigned_on_serial_paths(self):
        import subprocess
        for flag in ('--rootfs', '--loader', '--system'):
            with self.subTest(flag):
                result = subprocess.run([sys.executable, str(ROOT / 'init/flash'), flag, '--unsigned'],
                                        capture_output=True, text=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('--unsigned is only used over the network', result.stderr)

    def test_ci_report_fails_on_forbidden_crypto_skips(self):
        import json
        import subprocess
        log = self.work / 'check.log'
        log.write_text('ok\n')
        report_path = self.work / 'report.json'
        report = {
            'total': 1, 'seconds': 0.1, 'counts': {'passed': 0, 'failed': 0, 'error': 0, 'skipped': 1},
            'modules': [{'name': 'test_release', 'about': '', 'seconds': 0.1,
                         'counts': {'passed': 0, 'failed': 0, 'error': 0, 'skipped': 1},
                         'tests': [{'group': 'Signing', 'name': 'test_x', 'outcome': 'skipped',
                                    'detail': 'signing takes the Python package `cryptography` or PyNaCl',
                                    'seconds': 0.0}]}],
        }
        report_path.write_text(json.dumps(report))
        bad = subprocess.run([sys.executable, str(ROOT / 'tools/ci_report.py'),
                              '--fail-on-skip', 'cryptography', str(log), str(report_path)],
                             capture_output=True, text=True)
        self.assertEqual(bad.returncode, 1)
        self.assertIn('unexpected skipped tests', bad.stdout)
        ok = subprocess.run([sys.executable, str(ROOT / 'tools/ci_report.py'),
                             '--fail-on-skip', 'some-other-reason', str(log), str(report_path)],
                            capture_output=True, text=True)
        self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)


if __name__ == '__main__':
    unittest.main()
