#!/usr/bin/env python3
"""Controlled migration of the passive DNS reader to a new immutable bundle.

`ansible/dns-ioc.yml` refuses to replace an active profile. This tool installs
a new bundle beside the old one and swaps only the reader unit's ExecStart
path. The producer (`cs-public0-dns.service`), the inline sensor, the state
database, the counters and the original EVE files are not touched; the reader
timer is stopped only for the swap. The old bundle is retained for rollback.

Run on the target host as root, with module copies whose SHA256 pins were
computed by the operator from the reviewed commit:

    python3 -I -B dns_reader_upgrade.py --source DIR --old-reader-sha256 SHA \
        --pin dns_ioc.py=SHA --pin egress_collector.py=SHA --pin egress_model.py=SHA \
        [--old /usr/local/libexec/cs-public0-dns-v2] [--new .../cs-public0-dns-v3] [--apply]

`--rollback` points the unit back to `--old` (the bundle must still exist).
Without `--apply`/`--rollback` the tool only prints its plan.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import time

MODULES = ('dns_ioc.py', 'egress_collector.py', 'egress_model.py')
UNIT = Path('/etc/systemd/system/cs-public0-dns-ioc.service')
TIMER = 'cs-public0-dns-ioc.timer'
SERVICE = 'cs-public0-dns-ioc.service'
STATE = Path('/var/lib/cs-public0-dns')
BUNDLE = re.compile(r'/usr/local/libexec/cs-public0-dns-v[0-9]+\Z')
LIMIT = 256 * 1024


def require(value, message):
    if not value:
        raise SystemExit(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def read(path, root_owned=True):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        s = os.fstat(fd)
        require(stat.S_ISREG(s.st_mode) and s.st_nlink == 1 and s.st_size <= LIMIT
                and not s.st_mode & 0o022, 'unsafe artifact: %s' % path)
        require(not root_owned or s.st_uid == 0, 'artifact not owned by root: %s' % path)
        with os.fdopen(fd, 'rb', closefd=False) as f:
            raw = f.read(LIMIT + 1)
        require(len(raw) == s.st_size, 'artifact changed while reading: %s' % path)
        return raw
    finally:
        os.close(fd)


def ctl(*args):
    return subprocess.run(['systemctl', *args], check=True, capture_output=True,
                          text=True, timeout=20).stdout.strip()


def identity():
    # The producer and the inline sensor must not restart because of this.
    return [ctl('show', u, '-p', 'MainPID', '-p', 'InvocationID', '-p', 'NRestarts')
            for u in ('wd-public0-inline.service', 'cs-public0-dns.service')]


def create(path, raw, mode):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    with os.fdopen(fd, 'wb') as f:
        os.fchmod(f.fileno(), mode)
        os.fchown(f.fileno(), 0, 0)
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())


def replace_unit(expected, replacement):
    """Atomic file swap only; the caller reloads systemd after recording it."""
    candidate = UNIT.parent / '.cs-public0-dns-reader-candidate.service'
    create(candidate, replacement, 0o644)
    try:
        require(read(UNIT) == expected, 'reader unit changed')
        os.replace(candidate, UNIT)
    finally:
        if candidate.exists():
            candidate.unlink()


def switch(unit, replacement, verify):
    """Swap the unit and verify; restore the original unit on any failure.

    The timer is restarted only when the installed file and systemd's loaded
    view agree, so a failed reload never leaves the reader running a
    half-applied unit or silently stopped.
    """
    swapped = False
    try:
        replace_unit(unit, replacement)
        swapped = True
        ctl('daemon-reload')
        verify()
    except BaseException:
        if swapped and read(UNIT) == replacement:
            replace_unit(replacement, unit)
            ctl('daemon-reload')
        raise


def quiesce(timer_active):
    if timer_active:
        ctl('stop', TIMER)
    deadline = time.monotonic() + 20
    while ctl('show', SERVICE, '-p', 'ActiveState', '--value') in {'active', 'activating', 'deactivating'}:
        require(time.monotonic() < deadline, 'reader did not quiesce')
        time.sleep(.2)


def receipt(name, value):
    create(STATE / name, (json.dumps(value, sort_keys=True) + '\n').encode(), 0o600)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--old', default='/usr/local/libexec/cs-public0-dns-v2')
    parser.add_argument('--new', default='/usr/local/libexec/cs-public0-dns-v3')
    parser.add_argument('--source')
    parser.add_argument('--old-reader-sha256')
    parser.add_argument('--pin', action='append', default=[])
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--apply', action='store_true')
    mode.add_argument('--rollback', action='store_true')
    args = parser.parse_args()
    require(os.geteuid() == 0, 'root required')
    require(BUNDLE.fullmatch(args.old) and BUNDLE.fullmatch(args.new) and args.old != args.new,
            'exact bundle paths required')
    require(ctl('show', SERVICE, '-p', 'DropInPaths', '--value') == '', 'reader overrides present')
    unit = read(UNIT)
    old_exec, new_exec = (args.old + '/dns_ioc.py').encode(), (args.new + '/dns_ioc.py').encode()
    timer_active = subprocess.run(['systemctl', 'is-active', '--quiet', TIMER],
                                  timeout=20).returncode == 0
    before = identity()

    if args.rollback:
        require(unit.count(new_exec) == 1 and old_exec not in unit, 'unit does not run the new reader')
        require(all(Path(args.old, n).is_file() for n in MODULES), 'old bundle missing')
        rolled = unit.replace(new_exec, old_exec)
        try:
            quiesce(timer_active)
            switch(unit, rolled, lambda: require(read(UNIT) == rolled and identity() == before,
                                                 'producer or sensor changed during rollback'))
            receipt('reader-rollback-%d.json' % int(time.time()), {
                'status': 'ROLLED_BACK', 'from': args.new, 'to': args.old, 'unix': int(time.time())})
        finally:
            if timer_active:
                ctl('start', TIMER)
        print(json.dumps({'status': 'ROLLED_BACK', 'reader': args.old, 'producer_action': 'NONE'}))
        return 0

    pins = dict(x.split('=', 1) for x in args.pin)
    require(sorted(pins) == sorted(MODULES) and all(re.fullmatch('[0-9a-f]{64}', v) for v in pins.values()),
            'exact module pins required')
    require(args.source and re.fullmatch('[0-9a-f]{64}', args.old_reader_sha256 or ''),
            'source directory and old reader pin required')
    rows = {n: read(Path(args.source, n), root_owned=False) for n in MODULES}
    require(all(sha(rows[n]) == pins[n] for n in MODULES), 'module pins differ')
    if unit.count(new_exec) == 1 and old_exec not in unit:
        require(all(read(Path(args.new, n)) == rows[n] for n in MODULES), 'installed new bundle differs')
        print(json.dumps({'status': 'ALREADY_INSTALLED', 'reader': args.new}))
        return 0
    require(unit.count(old_exec) == 1 and new_exec not in unit, 'unexpected installed reader unit')
    require(sha(read(Path(args.old, 'dns_ioc.py'))) == args.old_reader_sha256, 'old reader differs')
    require(not Path(args.new).exists() and not Path(args.new).is_symlink(), 'new bundle exists; inspect')
    require(timer_active, 'reader timer inactive')
    new_unit = unit.replace(old_exec, new_exec)
    plan = {'status': 'PLAN', 'old': args.old, 'new': args.new, 'unit_sha256': sha(unit),
            'new_unit_sha256': sha(new_unit), 'pins': pins, 'producer_action': 'NONE',
            'history_reset': False}
    if not args.apply:
        print(json.dumps(plan, sort_keys=True))
        return 0

    def verify():
        require(read(UNIT) == new_unit and identity() == before, 'upgrade readback changed')
        require(all(read(Path(args.new, n)) == rows[n] for n in MODULES), 'installed bundle differs')

    try:
        # Inside try: a reader that does not quiesce must not leave the timer stopped.
        quiesce(True)
        require(read(UNIT) == unit and identity() == before, 'reader/sensor changed while quiescing')
        # Per-attempt name: a failed attempt must not block a later retry.
        receipt('reader-upgrade-%s-%d.json' % (Path(args.new).name, int(time.time())),
                {**plan, 'status': 'INTENT', 'unix': int(time.time())})
        Path(args.new).mkdir(mode=0o755)
        # Explicit mode/owner: an operator umask must not hide the bundle.
        os.chmod(args.new, 0o755)
        os.chown(args.new, 0, 0)
        for n in MODULES:
            create(Path(args.new, n), rows[n], 0o644)
        switch(unit, new_unit, verify)
    finally:
        if read(UNIT) in (unit, new_unit):
            ctl('start', TIMER)
    print(json.dumps({'status': 'INSTALLED', 'reader': args.new, 'producer_action': 'NONE',
                      'history_reset': False}))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
