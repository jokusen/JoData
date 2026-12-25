"""Opt-in JoData HDD roles. Root provisions; the existing owner only observes.

No mount/loop mutation, no fallback on failed activation. The provisioning
contract in V7-REPORT.md is part of the trust boundary.
"""
from dataclasses import dataclass
import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct
import subprocess

GIB = 1024**3
HEADROOM = 1536 * 1024**2
OUTER = Path('/mnt/jodata-500')
STORE = Path('/mnt/jodata-store/store')
SCRATCH = Path('/mnt/jodata-scratch/work')
CONFIG_DIR = Path('/etc/jodata-store-role')
RECEIPT = Path('/run/jodata-store-role-v7.json')
HEX = re.compile(r'[0-9a-f]{64}')


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def secure_directory(path):
    """All ancestors must be root-owned and non-writable by non-root."""
    for directory in (path, *path.parents):
        st = directory.lstat()
        need(stat.S_ISDIR(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o022,
             'ROLE_UNTRUSTED_ANCESTOR')


def strict_json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            need(key not in result, 'ROLE_DUPLICATE_KEY')
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=pairs)


def trusted_json(path, limit):
    secure_directory(path.parent)
    before = path.lstat()
    need(stat.S_ISREG(before.st_mode) and before.st_uid == 0 and before.st_nlink == 1
         and not before.st_mode & 0o022 and 0 < before.st_size <= limit, 'ROLE_UNTRUSTED_FILE')
    def identity(st):
        return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, 'rb') as stream:
        need(identity(os.fstat(stream.fileno())) == identity(before), 'ROLE_FILE_CHANGED')
        raw = stream.read(limit+1)
        need(len(raw) == before.st_size and identity(os.fstat(stream.fileno())) == identity(before),
             'ROLE_FILE_CHANGED')
    need(identity(path.lstat()) == identity(before), 'ROLE_FILE_CHANGED')
    return strict_json(raw), hashlib.sha256(raw).hexdigest()


UUID = re.compile(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}')


def layout(config):
    """Only the root-owned activation file supplies local device identities."""
    d = config.get('layout')
    need(type(d) is dict and set(d) == {'outer_uuid','outer_serial','backing_directory','store_uuid','scratch_uuid','legacy_store'}, 'ROLE_LAYOUT_REQUIRED')
    uuids = [d[k] for k in ('outer_uuid','store_uuid','scratch_uuid')]
    need(all(type(v) is str and UUID.fullmatch(v) for v in uuids) and len(set(uuids)) == 3, 'ROLE_LAYOUT_UUID')
    need(type(d['outer_serial']) is str and re.fullmatch(r'[A-Za-z0-9._-]{1,128}',d['outer_serial']), 'ROLE_LAYOUT_SERIAL')
    path=d['backing_directory']
    need(type(path) is str and len(path)<=512 and path not in ("",".","..") and str(Path(path))==path and not Path(path).is_absolute() and all(re.fullmatch(r'[A-Za-z0-9_.-]+',v) and v not in ('.','..') for v in Path(path).parts), 'ROLE_LAYOUT_BACKINGS')
    legacy=d['legacy_store']
    need(type(legacy) is str and len(legacy)<=1024 and Path(legacy).is_absolute() and str(Path(legacy))==legacy and '..' not in Path(legacy).parts and Path(legacy).name=='JoData-Projektsicherungen' and not any(ord(v)<32 for v in legacy), 'ROLE_LAYOUT_LEGACY')
    need(not any(Path(legacy)==v or v in Path(legacy).parents for v in (OUTER,STORE.parent,SCRATCH.parent)), 'ROLE_LAYOUT_LEGACY')
    return d


def configuration():
    secure_directory(CONFIG_DIR.parent)
    try:
        CONFIG_DIR.lstat()
    except FileNotFoundError:
        return None  # The root-controlled directory is the persistent opt-in latch.
    config, digest = trusted_json(CONFIG_DIR/'activation.json', 16384)
    need(type(config) is dict and config.get('schema') == 'jodata-hdd-activation-v7' and config.get('mode') == 'hdd'
         and type(config.get('copy_manifest_sha256')) is str and HEX.fullmatch(config['copy_manifest_sha256'])
         and config.get('approval') == 'owner-cutover-approved'
         and isinstance(config.get('frozen_manifest_sha256'), str) and HEX.fullmatch(config['frozen_manifest_sha256'])
         and type(config.get('owner_uid')) is int and config['owner_uid'] > 0
         and isinstance(config.get('generation'), str) and HEX.fullmatch(config['generation'])
         and isinstance(config.get('legacy_index_sha256'), str) and HEX.fullmatch(config['legacy_index_sha256']),
         'ROLE_ACTIVATION_REQUIRED')
    proofs = config.get('proofs')
    need(type(proofs) is dict and set(proofs) == {'source_restore', 'destination_restore', 'independent_restore', 'rollback', 'protected_layout'}
         and all(isinstance(h, str) and HEX.fullmatch(h) for h in proofs.values()), 'ROLE_CUTOVER_PROOFS')
    names = config.get('backing_names')
    need(type(names) is list and len(names) == 2 and all(isinstance(n, str) and re.fullmatch(r'[A-Za-z0-9_.-]+', n)
                 and n not in ('.', '..') for n in names) and len(set(names)) == 2, 'ROLE_BACKING_NAMES')
    layout(config)
    return config, digest


def mount_table(raw):
    rows = []
    for line in raw.splitlines():
        left, right = line.split(' - ', 1)
        fields = left.split(); fs, source, options = right.split()
        rows.append(dict(id=int(fields[0]), device=fields[2], root=fields[3],
                         mount=fields[4], options=fields[5].split(','),
                         fs=fs, source=source, super_options=options.split(',')))
    return rows


def mount_at(rows, path):
    found = [r for r in rows if r['mount'] == str(path)]
    need(len(found) == 1, 'ROLE_MOUNT_MISSING_OR_STACKED')
    row = found[0]
    need(row['root'] == '/' and row['fs'] == 'ext4'
         and {'rw', 'nosuid', 'nodev', 'noexec'} <= set(row['options'])
         and 'rw' in row['super_options'], 'ROLE_MOUNT_OPTIONS')
    need(sum(r['device'] == row['device'] for r in rows) == 1
         and not any(r['mount'].startswith(str(path)+'/') for r in rows), 'ROLE_OTHER_MOUNT')
    return row


def unique_mount_id(path):
    # Linux statx STATX_MNT_ID_UNIQUE (6.8+), unlike mountinfo IDs it cannot
    # be recycled within a boot. Fail closed if unavailable.
    buffer = ctypes.create_string_buffer(256)
    libc = ctypes.CDLL(None, use_errno=True)
    statx = getattr(libc, 'statx', None)
    need(statx is not None, 'ROLE_STATX_UNAVAILABLE')
    statx.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_uint, ctypes.c_void_p]
    statx.restype = ctypes.c_int
    flag = 0x4000
    if statx(-100, os.fsencode(path), 0x100, flag, buffer) != 0:
        raise OSError(ctypes.get_errno(), 'ROLE_STATX')
    need(struct.unpack_from('=I', buffer, 0)[0] & flag, 'ROLE_UNIQUE_MOUNT_ID_UNAVAILABLE')
    return struct.unpack_from('=Q', buffer, 144)[0]


def dev(st_dev):
    return f'{os.major(st_dev)}:{os.minor(st_dev)}'


def command(*args):
    return subprocess.check_output(args, text=True, timeout=5).strip()


def fs_uuid(mount):
    return command('/usr/bin/findmnt', '-rn', '-M', str(mount), '-o', 'UUID')


def direct_sata_parent(source,device,properties):
    """Conservative direct, non-hotplug SATA admission for permanent V7.
    Physical installation and health qualification remain separate gates.
    """
    need(type(source) is str and re.fullmatch(r"/dev/sd[a-z]+[1-9][0-9]*",source),
         "ROLE_INTERNAL_PARTITION")
    props=properties.splitlines()
    need(all(props.count(v)==1 for v in ("DEVTYPE=partition","ID_BUS=ata","ID_ATA=1")),
         "ROLE_INTERNAL_ATA")
    row=command("/usr/bin/lsblk","-dn","-o","PKNAME,TYPE,MAJ:MIN",source).split()
    need(len(row)==3 and re.fullmatch(r"sd[a-z]+",row[0]) and row[1]=="part"
         and row[2]==device and re.fullmatch("/dev/"+row[0]+r"[1-9][0-9]*",source),
         "ROLE_INTERNAL_PARENT")
    parent="/dev/"+row[0]
    need(command("/usr/bin/lsblk","-dn","-o","TYPE,TRAN,HOTPLUG",parent).split()==["disk","sata","0"],
         "ROLE_INTERNAL_SATA_REQUIRED")
    root=command("/usr/bin/findmnt","-rn","-M","/","-o","SOURCE")
    need(re.fullmatch(r"/dev/(?:sd[a-z]+[1-9][0-9]*|nvme[0-9]+n[0-9]+p[1-9][0-9]*)",root),
         "ROLE_ROOT_PARENT_UNKNOWN")
    root_row=command("/usr/bin/lsblk","-dn","-o","PKNAME,TYPE",root).split()
    need(len(root_row)==2 and re.fullmatch(r"(?:sd[a-z]+|nvme[0-9]+n[0-9]+)",root_row[0])
         and root_row[1]=="part" and "/dev/"+root_row[0]!=parent,
         "ROLE_PHYSICAL_SOURCE_SEPARATION")
    need(re.fullmatch("/dev/"+root_row[0]+(r"p[1-9][0-9]*" if root_row[0].startswith("nvme")
         else r"[1-9][0-9]*"),root),"ROLE_ROOT_PARENT_UNKNOWN")
    return parent


def observed(config):
    """Read live owner-visible identities. Root's loop inode proof is separate."""
    d = layout(config)
    backings=OUTER/d['backing_directory']
    roles=((STORE,d['store_uuid'],100*GIB),(SCRATCH,d['scratch_uuid'],16*GIB))
    rows = mount_table(Path('/proc/self/mountinfo').read_text())
    outer = mount_at(rows, OUTER)
    secure_directory(backings)
    need(dev(OUTER.stat().st_dev) == outer['device'] and fs_uuid(OUTER) == d['outer_uuid'],
         'ROLE_OUTER_DEVICE')
    properties=command('/usr/bin/udevadm', 'info', '-q', 'property', '-n', outer['source'])
    need(properties.splitlines().count('ID_SERIAL_SHORT='+d['outer_serial'])==1,'ROLE_OUTER_SERIAL')
    outer['physical_parent']=direct_sata_parent(outer['source'],outer['device'],properties)
    outer['transport']='sata'
    outer['unique_id'] = unique_mount_id(OUTER)
    outer['uuid'] = d['outer_uuid']
    outer['serial'] = d['outer_serial']
    result = {'outer': outer, 'roles': []}
    for (workspace, uuid, size), name in zip(roles, config['backing_names']):
        mount = workspace.parent
        row = mount_at(rows, mount)
        secure_directory(mount)
        row['unique_id'] = unique_mount_id(mount)
        need(re.fullmatch(r'/dev/loop[0-9]+', row['source']) and fs_uuid(mount) == uuid,
             'ROLE_LOOP_OR_UUID')
        backing = backings/name
        b = backing.lstat()
        need(stat.S_ISREG(b.st_mode) and b.st_uid == 0 and stat.S_IMODE(b.st_mode) == 0o600
             and b.st_nlink == 1 and b.st_size == size and b.st_blocks*512 >= size
             and dev(b.st_dev) == outer['device'], 'ROLE_BACKING_ALLOCATION')
        loop = Path('/sys/class/block')/Path(row['source']).name
        need((loop/'dev').read_text().strip() == row['device']
             and (loop/'loop/backing_file').read_text().rstrip('\n') == str(backing)
             and (loop/'loop/offset').read_text().strip() == '0'
             and (loop/'loop/sizelimit').read_text().strip() in ('0', str(size))
             and int((loop/'size').read_text())*512 == size
             and (loop/'ro').read_text().strip() == '0', 'ROLE_LOOP_GEOMETRY')
        # Reject a second loop attachment of the same protected backing path.
        attached = []
        for candidate in Path('/sys/class/block').glob('loop*/loop/backing_file'):
            if candidate.read_text().rstrip('\n') == str(backing):
                attached.append(candidate.parent.parent.name)
        need(attached == [loop.name], 'ROLE_LOOP_NOT_UNIQUE')
        w = workspace.lstat()
        need(stat.S_ISDIR(w.st_mode) and w.st_uid == config['owner_uid']
             and stat.S_IMODE(w.st_mode) == 0o700 and dev(w.st_dev) == row['device']
             and unique_mount_id(workspace) == row['unique_id'], 'ROLE_WORKSPACE')
        result['roles'].append(dict(mount=row, uuid=uuid, backing=str(backing), backing_dev=dev(b.st_dev),
                                    backing_inode=b.st_ino, backing_bytes=size, workspace=str(workspace),
                                    workspace_device=dev(w.st_dev), workspace_inode=w.st_ino,
                                    workspace_uid=w.st_uid))
    devices = [outer['device'], *(r['mount']['device'] for r in result['roles'])]
    need(len(set(devices)) == 3 and dev(Path('/').stat().st_dev) not in devices, 'ROLE_SOURCE_SEPARATION')
    return result


def boot_binding():
    return dict(boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                mount_namespace=os.stat('/proc/self/ns/mnt').st_ino)


def root_receipt():
    """Root-only read-only receipt builder (never called by the owner).

    Print/atomically publish the returned record via a separately approved
    root preparation procedure while holding the existing owner lock.
    """
    need(os.geteuid() == 0, 'ROLE_ROOT_ATTESTATION_REQUIRED')
    configured = configuration()
    need(configured is not None, 'ROLE_ACTIVATION_REQUIRED')
    config, config_hash = configured
    index, index_hash = trusted_json(CONFIG_DIR/'legacy-index.json', 8*1024**2)
    need(index_hash == config['legacy_index_sha256'] and type(index) is dict
         and index.get('copy_manifest_sha256') == config['copy_manifest_sha256']
         and index.get('frozen_manifest_sha256') == config['frozen_manifest_sha256'], 'ROLE_LEGACY_INDEX')
    live = observed(config)
    # Unlike the ordinary owner, root must see kernel backing inode and device.
    # Check all attached loops, including possible aliases of the same inode.
    output = command('/usr/bin/losetup', '--list', '--noheadings', '--raw',
                     '--output', 'NAME,BACK-INO,BACK-MAJ:MIN')
    loops = [line.split() for line in output.splitlines()]
    need(all(len(line) == 3 for line in loops), 'ROLE_KERNEL_BACKING_FIELDS')
    for row in live['roles']:
        match = [line[0] for line in loops if line[1:] == [str(row['backing_inode']), row['backing_dev']]]
        need(match == [row['mount']['source']], 'ROLE_KERNEL_BACKING_IDENTITY')
    need(available(OUTER) >= 50*GIB, 'ROLE_OUTER_RESERVE')
    need(observed(config) == live and configuration() == configured, 'ROLE_ACTIVATION_CHANGED')
    return dict(schema='jodata-hdd-boot-v7', config_sha256=config_hash, **boot_binding(),
                kernel_backing_verified=True, live=live)


@dataclass(frozen=True)
class Active:
    generation: str
    index_hash: str
    frozen_manifest_hash: str
    copy_manifest_hash: str
    legacy_store: str


def verify_receipt(config, config_hash, receipt, boot, live, uid):
    need(type(receipt) is dict and uid == config['owner_uid'] and receipt == dict(schema='jodata-hdd-boot-v7',
         config_sha256=config_hash, **boot, kernel_backing_verified=True, live=live)
         and receipt.get('kernel_backing_verified') is True, 'ROLE_RECEIPT_MISMATCH')
    return Active(config['generation'], config['legacy_index_sha256'], config['frozen_manifest_sha256'], config['copy_manifest_sha256'], layout(config)['legacy_store'])


def available(path):
    fs = os.statvfs(path)
    return fs.f_bavail*fs.f_frsize


def active():
    configured = configuration()
    if configured is None:
        return None
    config, digest = configured
    receipt, _ = trusted_json(RECEIPT, 65536)
    result = verify_receipt(config, digest, receipt, boot_binding(), observed(config), os.getuid())
    need(available(OUTER) >= 50*GIB, 'ROLE_OUTER_RESERVE')
    # Detect a config/receipt replacement during observation.
    need(configuration() == configured and trusted_json(RECEIPT, 65536)[0] == receipt,
         'ROLE_ACTIVATION_CHANGED')
    return result


def require(store):
    current = active()
    need(current is not None and Path(store) == STORE, 'ROLE_NOT_ACTIVE')
    return current


def capacity(path, gross, peak, headroom=HEADROOM):
    need(type(peak) is int and peak >= 0, 'ROLE_INVALID_PEAK')
    fs = os.statvfs(path)
    total = fs.f_blocks*fs.f_frsize
    used = (fs.f_blocks-fs.f_bfree)*fs.f_frsize
    free = fs.f_bavail*fs.f_frsize
    need(0 < total <= gross and 0 <= used <= total and 0 <= free <= total-used,
         'ROLE_FILESYSTEM_CAPACITY')
    ceiling = min(total, gross)-headroom
    return dict(allowed=used+peak <= ceiling and free >= headroom+peak and fs.f_favail > 0,
                store_used_bytes=used, store_ceiling_bytes=ceiling, additional_peak_bytes=peak,
                store_shortfall_bytes=max(0, used+peak-ceiling),
                disk_shortfall_bytes=max(0, headroom+peak-free))


def legacy_git(store, index, row):
    """Translate only the original absolute Git receipt path, via a pinned index."""
    import project_backup_store as cas
    current = require(store)
    raw = row['file']
    need(isinstance(raw, str), 'ROLE_LEGACY_PATH')
    path = Path(raw)
    relative = Path('git')/str(index)/path.name
    need(type(index) is int and index >= 0 and re.fullmatch(r'[0-9a-f]{64}\.bundle', path.name)
         and raw in (str(Path(current.legacy_store)/relative), str(STORE/relative))
         and row.get('restore_verified') is True and isinstance(row.get('sha256'), str)
         and HEX.fullmatch(row['sha256']), 'ROLE_LEGACY_PATH')
    expected_size = None
    if path == Path(current.legacy_store)/relative:
        data, digest = trusted_json(CONFIG_DIR/'legacy-index.json', 8*1024**2)
        need(digest == current.index_hash and type(data) is dict and data.get('copy_manifest_sha256') == current.copy_manifest_hash
             and data.get('frozen_manifest_sha256') == current.frozen_manifest_hash
             and type(data.get('files')) is dict, 'ROLE_LEGACY_MANIFEST_BINDING')
        entry = data['files'].get(relative.as_posix())
        need(type(entry) is dict and set(entry) == {'size', 'sha256'}
             and type(entry['size']) is int and entry['size'] >= 0
             and entry['sha256'] == row['sha256'], 'ROLE_LEGACY_MANIFEST_BINDING')
        expected_size = entry['size']
    target = cas._physical(STORE/relative)
    initial = target.lstat()
    need(stat.S_ISREG(initial.st_mode) and initial.st_dev == STORE.stat().st_dev
         and (expected_size is None or initial.st_size == expected_size), 'ROLE_LEGACY_FILE_IDENTITY')
    sha, size = cas._digest(target, expected=cas._identity(initial))
    need(sha == row['sha256'] and size == initial.st_size, 'ROLE_LEGACY_HASH')
    return target
