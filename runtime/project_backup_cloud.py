"""Private immutable Drive packs. A receipt requires full download AND restore."""
import argparse
import configparser
import gzip
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile
import time
from urllib.parse import urlencode
from urllib.request import HTTPRedirectHandler, Request, build_opener
import project_backup_store as cas
import rclone_jodata_oauth as oauth

MAX_BYTES = 2 * 1024 ** 3
MAX_MANIFEST = 32 * 1024 ** 2
FIELDS = 'id,mimeType,trashed,shared,ownedByMe,driveId,permissions(type,role)'
API = 'https://www.googleapis.com/drive/v3/files'


class ResourceLimit(ValueError):
    pass


def manifest_data(raw):
    data = json.loads(raw)
    if (not isinstance(data, dict) or data.get('schema') != 'jodata-project-cas-v1' or data.get('restore_verified') is not True
            or not re.fullmatch(r'[A-Za-z0-9_-]+', data.get('project', ''))
            or not re.fullmatch(r'[0-9a-f]{32}', data.get('generation', ''))):
        raise ValueError('MANIFEST_REJECTED')
    cas._validate_entries(data['files'])
    sizes = {}
    for row in data['files']:
        if row['sha256'] in sizes and sizes[row['sha256']] != row['size']:
            raise ValueError('INCONSISTENT_OBJECT_SIZE')
        sizes[row['sha256']] = row['size']
    if len(data['files']) > 200000 or sum(r['size'] for r in data['files']) > MAX_BYTES:
        raise ResourceLimit('PACK_BUDGET_EXCEEDED')
    return data, sizes


def verify_pack(pack):
    pack = cas._physical(Path(pack))
    with tempfile.TemporaryDirectory(prefix='.cloud-restore-', dir=pack.parent) as tmp:
        root = cas._private_dir(Path(tmp))
        objects = cas._private_dir(root / 'objects')
        with tarfile.open(pack, 'r:gz') as archive:
            first = archive.next()
            if not first or first.name != 'MANIFEST.json' or not first.isfile() or first.size > MAX_MANIFEST:
                raise ValueError('PACK_MANIFEST_REJECTED')
            raw = archive.extractfile(first).read(MAX_MANIFEST + 1)
            data, expected = manifest_data(raw)
            needed = sum(expected.values()) + sum(row['size'] for row in data['files'])
            if shutil.disk_usage(pack.parent).free < needed + 5 * 1024 ** 3:
                raise ResourceLimit('RESTORE_SPACE_RESERVE_REQUIRED')
            manifest = root / 'MANIFEST.json'
            cas._write(manifest, raw, immutable=True)
            seen = set()
            for member in archive:
                if member.name == first.name and member.offset == first.offset:
                    continue  # TarFile iteration includes the already-read first member.
                digest = member.name.removeprefix('objects/')
                if (not member.isfile() or member.name != 'objects/' + digest or digest not in expected
                        or digest in seen or member.size != expected[digest]):
                    raise ValueError('PACK_MEMBER_REJECTED')
                destination = objects / digest
                fd = os.open(destination, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                with os.fdopen(fd, 'wb') as output, archive.extractfile(member) as source:
                    shutil.copyfileobj(source, output, 1024 * 1024)
                if cas._digest(destination) != (digest, expected[digest]):
                    raise ValueError('PACK_OBJECT_MISMATCH')
                seen.add(digest)
            if seen != set(expected):
                raise ValueError('PACK_OBJECTS_MISSING')
        result = cas.restore_verify(root, manifest)
    return data, result


def build_pack(store, manifest, output):
    store, manifest, output = (cas._physical(Path(p)) for p in (store, manifest, output))
    manifest.relative_to(store / 'manifests')
    if output.exists():
        raise FileExistsError('PACK_ALREADY_EXISTS')
    raw = manifest.read_bytes()
    if len(raw) > MAX_MANIFEST:
        raise ValueError('MANIFEST_TOO_LARGE')
    data, sizes = manifest_data(raw)
    if shutil.disk_usage(output.parent).free < sum(sizes.values()) + 5 * 1024 ** 3:
        raise ResourceLimit('PACK_SPACE_RESERVE_REQUIRED')
    with tempfile.NamedTemporaryFile(prefix='.cloud-pack-', dir=output.parent, delete=False) as file:
        temporary = Path(file.name)
    try:
        os.chmod(temporary, 0o600)
        with temporary.open('wb') as target, gzip.GzipFile(fileobj=target, mode='wb', filename='', mtime=0) as compressed:
            with tarfile.open(fileobj=compressed, mode='w', format=tarfile.USTAR_FORMAT) as archive:
                def add(name, size, source):
                    member = tarfile.TarInfo(name)
                    member.size, member.mode, member.mtime = size, 0o600, 0
                    archive.addfile(member, source)
                add('MANIFEST.json', len(raw), io.BytesIO(raw))
                for digest, size in sorted(sizes.items()):
                    source = cas._physical(store / 'objects' / digest)
                    if cas._digest(source) != (digest, size):
                        raise ValueError('CAS_OBJECT_MISMATCH')
                    with source.open('rb') as stream:
                        add('objects/' + digest, size, stream)
        verify_pack(temporary)
        with temporary.open('r+b') as stream:
            os.fsync(stream.fileno())
        os.link(temporary, output)  # Atomic no-overwrite publication.
    finally:
        temporary.unlink(missing_ok=True)
    return output


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def http_json(method, url, *, headers=None, data=None, timeout=20):
    try:
        with build_opener(NoRedirect()).open(Request(url, data=data, headers=headers or {}, method=method), timeout=timeout) as response:
            raw = response.read(1024 * 1024 + 1)
        if len(raw) > 1024 * 1024:
            raise ValueError('API_RESPONSE_TOO_LARGE')
        return json.loads(raw)
    except Exception:
        raise ValueError('DRIVE_API_REQUEST_FAILED') from None


def owner_only(folder, *, is_folder=True):
    mime = folder.get('mimeType', '') if isinstance(folder, dict) else ''
    valid_type = mime == 'application/vnd.google-apps.folder' if is_folder else bool(mime and not mime.startswith('application/vnd.google-apps.'))
    if (not isinstance(folder, dict) or not valid_type or folder.get('trashed') is not False
            or folder.get('shared') is not False or folder.get('ownedByMe') is not True or folder.get('driveId')
            or folder.get('permissions') != [{'type': 'user', 'role': 'owner'}]
            or not re.fullmatch(r'[A-Za-z0-9_-]{10,200}', folder.get('id', ''))):
        raise ValueError('PRIVATE_OWNER_ONLY_FOLDER_REQUIRED')
    return folder['id']


def paced_request(request, clock=time.monotonic, sleep=time.sleep):
    next_at = 0.0
    def invoke(*args, **kwargs):
        nonlocal next_at
        wait = max(0.0, next_at - clock())
        if wait:
            sleep(wait)
        next_at = clock() + 1.0
        return request(*args, **kwargs)
    return invoke


def upload(pack, *, config=oauth.CONFIG, run=subprocess.run, request=http_json, seconds=90,
           clock=time.monotonic, sleep=time.sleep):
    config, pack = Path(config), Path(pack)
    if not oauth.ready(config):
        raise ValueError('WAIT_PROOF_OWN_CLIENT')
    deadline = clock() + min(600, max(1, seconds))
    def remaining(limit):
        value = min(limit, deadline - clock())
        if value <= 0:
            raise ValueError('TRANSFER_DEADLINE_EXCEEDED')
        return value
    raw_request = request
    def bounded_request(*args, **kwargs):
        kwargs['timeout'] = remaining(kwargs.get('timeout', 20))
        return raw_request(*args, **kwargs)
    request = paced_request(bounded_request, clock, sleep)
    data, restored = verify_pack(pack)
    original_digest, original_size = cas._digest(Path(pack))
    parser = configparser.ConfigParser(interpolation=None)
    parser.read_string(config.read_text(encoding='utf-8'))
    row = parser[oauth.REMOTE]
    token = json.loads(row['token'])
    response = request('POST', 'https://oauth2.googleapis.com/token',
                       data=urlencode({'client_id': row['client_id'], 'client_secret': row['client_secret'],
                                       'refresh_token': token['refresh_token'], 'grant_type': 'refresh_token'}).encode(),
                       headers={'Content-Type': 'application/x-www-form-urlencoded'}, timeout=remaining(20))
    access = response.get('access_token')
    if not isinstance(access, str) or not access:
        raise ValueError('OAUTH_REFRESH_FAILED')
    headers = {'Authorization': 'Bearer ' + access}
    def api(method, suffix='', body=None, fields=FIELDS):
        url = API + suffix
        url += ('&' if '?' in url else '?') + urlencode({'fields': fields})
        return request(method, url, headers={**headers, 'Content-Type': 'application/json'},
                       data=json.dumps(body).encode() if body is not None else None, timeout=remaining(20))
    def get_folder(ident):
        if not re.fullmatch(r'[A-Za-z0-9_-]{10,200}', ident):
            raise ValueError('ROOT_FOLDER_REQUIRED')
        return owner_only(api('GET', '/' + ident))
    parent = get_folder(row.get('root_folder_id', ''))
    def find(name, ident):
        query = urlencode({'q': f"'{ident}' in parents and name = '{name}' and trashed = false", 'pageSize': 100})
        listing = api('GET', '?' + query, fields=f'nextPageToken,files({FIELDS})')
        found = listing.get('files', [])
        if listing.get('nextPageToken') or not isinstance(found, list) or len(found) > 1:
            raise ValueError('AMBIGUOUS_TARGET')
        return found
    for name in ('JoData-Projektarchive', data['project']):
        folders = find(name, parent)
        if folders:
            parent = owner_only(folders[0])
        else:
            created = api('POST', body={'name': name, 'mimeType': 'application/vnd.google-apps.folder', 'parents': [parent]})
            parent = get_folder(created.get('id', ''))
    filename = data['generation'] + '.tar.gz'
    existing = find(filename, parent)
    prior_id = owner_only(existing[0], is_folder=False) if existing else None
    remote = oauth.REMOTE + ':' + filename
    flags = ['--config', str(config), '--drive-root-folder-id', parent, '--immutable', '--checksum',
             '--tpslimit', '1', '--tpslimit-burst', '1', '--retries', '1', '--low-level-retries', '2',
             '--transfers', '1', '--checkers', '1', '--contimeout', '10s', '--timeout', '30s',
             '--drive-stop-on-upload-limit', '--drive-stop-on-download-limit', '--log-file', os.devnull]
    env = {key: value for key, value in os.environ.items() if not key.startswith('RCLONE_')}
    def transfer(source, destination):
        result = run([oauth.RCLONE, 'copyto', str(source), str(destination), *flags],
                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                     timeout=remaining(90), env=env, check=False)
        if result.returncode:
            raise ValueError('TRANSFER_FAILED')
    transfer(pack, remote)
    get_folder(parent)
    uploaded = find(filename, parent)
    if len(uploaded) != 1:
        raise ValueError('UPLOADED_FILE_MISSING_OR_AMBIGUOUS')
    ident = owner_only(uploaded[0], is_folder=False)
    if prior_id and ident != prior_id:
        raise ValueError('UPLOADED_FILE_ID_CHANGED')
    owner_only(api('GET', '/' + ident), is_folder=False)
    with tempfile.TemporaryDirectory(prefix='.cloud-download-', dir=Path(pack).parent) as tmp:
        os.chmod(tmp, 0o700)
        downloaded = Path(tmp) / 'download.tar.gz'
        transfer(remote, downloaded)
        if cas._digest(downloaded) != (original_digest, original_size):
            raise ValueError('CLOUD_DOWNLOAD_MISMATCH')
        returned, verified = verify_pack(downloaded)
        if returned != data or not verified['verified']:
            raise ValueError('CLOUD_RESTORE_MISMATCH')
    get_folder(parent)
    owner_only(api('GET', '/' + ident), is_folder=False)
    return {'schema': 'jodata-cloud-receipt-v1', 'project': data['project'], 'generation': data['generation'],
            'sha256': original_digest, 'archive_bytes': original_size, 'files': restored['files'],
            'remote_path': f"JoData-Projektarchive/{data['project']}/{data['generation']}.tar.gz",
            'checked_unix': time.time(), 'owner_only_checked': True, 'restore_verified': True,
            'external_verified': True,
            'coverage': 'PARTIAL' if data.get('omissions') else 'REGULAR_FILES_COMPLETE',
            'omission_count': len(data.get('omissions', []))}


def main():
    parser = argparse.ArgumentParser(description='Private selbsttragende JoData-Archive prüfen und übertragen.')
    sub = parser.add_subparsers(dest='action', required=True)
    pack = sub.add_parser('pack')
    for name in ('store', 'manifest', 'output'):
        pack.add_argument(name, type=Path)
    push = sub.add_parser('upload')
    push.add_argument('packfile', type=Path)
    push.add_argument('--receipt', required=True, type=Path)
    push.add_argument('--seconds', default=90, type=int)
    args = parser.parse_args()
    try:
        if args.action == 'pack':
            build_pack(args.store, args.manifest, args.output)
            print('PACK_RESTORE_VERIFIED')
        else:
            if args.receipt.exists():
                raise ValueError('RECEIPT_ALREADY_EXISTS')
            receipt = upload(args.packfile, seconds=args.seconds)
            cas._write(args.receipt, cas._json_bytes(receipt), immutable=True)
            print('CLOUD_DOWNLOAD_AND_RESTORE_VERIFIED')
        return 0
    except ResourceLimit:
        print('WAIT_RESOURCES: Paketgröße oder freier Arbeitsbereich außerhalb der geprüften Grenzen.')
        return 2
    except (OSError, ValueError, KeyError, TypeError, configparser.Error, tarfile.TarError, subprocess.SubprocessError):
        print('WAIT_PROOF: Übertragung oder Wiederherstellungsprüfung nicht bestätigt.')
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
