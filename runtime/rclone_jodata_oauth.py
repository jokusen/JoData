#!/usr/bin/env python3
"""Local-only Desktop OAuth import; never reads the existing rclone.conf."""
import argparse
import configparser
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
from urllib.parse import urlsplit

from jodata_core.site_config import local as _site_config
_SITE = _site_config()
_WORKER = _SITE["worker"]

CONFIG = Path(_WORKER["oauth_config"])
RCLONE = _WORKER["oauth_rclone"]
ROOT_ID = _WORKER["drive_root_id"]
REMOTE = 'jodata-drive'


def load_client(path):
    with Path(path).open('rb') as stream:
        raw = stream.read(65537)
    if len(raw) > 65536:
        raise ValueError('CLIENT_REJECTED')
    data = json.loads(raw)
    if not isinstance(data, dict) or 'web' in data:
        raise ValueError('DESKTOP_CLIENT_REQUIRED')
    client = data.get('installed')
    if not isinstance(client, dict):
        raise ValueError('DESKTOP_CLIENT_REQUIRED')
    cid, secret = client.get('client_id'), client.get('client_secret')
    if (not isinstance(cid, str) or not re.fullmatch(r'[A-Za-z0-9_-]+\.apps\.googleusercontent\.com', cid)
            or not isinstance(secret, str) or not re.fullmatch(r'[A-Za-z0-9_-]{8,256}', secret)):
        raise ValueError('CLIENT_REJECTED')
    for key, host in [('auth_uri', 'accounts.google.com'), ('token_uri', 'oauth2.googleapis.com')]:
        if key in client:
            if not isinstance(client[key], str):
                raise ValueError('ENDPOINT_REJECTED')
            uri = urlsplit(client[key])
            if (uri.scheme != 'https' or uri.netloc != host or uri.username or uri.fragment
                    or uri.query or not uri.path.startswith('/')):
                raise ValueError('ENDPOINT_REJECTED')
    return cid, secret


def private(path, directory=False):
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode) or not (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)):
        raise ValueError('PRIVATE_PATH_REQUIRED')
    if os.name == 'posix' and (info.st_uid != os.getuid() or info.st_mode & 0o077):
        raise ValueError('PRIVATE_PATH_REQUIRED')
    return info


def fingerprint(path):
    try:
        info = private(path)
        return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns
    except FileNotFoundError:
        return None


def ready(path=CONFIG):
    """Offline shape/presence check, not a network or upload authorization."""
    try:
        private(path.parent, directory=True)
        private(path)
        parser = configparser.ConfigParser(interpolation=None)
        parser.read_string(path.read_text(encoding='utf-8'))
        row = parser[REMOTE]
        token = json.loads(row.get('token', '{}'))
        return bool(parser.sections() == [REMOTE] and row.get('type') == 'drive'
                    and row.get('scope') == 'drive' and row.get('client_id')
                    and row.get('client_secret') and isinstance(token, dict)
                    and isinstance(token.get('access_token'), str) and token['access_token']
                    and isinstance(token.get('refresh_token'), str) and token['refresh_token'])
    except (OSError, ValueError, KeyError, configparser.Error):
        return False


def configure(client_path, *, config=CONFIG, root_id=ROOT_ID, rclone=RCLONE, run=subprocess.run):
    cid, secret = load_client(client_path)
    if not re.fullmatch(r'[A-Za-z0-9_-]{10,200}', root_id):
        raise ValueError('ROOT_REJECTED')
    config.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    private(config.parent, directory=True)
    previous = fingerprint(config)
    fd, name = tempfile.mkstemp(prefix='.jodata-oauth-', suffix='.conf', dir=config.parent)
    candidate = Path(name)
    try:
        os.chmod(candidate, 0o600)
        with os.fdopen(fd, 'w', encoding='utf-8') as stream:
            parser = configparser.ConfigParser(interpolation=None)
            parser[REMOTE] = {'type': 'drive', 'scope': 'drive', 'client_id': cid,
                              'client_secret': secret, 'root_folder_id': root_id}
            parser.write(stream)
            stream.flush()
            os.fsync(stream.fileno())
        env = {k: v for k, v in os.environ.items() if not k.startswith('RCLONE_')}
        result = run([str(rclone), 'config', 'reconnect', REMOTE + ':', '--config', str(candidate),
                      '--auto-confirm', '--ask-password=false', '--log-file', os.devnull],
                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                     timeout=120, env=env, check=False)
        if result.returncode or not ready(candidate):
            raise ValueError('AUTH_NOT_COMPLETED')
        if fingerprint(config) != previous:
            raise ValueError('CONCURRENT_CONFIG_CHANGE')
        private(candidate)
        with candidate.open('r+b') as stream:
            os.fsync(stream.fileno())
        os.replace(candidate, config)
        if os.name == 'posix':
            try:
                directory = os.open(config.parent, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    os.fsync(directory)
                finally:
                    os.close(directory)
            except OSError:
                pass  # Atomic commit succeeded; do not report an authentication failure.
    finally:
        # Only the uncommitted file created by this invocation is removed.
        if candidate.exists() and not candidate.is_symlink():
            candidate.unlink()


def main():
    parser = argparse.ArgumentParser(description='Eigene Google Desktop-OAuth-ID lokal importieren.')
    parser.add_argument('--check', action='store_true', help='Nur lokale Vollständigkeit prüfen; kein Netz.')
    parser.add_argument('--root-folder-id', default=ROOT_ID, help='Vorbereitete Drive-Ordner-ID; keine Uploadfreigabe.')
    args = parser.parse_args()
    if args.check:
        ok = ready()
        print('OWN_CLIENT_READY' if ok else 'OWN_CLIENT_NOT_READY')
        return 0 if ok else 1
    try:
        choice = subprocess.run(['zenity', '--file-selection', '--title=Google Desktop-Client JSON wählen',
                                 '--file-filter=JSON | *.json'], capture_output=True, timeout=300, check=False)
        if choice.returncode:
            print('SETUP_CANCELLED')
            return 2
        selected = Path(os.fsdecode(choice.stdout).strip())
        print('Google-Freigabe jetzt im lokalen Browser abschließen (maximal 120 Sekunden).', flush=True)
        configure(selected, root_id=args.root_folder_id)
        print('OWN_CLIENT_READY')
        return 0
    except (OSError, ValueError, KeyError, subprocess.SubprocessError, configparser.Error, KeyboardInterrupt):
        print('SETUP_NOT_COMPLETED: bisherige Konfiguration bleibt erhalten; lokal erneut starten.')
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
