import configparser
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


MODULE = Path(__file__).with_name('rclone_jodata_oauth.py')
if not MODULE.exists():
    MODULE = Path(__file__).parents[1]/'rclone_jodata_oauth.py'
spec = importlib.util.spec_from_file_location('oauth_setup', MODULE)
oauth = importlib.util.module_from_spec(spec)
if MODULE.exists():
    spec.loader.exec_module(oauth)


class OAuthSetupTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.cfg = self.root / 'config' / 'jodata.conf'
        self.cfg.parent.mkdir(mode=0o700)
        self.credentials = self.root / 'client.json'
        self.client = {'installed': {
            'client_id': '123-example.apps.googleusercontent.com',
            'client_secret': 'GOCSPX-test-only-secret',
            'auth_uri': 'https://accounts.google.com/o/oauth2/auth',
            'token_uri': 'https://oauth2.googleapis.com/token',
            'auth_provider_x509_cert_url': 'https://www.googleapis.com/oauth2/v1/certs',
            'redirect_uris': ['http://localhost'],
        }}
        self.credentials.write_text(json.dumps(self.client), encoding='utf-8')

    def test_installed_client_accepts_real_google_shape_without_copying_extra_urls(self):
        self.assertEqual(oauth.load_client(self.credentials),
                         ('123-example.apps.googleusercontent.com', 'GOCSPX-test-only-secret'))

    def test_web_clients_injected_secrets_and_non_google_endpoints_are_rejected(self):
        cases = [
            {'web': self.client['installed']},
            {'installed': {**self.client['installed'], 'client_secret': 'bad\n[token]'}},
            {'installed': {**self.client['installed'], 'auth_uri': 'https://accounts.google.com.evil.test/auth'}},
            {'installed': {**self.client['installed'], 'token_uri': 'http://oauth2.googleapis.com/token'}},
            {'installed': {**self.client['installed'], 'token_uri': 'https://evil@oauth2.googleapis.com/token'}},
            {'installed': {**self.client['installed'], 'token_uri': None}},
        ]
        for value in cases:
            with self.subTest(value=value):
                self.credentials.write_text(json.dumps(value), encoding='utf-8')
                with self.assertRaises(ValueError):
                    oauth.load_client(self.credentials)

    def authorized(self, args, **kwargs):
        self.assertNotIn('GOCSPX-test-only-secret', ' '.join(args))
        self.assertEqual(kwargs['stdout'], subprocess.DEVNULL)
        self.assertEqual(kwargs['stderr'], subprocess.DEVNULL)
        candidate = Path(args[args.index('--config') + 1])
        self.assertNotEqual(candidate, self.cfg)
        text = candidate.read_text(encoding='utf-8')
        self.assertNotIn('token =', text)
        parser = configparser.ConfigParser(interpolation=None)
        parser.read_string(text)
        self.assertEqual(parser.sections(), ['jodata-drive'])
        self.assertEqual(parser['jodata-drive']['scope'], 'drive')
        parser['jodata-drive']['token'] = json.dumps({'access_token': 'fresh-access', 'refresh_token': 'fresh-refresh'})
        with candidate.open('w', encoding='utf-8') as stream:
            parser.write(stream)
        return subprocess.CompletedProcess(args, 0)

    def test_success_installs_only_authenticated_sidecar_and_keeps_original_config(self):
        original = self.cfg.parent / 'rclone.conf'
        original.write_bytes(b'original-token-never-copy\n')
        oauth.configure(self.credentials, config=self.cfg, run=self.authorized)
        self.assertTrue(oauth.ready(self.cfg))
        self.assertEqual(original.read_bytes(), b'original-token-never-copy\n')
        self.assertEqual(sorted(p.name for p in self.cfg.parent.iterdir()), ['jodata.conf', 'rclone.conf'])
        if os.name == 'posix':
            self.assertEqual(self.cfg.stat().st_mode & 0o777, 0o600)

    def test_failure_timeout_and_success_without_token_preserve_previous_bytes(self):
        self.cfg.write_bytes(b'previous-private-state\n')
        os.chmod(self.cfg, 0o600)
        def timeout(*args, **kwargs):
            raise subprocess.TimeoutExpired('rclone', 120)
        for runner in (lambda args, **kw: subprocess.CompletedProcess(args, 1), timeout,
                       lambda args, **kw: subprocess.CompletedProcess(args, 0)):
            with self.subTest(runner=runner):
                with self.assertRaises((ValueError, subprocess.TimeoutExpired)):
                    oauth.configure(self.credentials, config=self.cfg, run=runner)
                self.assertEqual(self.cfg.read_bytes(), b'previous-private-state\n')
                self.assertEqual(list(self.cfg.parent.iterdir()), [self.cfg])

    def test_rejects_symlink_sidecar_and_concurrent_changes(self):
        def changed(args, **kw):
            result = self.authorized(args, **kw)
            self.cfg.write_bytes(b'concurrent-state\n')
            return result
        with self.assertRaises(ValueError):
            oauth.configure(self.credentials, config=self.cfg, run=changed)
        self.assertEqual(self.cfg.read_bytes(), b'concurrent-state\n')
        if os.name == 'posix':
            other = self.root / 'other'
            other.write_bytes(b'other')
            self.cfg.unlink()
            self.cfg.symlink_to(other)
            with self.assertRaises(ValueError):
                oauth.configure(self.credentials, config=self.cfg, run=self.authorized)
            self.assertEqual(other.read_bytes(), b'other')

    def test_check_is_offline_and_requires_refresh_token(self):
        self.assertFalse(oauth.ready(self.cfg))
        oauth.configure(self.credentials, config=self.cfg, run=self.authorized)
        self.assertTrue(oauth.ready(self.cfg))
        self.cfg.write_text(self.cfg.read_text().replace('fresh-refresh', ''), encoding='utf-8')
        self.assertFalse(oauth.ready(self.cfg))


if __name__ == '__main__':
    unittest.main()
