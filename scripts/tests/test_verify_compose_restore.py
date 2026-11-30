"""Offline unit checks for scripts/verify_compose_restore.py helpers."""
import hashlib
import importlib.util
import io
from pathlib import Path
import tarfile
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / 'verify_compose_restore.py'


def load_module():
    spec = importlib.util.spec_from_file_location('verify_compose_restore', SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TarInventoryTests(unittest.TestCase):
    def test_preserves_dotfiles_modes_owners_and_hashes(self):
        module = load_module()
        with tempfile.TemporaryDirectory() as tmp:
            tar_path = Path(tmp) / 'sample.tar'
            payload = b'token-bytes'
            lock_payload = b''
            with tarfile.open(tar_path, 'w') as archive:
                dot = tarfile.TarInfo('./.aca-knowledge.lock')
                dot.size = len(lock_payload)
                dot.mode = 0o600
                dot.uid = 10001
                dot.gid = 10001
                archive.addfile(dot, io.BytesIO(lock_payload))

                sub = tarfile.TarInfo('./exec_20261130_000001_aaaaaaaa')
                sub.type = tarfile.DIRTYPE
                sub.mode = 0o700
                sub.uid = 10001
                sub.gid = 10001
                archive.addfile(sub)

                tok = tarfile.TarInfo('./token')
                tok.size = len(payload)
                tok.mode = 0o400
                tok.uid = 10001
                tok.gid = 10001
                archive.addfile(tok, io.BytesIO(payload))

            inv = module.tar_inventory(tar_path)
            self.assertIn('.aca-knowledge.lock', inv)
            self.assertEqual(inv['.aca-knowledge.lock']['mode'], '0o600')
            self.assertEqual(inv['.aca-knowledge.lock']['uid'], 10001)
            self.assertEqual(inv['.aca-knowledge.lock']['gid'], 10001)
            self.assertEqual(inv['exec_20261130_000001_aaaaaaaa']['type'], 'dir')
            self.assertEqual(inv['token']['mode'], '0o400')
            self.assertEqual(inv['token']['sha256'], hashlib.sha256(payload).hexdigest())


if __name__ == '__main__':
    unittest.main()
