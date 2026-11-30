"""Cold copy and journal recovery of the actual pinned vector store, offline."""
import hashlib
import importlib.util
import os
from pathlib import Path
import shutil
import subprocess
import sys

import pytest


def test_real_chroma_cold_restore_recovers_interrupted_replacement(tmp_path):
    if importlib.util.find_spec('chromadb') is None:
        pytest.skip('Optional pinned-vector-store acceptance check')
    source = tmp_path / 'source'
    test_dir = Path(__file__).resolve().parent
    environment = {key: os.environ[key] for key in ('PATH', 'LANG') if key in os.environ}
    environment['PYTHONPATH'] = str(test_dir.parent)

    def child(mode, root):
        result = subprocess.run([sys.executable, str(test_dir / 'chroma_restore_runtime.py'), mode, str(root)],
                                cwd=tmp_path, env=environment, capture_output=True, text=True, timeout=45)
        assert result.returncode == 0, result.stderr

    child('seed', source)
    child('interrupt', source)
    assert (source / 'chroma_data/.aca-replacement.json').exists()

    def hashes(root):
        return {str(path.relative_to(root)): hashlib.sha256(path.read_bytes()).hexdigest()
                for path in root.rglob('*') if path.is_file()}

    snapshot = hashes(source)
    backup = tmp_path / 'backup'
    restored = tmp_path / 'restored'
    # All writers have exited: preserve the vector files, lock and recovery journal.
    shutil.copytree(source, backup)
    shutil.copytree(backup, restored)
    assert hashes(backup) == snapshot and hashes(restored) == snapshot
    child('restore', restored)
    child('verify', restored)
    assert hashes(source) == snapshot and hashes(backup) == snapshot
