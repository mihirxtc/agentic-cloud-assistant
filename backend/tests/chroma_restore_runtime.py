"""Test-only real-Chroma cold-restore child with deterministic local embeddings."""
import os
from pathlib import Path
import socket
import sys

from test_knowledge import Encoder


def main():
    mode, location = sys.argv[1:]
    root = Path(location).resolve()
    os.environ['ACA_DATA_DIR'] = str(root / 'app_data')
    os.environ['CHROMA_DB_PATH'] = str(root / 'chroma_data')
    os.environ['ACA_LEGACY_CHROMA_PATH'] = str(root / 'absent-legacy')

    def no_external(*args, **kwargs):
        raise AssertionError('Chroma restore tests must not access external services')

    socket.socket.connect = no_external
    socket.create_connection = no_external
    from rag.knowledge_base import SecurityKnowledgeBase
    kb = SecurityKnowledgeBase(root / 'chroma_data', encoder=Encoder())
    if mode == 'seed':
        kb.add_document('distractor', 's3 s3', {'resource_type': 'ec2'})
        kb.add_document('guide', ' '.join(['s3'] * 900), {'resource_type': 's3'})
        assert kb.get_document_count() == 4
    elif mode == 'interrupt':
        previous = kb._snapshot('guide')
        assert len(previous['ids']) == 3
        kb._write_journal({'doc_id': 'guide', 'snapshot': previous})
        kb.collection.delete(where={'doc_id': 'guide'})
        # Abrupt termination leaves the application's rollback journal intact.
        # Parent waits for process death before copying the storage tree.
        os._exit(0)
    elif mode == 'restore':
        assert kb.get_document_count() == 4
        assert kb.search('s3', resource_filter='s3')[0]['metadata']['doc_id'] == 'guide'
        assert not kb._journal.exists()
        kb.add_document('guide', 'mfa', {'resource_type': 'iam'})
        assert kb.get_document_count() == 2
        assert kb.search('s3', resource_filter='s3') == []
    elif mode == 'verify':
        assert kb.get_document_count() == 2
        assert kb.search('mfa', resource_filter='iam')[0]['text'] == 'mfa'
        assert kb.search('s3', resource_filter='s3') == []
    else:
        raise ValueError('Unsupported Chroma rehearsal operation')


if __name__ == '__main__':
    main()
