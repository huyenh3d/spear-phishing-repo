"""Validate a local data snapshot and print reproducible file hashes; never downloads URLs."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from time import perf_counter

from analyzer import Analyzer


FILES = ('tranco.csv', 'phishtank.csv', 'openphish.txt', 'urlhaus.csv')


def manifest(data_dir: Path, references: Path):
    files = {}
    for name in FILES:
        path = data_dir / name
        digest = hashlib.sha256()
        with path.open('rb') as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b''):
                digest.update(chunk)
        files[name] = {'bytes': path.stat().st_size, 'sha256': digest.hexdigest()}
    began = perf_counter()
    analyzer = Analyzer(references, data_dir)
    try:
        return {'files': files,
                'reference_domains': len(analyzer.references),
                'tranco_domains': len(analyzer.data.tranco),
                'blacklist_urls': len(analyzer.data.url_map),
                'blacklist_registrable_domains': len(analyzer.data.domain_map),
                'invalid_records': analyzer.data.data_quality(),
                'sources': analyzer.data.source_info(),
                'unicode_backend': analyzer.skeleton.backend,
                'psl_backend': analyzer.psl.backend,
                'load_seconds': perf_counter() - began}
    finally:
        analyzer.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--data-dir', type=Path, required=True)
    parser.add_argument('--references', type=Path,
                        default=Path(__file__).parent / 'data/protected_domains.json')
    args = parser.parse_args()
    print(json.dumps(manifest(args.data_dir, args.references),
                     ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
