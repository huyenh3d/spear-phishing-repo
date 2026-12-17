"""Offline binary evaluation on a separately labelled CSV (url,label)."""
from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path
from time import perf_counter

from analyzer import Analyzer


def evaluate(cases: Path, references: Path, data_dir: Path, threshold: str = 'Suspicious'):
    start = perf_counter()
    analyzer = Analyzer(references, data_dir)
    load_seconds = perf_counter() - start
    counts = {'tp': 0, 'tn': 0, 'fp': 0, 'fn': 0, 'invalid': 0}
    overlaps = 0
    elapsed = 0.0
    try:
        with cases.open(encoding='utf-8-sig', newline='') as handle:
            reader = csv.DictReader(handle)
            if not reader.fieldnames or not {'url', 'label'} <= set(reader.fieldnames):
                raise ValueError('Evaluation CSV requires url,label columns (label 1=phishing, 0=benign).')
            for row_number, row in enumerate(reader, 2):
                if row['label'] not in {'0', '1'}:
                    raise ValueError(f'Row {row_number}: label must be 0 or 1.')
                began = perf_counter()
                result = analyzer.analyze(row['url'])
                elapsed += perf_counter() - began
                if result['status'] == 'invalid_input':
                    counts['invalid'] += 1
                    continue
                codes = {item['code'] for item in result['signals']}
                overlaps += 'blacklist_url_match' in codes
                predicted = result['risk_level'] == 'High Risk' or (
                    threshold == 'Suspicious' and result['risk_level'] == 'Suspicious')
                actual = row['label'] == '1'
                counts[('tp' if actual else 'fp') if predicted else
                       ('fn' if actual else 'tn')] += 1
    finally:
        analyzer.close()

    tp, tn, fp, fn = (counts[key] for key in ('tp', 'tn', 'fp', 'fn'))
    div = lambda numerator, denominator: numerator / denominator if denominator else None
    precision = div(tp, tp + fp)
    recall = div(tp, tp + fn)
    valid = tp + tn + fp + fn
    return {
        'threshold': threshold, 'counts': counts,
        'metrics': {'accuracy': div(tp + tn, valid), 'precision': precision,
                    'recall': recall,
                    'f1': div(2 * tp, 2 * tp + fp + fn),
                    'false_positive_rate': div(fp, fp + tn)},
        'timing_seconds': {'load': load_seconds, 'analysis_total': elapsed,
                           'analysis_mean_per_valid_url': div(elapsed, valid)},
        'exact_url_blacklist_overlap': overlaps,
        'note': 'Exact blacklist overlap can inflate results; report a held-out, time-separated subset separately.'
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cases', type=Path, required=True)
    parser.add_argument('--references', type=Path,
                        default=Path(__file__).parent / 'data/protected_domains.json')
    parser.add_argument('--data-dir', type=Path, default=Path(__file__).parent / 'data')
    parser.add_argument('--threshold', choices=('Suspicious', 'High Risk'), default='Suspicious')
    args = parser.parse_args()
    print(json.dumps(evaluate(args.cases, args.references, args.data_dir, args.threshold),
                     ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
