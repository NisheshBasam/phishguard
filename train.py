"""Train: python train.py --data /path/to/archive.zip (or a CSV)."""
import argparse
import hashlib
import json
import platform
import time
from pathlib import Path
from zipfile import ZipFile

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report, confusion_matrix, average_precision_score, roc_auc_score
from sklearn.model_selection import GroupShuffleSplit, train_test_split
from sklearn.pipeline import Pipeline

from core import normalize_url
from domain_analysis import registrable_domain_group


def train(data, output, max_train=120000):
    started = time.monotonic()
    data, output = Path(data), Path(output)
    if data.suffix.lower() == '.zip':
        with ZipFile(data) as z:
            names = [n for n in z.namelist() if n.lower().endswith('.csv')]
            if len(names) != 1:
                raise ValueError('Expected exactly one CSV in the ZIP.')
            with z.open(names[0]) as f:
                df = pd.read_csv(f, dtype=str)
    else:
        df = pd.read_csv(data, dtype=str)
    if not {'URL', 'Label'}.issubset(df.columns):
        raise ValueError('Expected URL and Label columns.')
    original = len(df)
    raw_counts = df.Label.value_counts().to_dict()
    df = df.dropna(subset=['URL', 'Label']).copy()
    df['Label'] = df.Label.str.strip().str.lower()
    if not set(df.Label.unique()) <= {'good', 'bad'}:
        raise ValueError('Expected labels good and bad.')
    def clean(value):
        try:
            return normalize_url(value)
        except ValueError:
            return None
    df['url'] = df.URL.map(clean)
    invalid = int(df.url.isna().sum())
    df = df.dropna(subset=['url'])
    conflicts = df.groupby('url').Label.nunique()
    conflict_urls = set(conflicts[conflicts > 1].index)
    conflict_rows = int(df.url.isin(conflict_urls).sum())
    df = df[~df.url.isin(conflict_urls)].copy()
    before = len(df)
    df = df.drop_duplicates('url').reset_index(drop=True)
    duplicates = before - len(df)
    df['target'] = (df.Label == 'bad').astype(int)
    df['group'] = df.url.map(registrable_domain_group)
    splitter = GroupShuffleSplit(n_splits=1, test_size=.2, random_state=42)
    train_idx, test_idx = next(splitter.split(df, df.target, groups=df.group))
    training, testing = df.iloc[train_idx], df.iloc[test_idx]
    available_train = len(training)
    if max_train and len(training) > max_train:
        training, _ = train_test_split(training, train_size=max_train, stratify=training.target, random_state=42)
    overlap = set(training.group) & set(testing.group)
    if overlap:
        raise AssertionError('Hostname overlap detected.')
    print(f'Clean URLs: {len(df):,}; train: {len(training):,}; test: {len(testing):,}', flush=True)
    print('Training character TF-IDF + logistic regression...', flush=True)
    model = Pipeline([
        ('tfidf', TfidfVectorizer(analyzer='char', ngram_range=(3, 5), min_df=3,
                                max_features=40000, sublinear_tf=True,
                                lowercase=False, dtype=np.float32)),
        ('classifier', LogisticRegression(C=4, class_weight='balanced', solver='liblinear',
                                          max_iter=300, random_state=42)),
    ])
    model.fit(training.url, training.target)
    print('Evaluating on held-out hostnames...', flush=True)
    # Batches cap transform memory during evaluation.
    scores = np.concatenate([model.predict_proba(testing.url.iloc[i:i+5000])[:, 1]
                             for i in range(0, len(testing), 5000)])
    predicted = (scores >= .5).astype(int)
    cm = confusion_matrix(testing.target, predicted, labels=[0, 1])
    report = classification_report(testing.target, predicted, labels=[0, 1],
                                   target_names=['legitimate', 'phishing'], output_dict=True, zero_division=0)
    metrics = {
        'source': 'https://www.kaggle.com/datasets/taruntiwarihp/phishing-site-urls',
        'input_sha256': hashlib.sha256(data.read_bytes()).hexdigest(),
        'raw_rows': original, 'raw_labels': raw_counts, 'invalid_urls_removed': invalid,
        'conflicting_urls_removed': len(conflict_urls), 'conflicting_rows_removed': conflict_rows,
        'duplicate_rows_removed': duplicates, 'clean_rows': len(df),
        'available_train_rows': available_train, 'train_rows': len(training), 'test_rows': len(testing),
        'train_labels': training.Label.value_counts().to_dict(),
        'test_labels': testing.Label.value_counts().to_dict(),
        'split_group': 'registrable domain (Public Suffix List, including private suffixes)',
        'train_registrable_domains': int(training.group.nunique()),
        'test_registrable_domains': int(testing.group.nunique()),
        'registrable_domain_overlap': len(overlap), 'threshold': .5, 'seed': 42,
        'classification_report': report, 'confusion_matrix': cm.tolist(),
        'confusion_matrix_order': ['legitimate', 'phishing'],
        'false_positive_rate': float(cm[0, 1] / cm[0].sum()),
        'roc_auc': float(roc_auc_score(testing.target, scores)),
        'average_precision': float(average_precision_score(testing.target, scores)),
        'majority_class_accuracy': float(testing.target.value_counts(normalize=True).max()),
        'python': platform.python_version(), 'scikit_learn': sklearn.__version__,
        'numpy': np.__version__, 'pandas': pd.__version__, 'joblib': joblib.__version__,
        'training_seconds': round(time.monotonic()-started, 2),
        'limitations': [
            'Historical dataset evaluation; not a measure of current threat detection.',
            'Registrable-domain-disjoint split using a packaged Public Suffix List, including private suffixes.',
            'No time-based or external-dataset evaluation, and no website content or threat feeds.',
            'Model scores are uncalibrated; a low score does not establish that a URL is safe.',
            'Dataset labeling and source biases can affect performance.',
        ],
    }
    output.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, output/'model.joblib', compress=3)
    loaded = joblib.load(output/'model.joblib')
    np.testing.assert_allclose(model.predict_proba(testing.url.iloc[:10]), loaded.predict_proba(testing.url.iloc[:10]))
    (output/'metrics.json').write_text(json.dumps(metrics, indent=2)+'\n')
    print(json.dumps({'accuracy':report['accuracy'], 'phishing':report['phishing'],
                      'false_positive_rate':metrics['false_positive_rate'],
                      'seconds':metrics['training_seconds']}, indent=2), flush=True)
    return metrics


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--data', required=True)
    parser.add_argument('--output', default=str(Path(__file__).parent/'artifacts'))
    parser.add_argument('--max-train', type=int, default=120000, help='Training row cap; 0 uses all training rows.')
    args = parser.parse_args()
    train(args.data, args.output, args.max_train)
