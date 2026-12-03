# PhishGuard historical URL-only baseline results

These numbers describe only the original character-TF-IDF + logistic-regression URL model and its original held-out data split. They are **not evaluation results for the upgraded layered detector** (domain analysis, optional page-content checks, threat feed, and heuristic verdict rules). The added layers have not yet been measured on a separate validation or test dataset.

Source: https://www.kaggle.com/datasets/taruntiwarihp/phishing-site-urls

- Raw rows: 549,346
- Clean unique URLs: 505,421
- Invalid URLs removed: 2,265
- Conflicting URL groups removed: 1
- Conflicting rows removed: 3
- Duplicate rows removed: 41,657
- Training rows: 120,000 (quick-start training cap)
- Test rows: 102,657 (entire held-out partition)
- Hostname overlap: 0

| Metric | Result |
|---|---:|
| Accuracy | 95.39% |
| Phishing precision | 86.97% |
| Phishing recall | 92.28% |
| Phishing F1 | 0.8954 |
| Legitimate URL false-positive rate | 3.76% |
| Majority-class baseline accuracy | 78.60% |

## Confusion matrix

| Actual label | Predicted legitimate | Predicted phishing |
|---|---:|---:|
| Legitimate | 77,652 | 3,037 |
| Phishing | 1,697 | 20,271 |

The fixed threshold was 0.5. TF-IDF vocabulary was learned from training rows only. No model tuning was performed against this test partition. Results apply to this dataset and split, not current internet traffic. Hostname grouping does not isolate sibling subdomains under the same registrable domain.

## Verification

- Saved model reloaded with matching predictions.
- URL normalization and input-validation cases passed.
- Fragment contributions plus intercept reproduce the model's decision function.
- App Python syntax checked; Streamlit runtime was unavailable here.

See README.md for run instructions and next experiments.
