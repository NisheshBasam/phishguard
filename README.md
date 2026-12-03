# PhishGuard

A first cybersecurity + machine learning project for Nishesh. Paste a web address to see a URL-only phishing prediction and the text fragments that influenced the model. No GPU, paid API, or pretrained language model is required.

## Run on your Mac

Unzip this project. Open Terminal inside the `PhishGuard` folder, then run these commands in order (Python 3.11 or newer):

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m streamlit run app.py
```

Open the local address printed by Streamlit, usually http://localhost:8501. A trained model is included, so training again is optional. The model was trained with scikit-learn 1.8.0; keep that version when loading it. Only load joblib files bundled here or produced by your own training code.

## Learn what the AI does

1. `train.py` reads `URL` and `Label` from the dataset (`good` = legitimate, `bad` = phishing).
2. `core.py` gives training and prediction the same URL normalization. The model sees host, path and query text, with the scheme removed.
3. Training removes invalid URLs, repeated normalized URLs, and URLs with conflicting labels.
4. The split keeps normalized hostnames apart, treating `www.example.com` and `example.com` as one group. Sibling subdomains can still cross the split; this is not a registrable-domain or chronological holdout.
5. TF-IDF turns 3–5 character fragments into numeric features. It learns its vocabulary from training data only.
6. Logistic regression learns which features shift predictions toward phishing or legitimate. The decision threshold is fixed at 0.5 before evaluation.
7. Evaluation measures phishing precision/recall and false positives on all held-out rows. For a quick first baseline, training uses at most 120,000 rows sampled from the training partition; the test set is not sampled.

`artifacts/metrics.json` records exact counts, scores, confusion matrix, dataset checksum, seed, and package versions. The downloadable model has been reloaded and checked against the original model's predictions.

## Retrain with your data

Download the dataset separately from https://www.kaggle.com/datasets/taruntiwarihp/phishing-site-urls. The dataset is not redistributed in this project. Keep its source attribution and review its license before redistributing data or publishing derived assets.

```bash
python train.py --data /path/to/archive.zip
```

To use every training row rather than the quick-start cap:

```bash
python train.py --data /path/to/phishing_site_urls.csv --max-train 0
```

Restart Streamlit after retraining, since the app caches the loaded model.

## Limits and next experiments

This historical dataset does not establish performance against current phishing. The app does not check reputation services, redirects, website HTML, or whether the link is active. Scores are uncalibrated, and legitimate-looking predictions do not verify safety. Overlapping fragments in the explanation are correlated, learned associations.

Next: inspect errors without tuning against this final test set, create a separate validation partition for model selection, group by registrable domain with a Public Suffix List, and evaluate on newer independently collected data. Compare a pretrained model only after checking its model card, license, input format, hardware needs, and training-data overlap. If trying multiple models, reserve a fresh final test set.

## Files

- `app.py`: Streamlit interface.
- `core.py`: shared URL handling and explanations.
- `train.py`: reproducible training and evaluation.
- `requirements.txt`: dependencies.
- `artifacts/model.joblib`: trained baseline.
- `artifacts/metrics.json`: measured results and limitations.

The training and prediction path were executed here. The Streamlit interface needs a local run; Streamlit was unavailable in the build environment.
