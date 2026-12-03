"""Run with: streamlit run app.py"""
import json
from pathlib import Path
import joblib
import pandas as pd
import streamlit as st
from core import normalize_url, hostname_group, url_patterns, contributions

ROOT = Path(__file__).resolve().parent
st.set_page_config(page_title='PhishGuard', page_icon='🔎', layout='centered')
st.title('🔎 PhishGuard')
st.write('Explore how a machine learning model spots patterns in web addresses.')
st.caption('URL text analysis only. The app does not visit the address you enter.')


@st.cache_resource
def load_model():
    # Load only the model bundled with this project or one you trained yourself.
    return joblib.load(ROOT/'artifacts/model.joblib')


if not (ROOT/'artifacts/model.joblib').exists():
    st.info('Train the model first using the steps in README.md.')
    st.stop()
model = load_model()
with st.form('check'):
    value = st.text_input('Web address', placeholder='example.com/account/login', max_chars=8192)
    submitted = st.form_submit_button('Analyze URL')
if submitted:
    try:
        url = normalize_url(value)
    except ValueError as exc:
        st.error(str(exc))
    else:
        probability = float(model.predict_proba([url])[0, 1])
        st.text('Host: ' + hostname_group(url))
        if probability >= .5:
            st.warning('Model prediction: phishing-like')
        else:
            st.info('Model prediction: legitimate-like')
        st.metric('Phishing model score', f'{probability:.1%}')
        st.caption('This score is uncalibrated. It is not a verified probability or a safety verdict.')
        st.subheader('What influenced the model')
        positive, negative = contributions(model, url)
        st.write('These text fragments had the largest contributions to the model’s log-odds. Overlapping fragments can describe the same pattern; they are learned associations, not proof.')
        rows = [{'Fragment': x, 'Direction': 'Toward phishing' if w>0 else 'Toward legitimate',
                 'Contribution': round(w, 4)} for x, w in positive+negative]
        if rows:
            st.dataframe(pd.DataFrame(rows), hide_index=True)
        else:
            st.write('No known text fragments matched; the prediction uses the model’s intercept.')
        with st.expander('Other URL observations'):
            st.caption('These structural observations are separate from the model explanation. They can also occur in legitimate URLs.')
            for observation in url_patterns(url):
                st.write('• ' + observation)
st.caption('Learning prototype trained on a historical dataset. It can miss phishing and flag legitimate sites.')
with st.expander('Evaluation'):
    metrics_path = ROOT/'artifacts/metrics.json'
    if metrics_path.exists():
        m = json.loads(metrics_path.read_text())
        st.write(f"Evaluated on {m['test_rows']:,} URLs from held-out hostnames.")
        a, b = st.columns(2)
        a.metric('Phishing recall', f"{m['classification_report']['phishing']['recall']:.1%}")
        b.metric('Legitimate URLs flagged', f"{m['false_positive_rate']:.1%}")
        st.write('Test confusion matrix:')
        st.dataframe(pd.DataFrame(m['confusion_matrix'],
            index=['Actual legitimate', 'Actual phishing'],
            columns=['Predicted legitimate', 'Predicted phishing']))
        for limitation in m['limitations']:
            st.write('• ' + limitation)
