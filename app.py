from pathlib import Path

import joblib
import pandas as pd
import streamlit as st

MODELS_DIR = Path('models_saved')
TEST_FILE = 'UNSW_NB15_testing-set.csv'
HIGH_CONFIDENCE = 0.90
SHOW_COLUMNS = ['proto', 'service', 'state', 'dur', 'spkts', 'dpkts', 'sbytes', 'dbytes', 'rate', 'sttl']

st.set_page_config(page_title='NIDS SOC Triage', page_icon='🛡️', layout='wide')


@st.cache_resource
def load_artifacts():
    model = joblib.load(MODELS_DIR / 'xgboost.joblib')
    info = joblib.load(MODELS_DIR / 'model_info.joblib')
    cat_model = joblib.load(MODELS_DIR / 'xgboost_attack_cat.joblib')
    cat_encoder = joblib.load(MODELS_DIR / 'attack_cat_encoder.joblib')
    return model, info, cat_model, cat_encoder


@st.cache_data
def load_test_file():
    return pd.read_csv(TEST_FILE)


MODEL_FILES = ['xgboost.joblib', 'model_info.joblib', 'xgboost_attack_cat.joblib', 'attack_cat_encoder.joblib']
missing_files = [f for f in MODEL_FILES if not (MODELS_DIR / f).exists()]
if missing_files:
    st.error(f"Could not find {', '.join(missing_files)} in models_saved/. Run nids_project.ipynb first.")
    st.stop()

model, info, cat_model, cat_encoder = load_artifacts()


def set_flows(df, source):
    # check the columns, score every flow once and keep the result in session_state
    missing = [c for c in info['feature_columns'] if c not in df.columns]
    if missing:
        st.sidebar.error(f'The file is missing {len(missing)} columns, for example: {missing[:5]}')
        return
    df = df.reset_index(drop=True)
    st.session_state['flows'] = df
    st.session_state['prob'] = model.predict_proba(df[info['feature_columns']])[:, 1]
    st.session_state['cats'] = pd.Series(dtype=object)
    st.session_state['source'] = source


# sidebar
st.sidebar.title('NIDS SOC Triage')
st.sidebar.caption(f"Model: {info['model_name']}  |  recommended threshold: {info['threshold']:.2f}")

uploaded = st.sidebar.file_uploader('Upload network flow logs (CSV)', type='csv')
if uploaded is not None:
    upload_id = (uploaded.name, uploaded.size)
    if st.session_state.get('upload_id') != upload_id:
        st.session_state['upload_id'] = upload_id
        set_flows(pd.read_csv(uploaded), uploaded.name)

st.sidebar.markdown('**or try a sample**')
sample_size = st.sidebar.slider('Flows in the sample', 100, 5000, 1000, step=100)
if st.sidebar.button('Load sample from the test set'):
    sample = load_test_file().sample(sample_size)
    set_flows(sample, f'{sample_size} random flows from {TEST_FILE}')

threshold = st.sidebar.slider('Attack alert threshold', 0.05, 0.95, float(round(info['threshold'], 2)), step=0.01,
                              help='A flow is flagged when its attack probability is at least this value. '
                                   'Higher = fewer false alarms but more missed attacks.')

# main page
st.title('Network Intrusion Triage')

if 'flows' not in st.session_state:
    st.info('Upload a CSV of network flows or load a sample from the sidebar to get started.')
    st.stop()

flows = st.session_state['flows']
prob = st.session_state['prob']
st.caption(f"Source: {st.session_state['source']}")

result = flows.copy()
result['attack_probability'] = prob
result['flagged'] = prob >= threshold
if 'label' in result.columns:
    result['actual'] = result['label'].map({0: 'normal', 1: 'attack'})
if 'attack_cat' in result.columns:
    result['actual_attack_cat'] = result['attack_cat']

# stage 2 only looks at flagged flows. Flows already classified are kept in session_state
cats = st.session_state['cats']
todo = result.index[result['flagged'] & ~result.index.isin(cats.index)]
if len(todo):
    codes = cat_model.predict(result.loc[todo, info['feature_columns']])
    cats = pd.concat([cats, pd.Series(cat_encoder.inverse_transform(codes), index=todo)])
    st.session_state['cats'] = cats

result['predicted_attack_cat'] = 'Normal'
result.loc[result['flagged'], 'predicted_attack_cat'] = cats.loc[result.index[result['flagged']]].values
flagged = result[result['flagged']]

n_total = len(result)
n_flagged = int(result['flagged'].sum())
n_high = int((result['flagged'] & (result['attack_probability'] >= HIGH_CONFIDENCE)).sum())

c1, c2, c3, c4 = st.columns(4)
c1.metric('Total flows analyzed', f'{n_total:,}')
c2.metric('Attacks flagged', f'{n_flagged:,}', f'{n_flagged / n_total:.1%} of flows', delta_color='off')
c3.metric('Normal traffic', f'{n_total - n_flagged:,}')
c4.metric('High-confidence alerts', f'{n_high:,}', f'probability ≥ {HIGH_CONFIDENCE:.0%}', delta_color='off')

left, right = st.columns(2)
with left:
    st.subheader('Traffic breakdown')
    breakdown = pd.Series({'Normal': n_total - n_flagged,
                           'Flagged': n_flagged - n_high,
                           'High-confidence alert': n_high})
    st.bar_chart(breakdown)
with right:
    st.subheader('Flagged flows by predicted attack category')
    if len(flagged):
        st.bar_chart(flagged['predicted_attack_cat'].value_counts())
        st.caption('The category is the second model\'s best guess for flows the first model flagged.')
    else:
        st.write('No flows flagged at this threshold.')

st.subheader('Flagged flows')
if len(flagged) == 0:
    st.stop()

f1, f2, f3, f4 = st.columns(4)
attack_cats = f1.multiselect('Predicted attack category', sorted(flagged['predicted_attack_cat'].unique()))
protos = f2.multiselect('Protocol', sorted(flagged['proto'].unique()))
services = f3.multiselect('Service', sorted(flagged['service'].unique()))
min_prob = f4.slider('Minimum probability', float(threshold), 1.0, float(threshold), step=0.01)

view = flagged[flagged['attack_probability'] >= min_prob]
if attack_cats:
    view = view[view['predicted_attack_cat'].isin(attack_cats)]
if protos:
    view = view[view['proto'].isin(protos)]
if services:
    view = view[view['service'].isin(services)]
view = view.sort_values('attack_probability', ascending=False)

columns = ['attack_probability', 'predicted_attack_cat'] + SHOW_COLUMNS
for extra in ['actual', 'actual_attack_cat']:
    if extra in view.columns:
        columns.append(extra)

st.write(f'{len(view):,} flows match (showing the top 1,000)')
st.dataframe(view[columns].head(1000),
             column_config={'attack_probability': st.column_config.ProgressColumn(
                 'attack probability', min_value=0.0, max_value=1.0, format='%.3f')})
st.download_button('Download these flows as CSV', view[columns].to_csv().encode('utf-8'),
                   file_name='flagged_flows.csv', mime='text/csv')
