# pip install streamlit scikit-learn pandas tldextract joblib
import streamlit as st
import pandas as pd
from urllib.parse import urlparse
import re, tldextract, joblib
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split

# ----------------- Feature extraction -----------------
def extract_features(url):
    parsed = urlparse(url)
    ext = tldextract.extract(url)
    return {
        "url_length": len(url),
        "num_dots": url.count('.'),
        "has_at": 1 if '@' in url else 0,
        "has_hyphen": 1 if '-' in ext.domain else 0,
        "https": 1 if parsed.scheme == 'https' else 0,
        "num_digits": sum(c.isdigit() for c in url),
        "has_ip": 1 if re.search(r'\d{1,3}(\.\d{1,3}){3}', url) else 0,
        "num_subdomains": url.count('.') - 1
    }

# ----------------- Model training/loading -----------------
@st.cache_resource
def get_model():
    try:
        return joblib.load("phish_model.pkl")
    except:
        # Sample dataset
        data = pd.DataFrame({
            'url': [
                'https://google.com', 'http://paypal.com-login.com',
                'https://github.com', 'http://192.168.0.1/paypal'
            ],
            'label': [0, 1, 0, 1]
        })
        feat = pd.DataFrame([extract_features(u) for u in data['url']])
        X_train, X_test, y_train, y_test = train_test_split(feat, data['label'], test_size=0.3, random_state=42)
        model = RandomForestClassifier(n_estimators=100, random_state=42)
        model.fit(X_train, y_train)
        joblib.dump(model, "phish_model.pkl")
        return model

# ----------------- Streamlit UI -----------------
st.set_page_config(page_title="🛡️ Phishing Detector", page_icon="🛡️", layout="centered")
st.markdown("<h1 style='text-align:center;color:#4B8BBE;'>🛡️ Phishing Website Detector</h1>", unsafe_allow_html=True)
st.markdown("<p style='text-align:center;color:#555;'>Enter a URL to detect if it’s Legitimate or Phishing using ML features.</p>", unsafe_allow_html=True)
st.markdown("---")

url_input = st.text_input("🔗 Enter URL here", placeholder="https://example.com/login")
model = get_model()

if st.button("Analyze URL") and url_input.strip():
    feats = extract_features(url_input)
    X = pd.DataFrame([feats])
    pred = model.predict(X)[0]
    prob = model.predict_proba(X)[0][pred]

    # ----------------- Result Card -----------------
    if pred == 0:
        st.success(f"✅ Legitimate Website ({prob*100:.1f}% confidence)")
    else:
        st.error(f"🚨 Phishing Detected! ({prob*100:.1f}% confidence)")

    # ----------------- Feature Table -----------------
    df_feats = pd.DataFrame({
        "Feature": ["URL Length", "Number of Dots", "Has '@'", "Has Hyphen", "HTTPS Enabled",
                    "Number of Digits", "Contains IP", "Number of Subdomains"],
        "Value": [feats["url_length"], feats["num_dots"], feats["has_at"], feats["has_hyphen"],
                  feats["https"], feats["num_digits"], feats["has_ip"], feats["num_subdomains"]],
        "Importance": [
            "Long or short URLs can be suspicious",
            "Many dots may indicate subdomain tricks",
            "'@' can redirect users",
            "Hyphens may mimic legit sites",
            "Lack of HTTPS = warning",
            "Numbers can hide malicious intent",
            "IP-based URLs are risky",
            "Many subdomains can be deceptive"
        ]
    })

    st.markdown("### 🧠 URL Feature Analysis")
    st.dataframe(df_feats.style.applymap(lambda v: 'color: red;' if v and isinstance(v,int) and v>1 else 'color: green;', subset=["Value"]))

