# password_security_lab.py
# SAFE Password Security Lab (no cracking).
# - Strength checker (weak/medium/strong) using entropy estimate & composition rules
# - Optional check against a user-supplied "common passwords" list (awareness)
# - Brute-force "effort" simulation with a real-time progress bar (no actual cracking)
# - Analyze multiple passwords and export results as CSV/TXT
# - Supports long passwords (4+ chars and beyond)

import io
import math
import time
import pandas as pd
import streamlit as st

# --------------------------- Helpers ---------------------------

LOWER = set("abcdefghijklmnopqrstuvwxyz")
UPPER = set("ABCDEFGHIJKLMNOPQRSTUVWXYZ")
DIGITS = set("0123456789")
SYMS   = set(r""" !\"#$%&'()*+,-./:;<=>?@[\]^_`{|}~""")  # printable ASCII symbols

def charset_size(pw: str) -> int:
    """Estimate the size of the character set used by the password."""
    categories = 0
    if any(c in LOWER for c in pw): categories += 26
    if any(c in UPPER for c in pw): categories += 26
    if any(c in DIGITS for c in pw): categories += 10
    if any(c in SYMS  for c in pw): categories += len(SYMS)
    # If password includes characters outside the above sets (e.g., Unicode),
    # conservatively include them as symbols (approx).
    if any(ord(c) > 126 for c in pw):
        categories += 100  # rough bump for Unicode usage
    return max(categories, 1)

def entropy_bits(pw: str) -> float:
    """Naive entropy estimate: log2(|charset|^length) = length * log2(|charset|)."""
    if not pw:
        return 0.0
    return len(pw) * math.log2(charset_size(pw))

def strength_label(bits: float) -> str:
    """Map entropy estimate to a friendly label."""
    if bits < 35:
        return "weak"
    if bits < 60:
        return "medium"
    return "strong"

def estimate_keyspace(pw: str) -> int:
    """Keyspace size based on naive brute-force (|charset|^length). Can be huge."""
    if not pw: return 0
    N = charset_size(pw)
    L = len(pw)
    # Cap to avoid overflow for extremely long passwords (still used for ETA)
    try:
        keyspace = N ** L
        # Cap at a reasonable maximum to prevent overflow errors
        return min(keyspace, int(10**15))  # Cap at 1 quadrillion
    except OverflowError:
        # Very large; use an approximate cap for display and simulation
        return int(10**15)  # cap; still "astronomical"

def format_big(n: int) -> str:
    """Format large numbers with appropriate suffixes."""
    if n >= 10**12:
        return f"{n/10**12:.1f}T"
    elif n >= 10**9:
        return f"{n/10**9:.1f}B"
    elif n >= 10**6:
        return f"{n/10**6:.1f}M"
    elif n >= 10**3:
        return f"{n/10**3:.1f}K"
    else:
        return f"{n:,}"

def format_keyspace_display(keyspace: int, original_estimate: bool = True) -> str:
    """Format keyspace for display with overflow indication."""
    formatted = format_big(keyspace)
    if keyspace >= int(10**15) and original_estimate:
        return f"{formatted}+ (capped)"
    return formatted

def categorize_password(pw: str, commons: set | None) -> dict:
    bits = entropy_bits(pw)
    label = strength_label(bits)
    in_common = (pw in commons) if commons is not None else False
    # If in common, downgrade to weak
    if in_common:
        label = "weak"
    
    keyspace = estimate_keyspace(pw)
    return {
        "password": pw,
        "length": len(pw),
        "charset_size": charset_size(pw),
        "entropy_bits": round(bits, 2),
        "strength": label,
        "in_common_list": bool(in_common),
        "keyspace_estimate": keyspace,
        "keyspace_display": format_keyspace_display(keyspace),
    }

# --------------------------- UI ---------------------------

st.set_page_config(page_title="Password Security Lab (Safe)", page_icon="🔐", layout="wide")
st.title("🔐 Password Security Lab")
st.caption(
    "This tool **does not crack passwords**. It estimates strength, flags weak choices, "
    "and simulates brute-force effort *without attempting it*. Use only with passwords "
    "you are allowed to analyze."
)

tabs = st.tabs(["Single Password", "Batch Analysis", "Export Report", "About"])

# ---- Common list upload (optional, used across tabs) ----
with st.sidebar:
    st.header("Optional: Common Passwords List")
    common_file = st.file_uploader(
        "Upload a newline-separated list (e.g., leaked/common passwords) for awareness checks",
        type=["txt", "csv"],
        help="Your list is used only locally to flag if a password is commonly known. No cracking is attempted."
    )
    commons_set = None
    if common_file is not None:
        try:
            raw = common_file.read().decode(errors="ignore")
            # Accept either newline-separated or 1-column CSVs
            if common_file.name.lower().endswith(".csv"):
                df_tmp = pd.read_csv(io.StringIO(raw), header=None)
                commons_set = set(map(str, df_tmp.iloc[:,0].astype(str)))
            else:
                commons_set = set([line.strip() for line in raw.splitlines() if line.strip()])
            st.success(f"Loaded {len(commons_set):,} common passwords.")
        except Exception as e:
            st.error(f"Could not read list: {e}")

# --------------------------- Single Password Tab ---------------------------

with tabs[0]:
    st.subheader("Single Password Check")
    pw = st.text_input("Enter a password to analyze", type="password", help="This stays in your browser session.")
    min_len = st.number_input("Minimum acceptable length", min_value=4, value=8, step=1)
    run = st.button("Analyze")

    if run:
        if len(pw) < 1:
            st.warning("Please enter a password.")
        else:
            info = categorize_password(pw, commons_set)
            st.markdown("### Results")
            col1, col2, col3 = st.columns(3)
            col1.metric("Length", info["length"])
            col2.metric("Estimated Entropy (bits)", info["entropy_bits"])
            col3.metric("Strength", info["strength"].upper())

            st.write(f"Character set size (estimated): **{info['charset_size']}**")
            st.write(f"In common list: **{info['in_common_list']}**")

            # Policy suggestions
            suggestions = []
            if info["length"] < min_len:
                suggestions.append(f"Use at least {min_len} characters.")
            if info["strength"] != "strong":
                suggestions.append("Use a mix of upper, lower, digits, and symbols.")
                suggestions.append("Prefer passphrases (random words) for length and memorability.")
            if info["in_common_list"]:
                suggestions.append("Avoid passwords found in common lists.")
            if suggestions:
                st.markdown("**Suggestions:**")
                for s in suggestions:
                    st.write("- " + s)

            # ---------------- Simulation (non-cracking) ----------------
            st.markdown("### Brute-force Effort Simulation (Visualization Only)")
            attempts = info["keyspace_estimate"]
            # Assume guesses per second (hypothetical, offline GPU). User-specified for teaching.
            gps = st.slider("Guesses per second (hypothetical attacker speed)", 10, 1_000_000_000, 1_000_000, step=10)
            # Estimate expected attempts (50% on average if uniform) and ETA
            expected_attempts = max(1, attempts // 2)
            eta_seconds = expected_attempts / gps

            st.write(f"Estimated keyspace: **{format_keyspace_display(attempts)}** combinations.")
            st.write(f"Assuming {format_big(gps)} guesses/sec, median time: **~{eta_seconds:,.2f} s**")

            # Progress bar simulation: runs for up to 5 seconds to avoid long waits.
            prog = st.progress(0, text="Simulating…")
            max_runtime = 5.0  # seconds cap for UI
            # fraction of work we "show" in this capped simulation
            work_fraction = min(1.0, max_runtime / max(eta_seconds, 1e-9))
            steps = 100
            for i in range(steps + 1):
                time.sleep(max_runtime / steps)
                prog.progress(i/steps, text="Simulating…")
            st.success("Simulation complete (visualization capped for UX).")

# --------------------------- Batch Analysis Tab ---------------------------

with tabs[1]:
    st.subheader("Batch Password Analysis")
    st.write("Paste one password per line, or upload a CSV/TXT file. Use only passwords you are authorized to assess.")

    upload = st.file_uploader("Upload passwords file (one per line or one-column CSV)", type=["txt", "csv"], key="batch_upload")
    pasted = st.text_area("…or paste passwords here", height=200)
    run_batch = st.button("Analyze Batch")

    pw_list = []
    if upload is not None:
        try:
            raw = upload.read().decode(errors="ignore")
            if upload.name.lower().endswith(".csv"):
                df_u = pd.read_csv(io.StringIO(raw), header=None)
                pw_list.extend([str(x) for x in df_u.iloc[:,0].astype(str).tolist()])
            else:
                pw_list.extend([line.strip() for line in raw.splitlines() if line.strip()])
        except Exception as e:
            st.error(f"Could not read uploaded file: {e}")

    if pasted.strip():
        pw_list.extend([line.strip() for line in pasted.splitlines() if line.strip()])

    if run_batch:
        if not pw_list:
            st.warning("Provide passwords to analyze.")
        else:
            rows = [categorize_password(p, commons_set) for p in pw_list]
            df = pd.DataFrame(rows)
            
            # Create a display version with formatted keyspace
            df_display = df.copy()
            df_display['keyspace_formatted'] = df_display['keyspace_display']
            df_display = df_display.drop(['keyspace_estimate', 'keyspace_display'], axis=1)
            df_display = df_display.rename(columns={'keyspace_formatted': 'keyspace_estimate'})
            
            st.dataframe(df_display, use_container_width=True)

            # Group counts
            counts = df.groupby("strength")["password"].count().reindex(["weak","medium","strong"]).fillna(0).astype(int)
            c1, c2, c3 = st.columns(3)
            c1.metric("Weak", int(counts.get("weak", 0)))
            c2.metric("Medium", int(counts.get("medium", 0)))
            c3.metric("Strong", int(counts.get("strong", 0)))

            st.session_state["last_analysis_df"] = df_display

# --------------------------- Export Tab ---------------------------

with tabs[2]:
    st.subheader("Export Analysis Report")
    df = st.session_state.get("last_analysis_df")
    if df is None:
        st.info("No batch analysis found yet. Run one in the 'Batch Analysis' tab.")
    else:
        # Choose export style
        style = st.selectbox("Export format", ["CSV (all rows)", "TXT (by category)"])
        if style.startswith("CSV"):
            csv_bytes = df.to_csv(index=False).encode()
            st.download_button(
                "Download CSV",
                data=csv_bytes,
                file_name="password_analysis.csv",
                mime="text/csv",
            )
        else:
            # Build category-wise report
            lines = []
            for cat in ["weak","medium","strong"]:
                lines.append(f"=== {cat.upper()} ===")
                sub = df[df["strength"] == cat]
                if sub.empty:
                    lines.append("(none)")
                else:
                    for _, r in sub.iterrows():
                        lines.append(f"- {r['password']} | len={r['length']} | bits={r['entropy_bits']}")
                lines.append("")
            txt_bytes = "\n".join(lines).encode()
            st.download_button(
                "Download TXT",
                data=txt_bytes,
                file_name="password_analysis.txt",
                mime="text/plain",
            )

# --------------------------- About Tab ---------------------------

with tabs[3]:
    st.subheader("About & Safety")
    st.markdown("""
- This app **does not perform dictionary or brute-force cracking**.
- The "simulation" shows **time-to-crack estimates** based on naive keyspace math (for learning).
- For real systems, use modern password hashing (**Argon2, scrypt, bcrypt**) and enforce sane policies:
  - Length ≥ 12–14, passphrases recommended
  - Block known-breached passwords (NIST SP 800-63B guidance)
  - MFA, rate limiting, lockouts, anomaly detection
- Use responsibly and only with authorization.
""")
