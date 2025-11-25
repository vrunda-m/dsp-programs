# hash_obfuscation_dashboard.py
import streamlit as st
import hashlib
import base64
import re
import io
import textwrap
from datetime import datetime
from pathlib import Path
import secrets

st.set_page_config(page_title="🔐 Hashes & Obfuscation Lab", layout="wide", page_icon="🔒")

# ---------- Helpers ----------
HASH_ALGS = ["md5", "sha1", "sha256", "sha512"]

def compute_hash_bytes(data_bytes: bytes, alg: str) -> str:
    h = hashlib.new(alg)
    h.update(data_bytes)
    return h.hexdigest()

def read_file_bytes(uploaded_file):
    uploaded_file.seek(0)
    return uploaded_file.read()

def strip_comments_and_whitespace(code: str) -> str:
    # Very simple Python-ish minifier: remove comments and leading/trailing blank lines, collapse multiple spaces
    lines = []
    for ln in code.splitlines():
        # remove inline comments starting with # (naive)
        s = re.sub(r"#.*$", "", ln)
        if s.strip():
            lines.append(s.rstrip())
    return "\n".join(lines)

def base64_wrap(code: str, wrapper_name="decoded_func"):
    b64 = base64.b64encode(code.encode("utf-8")).decode("ascii")
    wrapper = textwrap.dedent(f"""
    import base64
    _b = '{b64}'
    {wrapper_name} = base64.b64decode(_b).decode('utf-8')
    exec({wrapper_name})
    """).strip()
    return wrapper

def xor_encode(code: str, key: int=None):
    if key is None:
        key = secrets.randbelow(255) or 1
    b = code.encode("utf-8")
    x = bytes([bb ^ key for bb in b])
    payload = base64.b64encode(x).decode("ascii")
    wrapper = textwrap.dedent(f"""
    import base64
    _k = {key}
    _p = "{payload}"
    _raw = base64.b64decode(_p)
    _dec = bytes([c ^ _k for c in _raw]).decode('utf-8')
    exec(_dec)
    """).strip()
    return wrapper, key

def simple_name_mangle(code: str, prefix="obf_"):
    # Replace function and variable names in a naive way (for demo only)
    # Find simple def/function names and identifiers (very naive)
    def repl_fn(m):
        name = m.group(1)
        return f"def {prefix}{name}("
    code2 = re.sub(r"\bdef\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(", repl_fn, code)
    # mangle simple assignment vars like: foo = ...
    names = set(re.findall(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*=", code2))
    for n in sorted(names, key=len, reverse=True):
        if n in ("def", "return", "import", "from", "class", "for", "if", "while", "with", "as", "in"):
            continue
        code2 = re.sub(rf"\b{n}\b", prefix + n, code2)
    return code2

def make_download_button(data_bytes: bytes, filename: str, label: str):
    st.download_button(label, data=data_bytes, file_name=filename, mime="application/octet-stream")

# ---------- UI ----------
st.markdown("<h1 style='text-align:center;color:#2F6B6B;'>🔐 Hashes & Obfuscation Lab</h1>", unsafe_allow_html=True)
st.markdown("<p style='text-align:center;color:#555;'>Compute hashes, inspect differences, and experiment with simple obfuscation transforms — safe & educational only.</p>", unsafe_allow_html=True)
st.write("---")

col1, col2 = st.columns([2,1])

with col1:
    st.header("1) Hash Generator")
    st.subheader("Input")
    choice = st.radio("Hash input type", ["Text", "Upload file"], index=0, horizontal=True)

    if choice == "Text":
        text_input = st.text_area("Enter text to hash", height=120, value="Hello, world!")
        data_bytes = text_input.encode("utf-8")
        sample_name = "text_input.txt"
    else:
        uploaded = st.file_uploader("Choose a file", type=None, accept_multiple_files=False)
        if uploaded is None:
            st.info("Upload a file to compute hashes.")
            data_bytes = None
            sample_name = "uploaded.bin"
        else:
            data_bytes = read_file_bytes(uploaded)
            sample_name = uploaded.name

    alg = st.selectbox("Algorithm", HASH_ALGS, index=2)
    if st.button("Compute Hash") and data_bytes is not None:
        digest = compute_hash_bytes(data_bytes, alg)
        st.success(f"{alg.upper()} = {digest}")
        # show other hashes too for convenience
        other = {a: compute_hash_bytes(data_bytes, a) for a in HASH_ALGS if a != alg}
        st.write("Other digests:")
        st.code("\n".join([f"{k.upper()}: {v}" for k, v in other.items()]), language=None)
        # download hash as small text file
        make_download_button(digest.encode("utf-8"), f"{sample_name}.{alg}.txt", "Download hash")

    st.markdown("---")
    st.header("2) Hash-Based File Integrity (Quick Compare)")
    st.write("Compute and compare hashes of two inputs to detect changes.")
    left_text = st.text_area("Left input (text or path)", key="left", height=80)
    right_text = st.text_area("Right input (text or path)", key="right", height=80)
    compare_alg = st.selectbox("Compare using", HASH_ALGS, index=2, key="compare_alg")
    if st.button("Compare"):
        b1 = left_text.encode("utf-8")
        b2 = right_text.encode("utf-8")
        h1 = compute_hash_bytes(b1, compare_alg)
        h2 = compute_hash_bytes(b2, compare_alg)
        if h1 == h2:
            st.success("MATCH — inputs are identical (by hash).")
        else:
            st.error("DIFFER — inputs differ.")
        st.write(f"{compare_alg.upper()} left: `{h1}`")
        st.write(f"{compare_alg.upper()} right:`{h2}`")

with col2:
    st.header("Quick Notes")
    st.info("Hashes are one-way digests. Use SHA-256+ for integrity and avoid MD5/SHA1 for security-critical checks.")
    st.warning("Obfuscation shown is for learning — not for hiding malware. Do not use to evade detection or commit harm.")
    st.markdown("**Supported algorithms:** " + ", ".join([h.upper() for h in HASH_ALGS]))
    st.markdown("---")
    st.header("Example usage")
    st.markdown("""
    - Compute SHA-256 of a config file before/after edits to detect tampering.  
    - Experiment: see how a 1-byte change alters the digest (avalanche effect).  
    - Obfuscation: learn how transformations change code readability (not security).
    """)

st.markdown("---")
st.header("3) Obfuscation Playground (Educational)")

left, right = st.columns([2,1])

with left:
    st.subheader("Source code (edit or paste a small Python function)")
    sample_code = textwrap.dedent("""
    def greet(name):
        # friendly greeter
        msg = f"Hello, {name}!"
        print(msg)

    if __name__ == "__main__":
        greet("Alice")
    """).strip()
    src = st.text_area("Python source", value=sample_code, height=220)

    st.markdown("### Choose obfuscation technique")
    obf_choice = st.selectbox("Technique", ["Minify (strip comments)", "Base64-wrap (exec at runtime)",
                                            "XOR-encode + runtime decoder", "Simple name-mangling"], index=0)
    if obf_choice == "XOR-encode + runtime decoder":
        xor_key = st.number_input("XOR key (1-254)", min_value=1, max_value=254, value=secrets.randbelow(254)+1)
    else:
        xor_key = None

    col_a, col_b = st.columns(2)
    with col_a:
        if st.button("Generate Obfuscated Code"):
            if obf_choice == "Minify (strip comments)":
                out = strip_comments_and_whitespace(src)
            elif obf_choice == "Base64-wrap (exec at runtime)":
                out = base64_wrap(src, wrapper_name="__decoded_src")
            elif obf_choice == "XOR-encode + runtime decoder":
                out, used_key = xor_encode(src, key=xor_key)
                st.info(f"Used XOR key: {used_key}")
            elif obf_choice == "Simple name-mangling":
                out = simple_name_mangle(src, prefix="obf_")
            else:
                out = src
            st.markdown("#### Obfuscated Output")
            st.code(out, language="python")
            b = out.encode("utf-8")
            make_download_button(b, f"obf_{datetime.now().strftime('%Y%m%d_%H%M%S')}.py", "Download obfuscated .py")
    with col_b:
        st.markdown("### Explanation")
        if obf_choice == "Minify (strip comments)":
            st.write("- Removes comments/blank lines to reduce readability.")
        elif obf_choice == "Base64-wrap (exec at runtime)":
            st.write("- Encodes the entire source as base64 and constructs a tiny decoder that `exec`s it at runtime.")
            st.write("- Demonstrates how code can be hidden as encoded payloads; investigators decode base64 to inspect.")
        elif obf_choice == "XOR-encode + runtime decoder":
            st.write("- XORs the bytes then base64 encodes the payload; runtime decoder reverses it.")
            st.write("- Key must be present in the wrapper; security-by-obscurity only.")
        elif obf_choice == "Simple name-mangling":
            st.write("- Naive identifier renaming to make variable/function names less readable.")
            st.write("- This is illustrative only and breaks many programs if used blindly.")
        st.write("---")
        st.write("**Safety note:** These transforms are for learning. They do not provide real confidentiality or robust protection. Use for education and code-obfuscation demos only.")

st.markdown("---")
st.header("4) Hands-on exercises (suggested)")
st.write("""
1. Paste a function, minify it, and compare SHA-256 of original vs obfuscated — hashes will differ drastically.  
2. Base64-wrap a small snippet, then manually decode the wrapper to recover the original.  
3. Try XOR-encode with different keys and observe that the decoder must know the key to restore the code.
""")

st.markdown("---")
st.caption("Built for learning. Always follow legal & ethical guidelines when experimenting with code transforms.")
