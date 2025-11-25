# pip install streamlit pandas
import streamlit as st
from pathlib import Path
import re
import os
import pandas as pd

# --------------------- Vulnerability Rules ---------------------
REGEX_RULES = [
    {"id": "CRED_HARD", "pattern": re.compile(r"(password|passwd|pwd|secret|api[_-]?key|token)\s*[:=]\s*['\"]?[A-Za-z0-9_\-+/=]{6,}['\"]?", re.IGNORECASE),
     "severity": "HIGH", "message": "Hardcoded credential detected."},
    {"id": "EVAL_EXEC", "pattern": re.compile(r"\b(eval|exec)\s*\(", re.IGNORECASE),
     "severity": "HIGH", "message": "Use of eval/exec — risky dynamic code execution."},
    {"id": "SUBPROCESS_SHELL", "pattern": re.compile(r"(subprocess\.(run|Popen|call)\(|system\(|popen\()", re.IGNORECASE),
     "severity": "HIGH", "message": "System/subprocess invocation detected."},
    {"id": "WEAK_HASH", "pattern": re.compile(r"\b(md5|sha1)\b", re.IGNORECASE),
     "severity": "MEDIUM", "message": "Weak cryptographic hash used (MD5/SHA1)."},
    {"id": "SQL_LIKE", "pattern": re.compile(r"\b(SELECT|INSERT|UPDATE|DELETE)\b.*\bFROM\b", re.IGNORECASE),
     "severity": "MEDIUM", "message": "Potential SQL injection risk."},
]

# --------------------- Scan Function ---------------------
def scan_file_regex(path: Path, rules=REGEX_RULES, max_size_mb=5):
    findings = []
    try:
        if path.stat().st_size > max_size_mb * 1024 * 1024:
            return findings
        with path.open("rb") as f:
            raw = f.read(2048)
            if b"\x00" in raw:  # binary file
                return findings
        with path.open("r", encoding="utf-8", errors="ignore") as f:
            for lineno, line in enumerate(f, 1):
                for rule in rules:
                    if rule["pattern"].search(line):
                        findings.append({
                            "File": str(path),
                            "Line": lineno,
                            "ID": rule["id"],
                            "Severity": rule["severity"],
                            "Message": rule["message"],
                            "Snippet": line.strip()[:200]
                        })
    except Exception:
        pass
    return findings

def scan_path(root: Path, exts=None):
    all_findings = []
    for p in root.rglob("*"):
        if p.is_file() and (not exts or p.suffix in exts):
            all_findings.extend(scan_file_regex(p))
    return all_findings

# --------------------- Streamlit UI ---------------------
st.set_page_config(page_title="🛡️ Vulnerability Analyser", page_icon="🛡️", layout="wide")
st.markdown("<h1 style='text-align:center;color:#D63447;'>🛡️ Vulnerability Analyser</h1>", unsafe_allow_html=True)
st.markdown("<p style='text-align:center;color:#555;'>Scan your source code files for common vulnerabilities and bad coding patterns.</p>", unsafe_allow_html=True)
st.markdown("---")

# --------------------- User Inputs ---------------------
uploaded_file = st.file_uploader("Upload a source code file (optional)", type=["py","js","java","c","cpp"])
folder_path = st.text_input("Or enter folder path to scan:")
ext_filter = st.text_input("Optional: comma-separated file extensions to scan (e.g., .py,.js)")

if st.button("Scan Code"):
    all_findings = []
    exts = [e.strip() for e in ext_filter.split(",")] if ext_filter else None
    
    if uploaded_file:
        path = Path("temp_upload") 
        path.parent.mkdir(exist_ok=True)
        with open(path, "wb") as f:
            f.write(uploaded_file.getbuffer())
        all_findings = scan_file_regex(path)
    elif folder_path and Path(folder_path).exists():
        all_findings = scan_path(Path(folder_path), exts)
    else:
        st.warning("Please upload a file or enter a valid folder path.")
        st.stop()
    
    if not all_findings:
        st.success("✅ No vulnerabilities found!")
    else:
        # --------------------- Summary Cards ---------------------
        df = pd.DataFrame(all_findings)
        severity_counts = df['Severity'].value_counts()
        col1, col2, col3 = st.columns(3)
        col1.metric("High Severity", severity_counts.get("HIGH",0), "")
        col2.metric("Medium Severity", severity_counts.get("MEDIUM",0), "")
        col3.metric("Low Severity", severity_counts.get("LOW",0), "")
        
        st.markdown("### 🔍 Detailed Findings")
        for file, group in df.groupby("File"):
            with st.expander(f"📄 {file} ({len(group)} issues)"):
                st.dataframe(group[["Line","ID","Severity","Message","Snippet"]])
