"""
CIA Triad Interactive Streamlit App
===================================
Interactive demonstration of:
1) Confidentiality → XOR encryption/decryption with live controls
2) Integrity → HMAC tamper detection with dynamic messages  
3) Availability → Token bucket rate limiting under attack simulation
"""

import streamlit as st
import secrets
import hmac
import hashlib
import pandas as pd
import plotly.graph_objects as go
import plotly.express as px
from datetime import datetime
import time


# Page configuration
st.set_page_config(
    page_title="CIA Triad Security Demo",
    page_icon="🔐",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Custom CSS for better styling
st.markdown("""
<style>
.metric-card {
    background-color: #f7f7f7;
    padding: 1rem;
    border-radius: 0.5rem;
    border-left: 4px solid #007bff;
}
.success-card {
    background-color: #dff0d8;
    padding: 1rem;
    border-radius: 0.5rem;
    border-left: 4px solid #28a745;
}
.danger-card {
    background-color: #f2dede;
    padding: 1rem;
    border-radius: 0.5rem;
    border-left: 4px solid #dc3545;
}
</style>
""", unsafe_allow_html=True)

st.title("🔐 CIA Triad Security Demonstration")
st.markdown("Interactive simulation of **Confidentiality**, **Integrity**, and **Availability** security principles")

# Initialize session state
if 'encryption_key' not in st.session_state:
    st.session_state.encryption_key = None
if 'hmac_key' not in st.session_state:
    st.session_state.hmac_key = secrets.token_bytes(32)
if 'simulation_results' not in st.session_state:
    st.session_state.simulation_results = None
if 'current_message' not in st.session_state:
    st.session_state.current_message = "Top secret crop yields: 42 tons"
if 'original_message_content' not in st.session_state:
    st.session_state.original_message_content = "Payment=500,Account=12345,TS=2025-08-25T08:00:00+05:30"
if 'modified_message_content' not in st.session_state:
    st.session_state.modified_message_content = "Payment=900,Account=12345,TS=2025-08-25T08:00:00+05:30"

# Sidebar for navigation
st.sidebar.title("🔧 Security Controls")
demo_selection = st.sidebar.selectbox(
    "Choose Security Principle",
    ["🔒 Confidentiality", "✅ Integrity", "🚦 Availability", "📊 All Demos"]
)

# ==================== CONFIDENTIALITY SECTION ====================
def confidentiality_demo():
    st.header("🔒 Confidentiality: Live XOR Encryption")
    st.markdown("**Encrypt and decrypt messages in real-time**")
    
    col1, col2 = st.columns([1, 1])
    
    with col1:
        st.subheader("🎛️ Encryption Controls")
        
        # Initialize default message in session state
        if 'current_message' not in st.session_state:
            st.session_state.current_message = "Top secret crop yields: 42 tons"
        
        # Message input with live update
        message = st.text_area(
            "Secret Message", 
            value=st.session_state.current_message,
            help="Enter any message to encrypt"
        )
        
        # Update session state when message changes
        if message != st.session_state.current_message:
            st.session_state.current_message = message
        
        # Key management
        col_key1, col_key2 = st.columns([1, 1])
        with col_key1:
            if st.button("🔑 Generate New Key", type="primary"):
                if message:
                    st.session_state.encryption_key = secrets.token_bytes(len(message.encode()))
                    st.rerun()
        
        with col_key2:
            if st.button("🎲 Random Message", type="secondary"):
                sample_messages = [
                    "Secret agent meeting at dawn",
                    "Password: super_secure_123",
                    "Bank transfer: $50000",
                    "Launch codes: ALPHA-BETA-7",
                    "Confidential research data"
                ]
                import random
                st.session_state.current_message = random.choice(sample_messages)
                st.rerun()
        
        # Key display
        if message:
            if st.session_state.encryption_key is None or len(st.session_state.encryption_key) != len(message.encode()):
                st.session_state.encryption_key = secrets.token_bytes(len(message.encode()))
            
            st.markdown("**Current Key (first 32 chars):**")
            key_display = st.session_state.encryption_key.hex()[:32] + "..." if len(st.session_state.encryption_key.hex()) > 32 else st.session_state.encryption_key.hex()
            st.code(key_display)
    
    with col2:
        st.subheader("🔐 Encryption Results")
        
        if message:
            try:
                def xor_bytes(data: bytes, key: bytes) -> bytes:
                    return bytes([d ^ k for d, k in zip(data, key)])
                
                message_bytes = message.encode('utf-8')
                key = st.session_state.encryption_key
                
                # Perform encryption/decryption
                ciphertext = xor_bytes(message_bytes, key)
                recovered = xor_bytes(ciphertext, key)
                
                # Display results with status indicators
                st.markdown("**🔓 Original Message:**")
                st.success(message)
                
                st.markdown("**🔒 Encrypted (Hex):**")
                st.code(ciphertext.hex())
                
                st.markdown("**🔓 Decrypted Result:**")
                if recovered.decode('utf-8') == message:
                    st.success(f"✅ Perfect match: {recovered.decode('utf-8')}")
                else:
                    st.error("❌ Decryption failed!")
                
                # Wrong key demonstration
                st.markdown("**🚫 Wrong Key Demo:**")
                wrong_key = secrets.token_bytes(len(message_bytes))
                wrong_result = xor_bytes(ciphertext, wrong_key)
                
                with st.expander("See what happens with wrong key"):
                    st.code(f"Wrong key: {wrong_key.hex()[:32]}...")
                    st.error(f"Gibberish result: {wrong_result.hex()[:32]}...")
                
            except Exception as e:
                st.error(f"Encryption error: {str(e)}")
        else:
            st.info("👆 Enter a message above to see live encryption!")

# ==================== INTEGRITY SECTION ====================
def integrity_demo():
    st.header("✅ Integrity: Live HMAC Verification")
    st.markdown("**Detect message tampering in real-time**")
    
    col1, col2 = st.columns([1, 1])
    
    with col1:
        st.subheader("📝 Message Editor")
        
        # Initialize default messages in session state
        if 'original_message_content' not in st.session_state:
            st.session_state.original_message_content = "Payment=500,Account=12345,TS=2025-08-25T08:00:00+05:30"
        if 'modified_message_content' not in st.session_state:
            st.session_state.modified_message_content = "Payment=900,Account=12345,TS=2025-08-25T08:00:00+05:30"
        
        # Original message
        original_msg = st.text_area(
            "Original Message",
            value=st.session_state.original_message_content,
            help="The authentic message"
        )
        
        # Update session state when original message changes
        if original_msg != st.session_state.original_message_content:
            st.session_state.original_message_content = original_msg
        
        # Modified message for tampering simulation
        modified_msg = st.text_area(
            "Modified Message (Test Tampering)",
            value=st.session_state.modified_message_content,
            help="Modify this to simulate tampering"
        )
        
        # Update session state when modified message changes
        if modified_msg != st.session_state.modified_message_content:
            st.session_state.modified_message_content = modified_msg
        
        # HMAC controls
        col_hmac1, col_hmac2 = st.columns([1, 1])
        with col_hmac1:
            if st.button("🔄 New HMAC Key", type="primary"):
                st.session_state.hmac_key = secrets.token_bytes(32)
                st.rerun()
        
        with col_hmac2:
            if st.button("🔍 Check Integrity", type="secondary"):
                # This will trigger a rerun and update the display
                st.rerun()
    
    with col2:
        st.subheader("🛡️ Integrity Status")
        
        try:
            def sign_hmac(msg: bytes, secret_key: bytes) -> str:
                return hmac.new(secret_key, msg, hashlib.sha256).hexdigest()
            
            # Generate HMACs
            original_bytes = original_msg.encode('utf-8')
            modified_bytes = modified_msg.encode('utf-8')
            
            original_hmac = sign_hmac(original_bytes, st.session_state.hmac_key)
            modified_hmac = sign_hmac(modified_bytes, st.session_state.hmac_key)
            
            # Display HMAC key
            st.markdown("**🔑 HMAC Key (first 16 bytes):**")
            st.code(st.session_state.hmac_key[:16].hex())
            
            # Integrity verification table
            verification_data = {
                "Message": ["Original", "Modified"],
                "Content": [
                    original_msg[:30] + "..." if len(original_msg) > 30 else original_msg,
                    modified_msg[:30] + "..." if len(modified_msg) > 30 else modified_msg
                ],
                "HMAC": [original_hmac[:16] + "...", modified_hmac[:16] + "..."],
                "Status": [
                    "✅ Authentic" if hmac.compare_digest(original_hmac, original_hmac) else "❌ Tampered",
                    "✅ Authentic" if hmac.compare_digest(original_hmac, modified_hmac) else "❌ Tampered"
                ]
            }
            
            df_integrity = pd.DataFrame(verification_data)
            st.dataframe(df_integrity, use_container_width=True, hide_index=True)
            
            # Real-time integrity status
            if original_msg == modified_msg:
                st.success("🔒 **INTEGRITY MAINTAINED** - Messages are identical")
            else:
                st.error("⚠️ **TAMPERING DETECTED** - Messages differ!")
                
                # Highlight differences
                if "Payment=" in original_msg and "Payment=" in modified_msg:
                    try:
                        orig_payment = original_msg.split("Payment=")[1].split(",")[0]
                        mod_payment = modified_msg.split("Payment=")[1].split(",")[0]
                        if orig_payment != mod_payment:
                            st.warning(f"💰 Payment changed: ${orig_payment} → ${mod_payment}")
                    except:
                        pass
            
            # Live HMAC comparison
            st.markdown("**🔍 HMAC Comparison:**")
            col_orig, col_mod = st.columns(2)
            with col_orig:
                st.text("Original HMAC:")
                st.code(original_hmac[:32] + "...")
            with col_mod:
                st.text("Modified HMAC:")
                st.code(modified_hmac[:32] + "...")
                
        except Exception as e:
            st.error(f"HMAC verification error: {str(e)}")

# ==================== AVAILABILITY SECTION ====================
def availability_demo():
    st.header("🚦 Availability: Interactive Rate Limiting")
    st.markdown("**Simulate DDoS attacks and rate limiting protection**")
    
    # Control panel
    st.subheader("🎛️ Attack Simulation Controls")
    
    col1, col2, col3, col4 = st.columns(4)
    
    with col1:
        st.markdown("**Traffic Settings**")
        normal_rps = st.slider("Normal Traffic", 1, 20, 8, help="Legitimate requests/sec")
        attack_rps = st.slider("Attack Traffic", 0, 100, 50, help="Attack requests/sec")
    
    with col2:
        st.markdown("**Attack Timing**")
        attack_start = st.slider("Attack Start", 0, 50, 15, help="When attack begins (sec)")
        attack_duration = st.slider("Attack Duration", 5, 40, 30, help="How long attack lasts (sec)")
        attack_end = min(60, attack_start + attack_duration)
        
    with col3:
        st.markdown("**Rate Limiter**")
        rate_limit = st.slider("Rate Limit", 5, 50, 15, help="Max requests/sec allowed")
        burst_capacity = st.slider("Burst Capacity", 10, 100, 30, help="Token bucket size")
    
    with col4:
        st.markdown("**Simulation**")
        auto_run = st.checkbox("Auto-run on changes", value=True)
        if st.button("🚀 Run Simulation", type="primary") or auto_run:
            with st.spinner("Running simulation..."):
                st.session_state.simulation_results = run_availability_simulation(
                    normal_rps, attack_rps, attack_start, attack_end, rate_limit, burst_capacity
                )
    
    # Display results
    if st.session_state.simulation_results is not None:
        df_results = st.session_state.simulation_results
        
        # Metrics
        st.subheader("📊 Real-time Metrics")
        col1, col2, col3, col4 = st.columns(4)
        
        total_served = df_results["served"].sum()
        total_dropped = df_results["dropped"].sum()
        total_requests = df_results["arrivals"].sum()
        success_rate = (total_served / total_requests * 100) if total_requests > 0 else 0
        
        with col1:
            st.metric("Total Requests", f"{total_requests:,}")
        with col2:
            st.metric("Served", f"{total_served:,}", delta=f"{success_rate:.1f}%")
        with col3:
            st.metric("Dropped", f"{total_dropped:,}", delta=f"-{(total_dropped/total_requests*100):.1f}%")
        with col4:
            st.metric("Protection Level", f"{(total_served/total_requests*100):.0f}%")
        
        # Interactive chart
        fig = go.Figure()
        
        # Served requests (green area)
        fig.add_trace(go.Scatter(
            x=df_results["second"],
            y=df_results["served"],
            mode='lines',
            name='✅ Served',
            line=dict(color='green', width=3),
            fill='tozeroy',
            fillcolor='rgba(0,255,0,0.1)'
        ))
        
        # Dropped requests (red area)
        fig.add_trace(go.Scatter(
            x=df_results["second"],
            y=df_results["dropped"],
            mode='lines',
            name='❌ Dropped',
            line=dict(color='red', width=3),
            fill='tozeroy',
            fillcolor='rgba(255,0,0,0.1)'
        ))
        
        # Total arrivals (blue line)
        fig.add_trace(go.Scatter(
            x=df_results["second"],
            y=df_results["arrivals"],
            mode='lines',
            name='📥 Total Arrivals',
            line=dict(color='blue', width=2, dash='dash'),
            opacity=0.7
        ))
        
        # Rate limit line
        fig.add_hline(y=rate_limit, line_dash="dot", line_color="orange", 
                     annotation_text=f"Rate Limit: {rate_limit} req/s")
        
        # Attack period highlighting
        fig.add_vrect(
            x0=attack_start, x1=attack_end,
            fillcolor="red", opacity=0.1,
            layer="below", line_width=0,
            annotation_text="🚨 Attack Period"
        )
        
        fig.update_layout(
            title="🛡️ Rate Limiting Under DDoS Attack",
            xaxis_title="Time (seconds)",
            yaxis_title="Requests per Second",
            hovermode='x unified',
            height=500,
            showlegend=True
        )
        
        st.plotly_chart(fig, use_container_width=True)
        
        # Live data table
        with st.expander("📋 Detailed Simulation Data (Live Updates)"):
            # Add status indicators
            df_display = df_results.copy()
            df_display['Status'] = df_display.apply(
                lambda row: "🚨 Under Attack" if attack_start <= row['second'] < attack_end else "✅ Normal", 
                axis=1
            )
            df_display['Efficiency'] = (df_display['served'] / df_display['arrivals'] * 100).round(1)
            
            st.dataframe(
                df_display[['second', 'Status', 'arrivals', 'served', 'dropped', 'Efficiency']], 
                use_container_width=True,
                hide_index=True
            )
    else:
        st.info("👆 Adjust the sliders above to see real-time attack simulation!")

# Token Bucket Simulation Function
class TokenBucket:
    def __init__(self, rate_per_sec: float, burst: int):
        self.rate = rate_per_sec
        self.capacity = burst
        self.tokens = burst
        self.last = 0.0

    def allow(self, now: float) -> bool:
        if self.last == 0.0:
            self.last = now
        elapsed = now - self.last
        self.tokens = min(self.capacity, self.tokens + elapsed * self.rate)
        self.last = now
        if self.tokens >= 1.0:
            self.tokens -= 1.0
            return True
        return False

def run_availability_simulation(normal_rps, attack_rps, attack_start, attack_end, rate_limit, burst_capacity):
    """Run the token bucket simulation with given parameters"""
    tb = TokenBucket(rate_limit, burst_capacity)
    results = {"second": [], "served": [], "dropped": [], "arrivals": []}
    
    for t in range(60):  # 60 second simulation
        current_attack_rps = attack_rps if (attack_start <= t < attack_end) else 0
        arrivals = normal_rps + current_attack_rps
        
        served = dropped = 0
        for i in range(arrivals):
            now = t + (i + 0.5) / arrivals
            if tb.allow(now):
                served += 1
            else:
                dropped += 1
        
        results["second"].append(t)
        results["served"].append(served)
        results["dropped"].append(dropped)
        results["arrivals"].append(arrivals)
    
    return pd.DataFrame(results)

# ==================== ALL DEMONSTRATIONS ====================
def all_demonstrations():
    st.header("📊 Complete CIA Triad Dashboard")
    st.markdown("**Interactive overview of all three security principles**")
    
    tab1, tab2, tab3 = st.tabs(["🔒 Confidentiality", "✅ Integrity", "🚦 Availability"])
    
    with tab1:
        confidentiality_demo()
    
    with tab2:
        integrity_demo()
    
    with tab3:
        availability_demo()

# ==================== MAIN APP ====================
def main():
    # Route to appropriate demo
    if demo_selection == "🔒 Confidentiality":
        confidentiality_demo()
    elif demo_selection == "✅ Integrity":
        integrity_demo()
    elif demo_selection == "🚦 Availability":
        availability_demo()
    else:
        all_demonstrations()
    
    # Footer
    st.markdown("---")
    st.markdown(
        f"**🔐 CIA Triad Security Demo** | Built with Streamlit | "
        f"🕒 {datetime.now().strftime('%H:%M:%S')}"
    )

if __name__ == "__main__":
    main()
