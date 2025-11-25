"""
E2EE Messaging Streamlit Web Interface
=====================================
A web-based interface for the End-to-End Encrypted Messaging System
"""

import streamlit as st
import asyncio
import json
import base64
import time
import requests
from datetime import datetime
from nacl.public import PrivateKey, PublicKey, SealedBox
import websocket
import threading
import queue

# Page configuration
st.set_page_config(
    page_title="E2EE Messaging",
    page_icon="🔐",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Custom CSS
st.markdown("""
<style>
.chat-message {
    padding: 1rem;
    border-radius: 0.5rem;
    margin: 0.5rem 0;
    border-left: 4px solid #007bff;
    background-color: #f8f9fa;
    color: black;
}
.sent-message {
    border-left-color: #28a745;
    background-color: #d4edda;
    margin-left: 2rem;
    color: black;
}
.received-message {
    border-left-color: #007bff;
    background-color: #e3f2fd;
    margin-right: 2rem;
    color: black;
}
.system-message {
    border-left-color: #ffc107;
    background-color: #fff3cd;
    font-style: italic;
    color: black;
}
</style>
""", unsafe_allow_html=True)

class SimpleE2EEClient:
    def __init__(self):
        self.private_key = None
        self.public_key = None
        self.public_key_b64 = None
        self.user_id = None
        self.ws = None
        self.message_queue = queue.Queue()
        self.peer_keys = {}
        self.connected = False
        self.ws_thread = None
        
    def generate_keys(self):
        """Generate new key pair"""
        self.private_key = PrivateKey.generate()
        self.public_key = self.private_key.public_key
        self.public_key_b64 = base64.b64encode(bytes(self.public_key)).decode()
        
    def on_message(self, ws, message):
        """Handle incoming WebSocket messages"""
        try:
            data = json.loads(message)
            self.message_queue.put(data)
        except Exception as e:
            print(f"Message error: {e}")
    
    def on_error(self, ws, error):
        """Handle WebSocket errors"""
        self.message_queue.put({"type": "error", "message": str(error)})
        
    def on_close(self, ws, close_status_code, close_msg):
        """Handle WebSocket close"""
        self.connected = False
        self.message_queue.put({"type": "disconnected"})
        
    def on_open(self, ws):
        """Handle WebSocket open"""
        register_msg = {
            "type": "register",
            "user_id": self.user_id,
            "public_key": self.public_key_b64
        }
        ws.send(json.dumps(register_msg))
        
    def connect(self, user_id, server_url):
        """Connect to WebSocket server"""
        try:
            self.user_id = user_id
            self.generate_keys()
            
            # Convert HTTP URL to WebSocket URL
            ws_url = server_url.replace("http://", "ws://").replace("https://", "wss://")
            if not ws_url.endswith("/ws"):
                ws_url += "/ws"
            
            # Create WebSocket connection
            self.ws = websocket.WebSocketApp(
                ws_url,
                on_open=self.on_open,
                on_message=self.on_message,
                on_error=self.on_error,
                on_close=self.on_close
            )
            
            # Start WebSocket in background thread
            self.ws_thread = threading.Thread(target=self.ws.run_forever)
            self.ws_thread.daemon = True
            self.ws_thread.start()
            
            # Wait a moment for connection
            time.sleep(1)
            self.connected = True
            return True
            
        except Exception as e:
            return False
    
    def disconnect(self):
        """Disconnect from server"""
        if self.ws:
            self.ws.close()
        self.connected = False
        
    def process_messages(self):
        """Process incoming messages from queue"""
        messages = []
        while not self.message_queue.empty():
            try:
                data = self.message_queue.get_nowait()
                msg_type = data.get("type")
                
                if msg_type == "ack":
                    messages.append({"type": "system", "content": f"✅ Connected as '{data['user_id']}'"})
                
                elif msg_type == "pubkey":
                    peer_id = data["user_id"]
                    peer_key = data.get("public_key")
                    if peer_key:
                        self.peer_keys[peer_id] = peer_key
                        
                elif msg_type == "message":
                    # Decrypt incoming message
                    decrypted_msg = self.decrypt_message(data)
                    if decrypted_msg:
                        messages.append(decrypted_msg)
                        
                elif msg_type == "error":
                    messages.append({"type": "system", "content": f"❌ Error: {data['message']}"})
                    
                elif msg_type == "disconnected":
                    messages.append({"type": "system", "content": "🔌 Disconnected from server"})
                    
            except queue.Empty:
                break
                
        return messages
    
    def decrypt_message(self, envelope):
        """Decrypt incoming message"""
        try:
            from_user = envelope["from"]
            ciphertext_b64 = envelope["ciphertext"]
            timestamp = envelope.get("timestamp", time.time())
            
            # Decode and decrypt
            ciphertext = base64.b64decode(ciphertext_b64)
            sealed_box = SealedBox(self.private_key)
            plaintext_bytes = sealed_box.decrypt(ciphertext)
            plaintext = plaintext_bytes.decode('utf-8')
            
            return {
                "type": "received",
                "from": from_user,
                "content": plaintext,
                "timestamp": datetime.fromtimestamp(timestamp).strftime("%H:%M:%S")
            }
            
        except Exception as e:
            return {"type": "system", "content": f"❌ Failed to decrypt message: {e}"}
    
    def send_message(self, recipient, message):
        """Send encrypted message"""
        try:
            # Get recipient's public key if needed
            if recipient not in self.peer_keys:
                self.request_public_key(recipient)
                time.sleep(0.5)  # Wait for response
            
            if recipient not in self.peer_keys:
                return False, "Recipient not found. Make sure they're connected."
            
            # Encrypt message
            recipient_public_key = PublicKey(base64.b64decode(self.peer_keys[recipient]))
            sealed_box = SealedBox(recipient_public_key)
            ciphertext = sealed_box.encrypt(message.encode('utf-8'))
            ciphertext_b64 = base64.b64encode(ciphertext).decode()
            
            # Send encrypted message
            self.ws.send(json.dumps({
                "type": "send",
                "from": self.user_id,
                "to": recipient,
                "ciphertext": ciphertext_b64
            }))
            
            return True, "Message sent successfully"
            
        except Exception as e:
            return False, f"Failed to send message: {e}"
    
    def request_public_key(self, user_id):
        """Request user's public key"""
        try:
            self.ws.send(json.dumps({
                "type": "get_pubkey",
                "user_id": user_id
            }))
            return True
        except Exception as e:
            return False

# Initialize session state
if "client" not in st.session_state:
    st.session_state.client = SimpleE2EEClient()
if "connected" not in st.session_state:
    st.session_state.connected = False
if "messages" not in st.session_state:
    st.session_state.messages = []
if "last_message_count" not in st.session_state:
    st.session_state.last_message_count = 0

# Main UI
st.title("🔐 End-to-End Encrypted Messaging")
st.markdown("Secure messaging with client-side encryption")

# Sidebar - Connection controls
with st.sidebar:
    st.header("🔗 Connection")
    
    # Server settings
    server_url = st.text_input(
        "Server URL", 
        value="http://localhost:8000",
        help="URL of the E2EE messaging server"
    )
    
    user_id = st.text_input(
        "Your Username",
        value="",
        help="Choose a unique username"
    )
    
    # Connection controls
    col1, col2 = st.columns(2)
    with col1:
        if st.button("🔗 Connect", type="primary", disabled=not user_id or st.session_state.connected):
            if st.session_state.client.connect(user_id, server_url):
                st.session_state.connected = True
                st.success("Connected!")
                time.sleep(1)
                st.rerun()
            else:
                st.error("Failed to connect!")
    
    with col2:
        if st.button("🔌 Disconnect", disabled=not st.session_state.connected):
            st.session_state.client.disconnect()
            st.session_state.connected = False
            st.session_state.messages = []
            st.success("Disconnected!")
            time.sleep(1)
            st.rerun()
    
    # Connection status
    if st.session_state.connected:
        st.success("🟢 Connected")
        if st.session_state.client.public_key_b64:
            st.markdown("**Your Public Key:**")
            st.code(st.session_state.client.public_key_b64[:32] + "...", language="text")
    else:
        st.error("🔴 Not Connected")
    
    # Auto-refresh toggle
    auto_refresh = st.checkbox("Auto-refresh", value=True)

# Process incoming messages
if st.session_state.connected:
    new_messages = st.session_state.client.process_messages()
    if new_messages:
        st.session_state.messages.extend(new_messages)

# Main chat interface
if st.session_state.connected:
    st.header("💬 Secure Chat")
    
    # Message composition
    with st.form(key="message_form"):
        col1, col2 = st.columns([3, 1])
        with col1:
            message_text = st.text_input(
                "Message",
                placeholder="Type your encrypted message here...",
                key="message_input"
            )
        with col2:
            recipient = st.text_input(
                "To",
                placeholder="username",
                key="recipient_input"
            )
        
        submit_button = st.form_submit_button("🔒 Send Message", type="primary")
        
        if submit_button and message_text and recipient:
            success, msg = st.session_state.client.send_message(recipient, message_text)
            if success:
                # Add sent message to display
                sent_msg = {
                    "type": "sent",
                    "to": recipient,
                    "content": message_text,
                    "timestamp": datetime.now().strftime("%H:%M:%S")
                }
                st.session_state.messages.append(sent_msg)
                st.success("✅ Message sent!")
                time.sleep(1)
                st.rerun()
            else:
                st.error(f"❌ {msg}")
    
    # Message history
    st.subheader("📜 Message History")
    
    if st.session_state.messages:
        # Show recent messages
        for message in st.session_state.messages[-10:]:
            if message["type"] == "sent":
                st.markdown(f"""
                <div class="chat-message sent-message">
                    <strong>You → {message['to']}</strong> <small>{message['timestamp']}</small><br>
                    {message['content']}
                </div>
                """, unsafe_allow_html=True)
            elif message["type"] == "received":
                st.markdown(f"""
                <div class="chat-message received-message">
                    <strong>{message['from']} → You</strong> <small>{message['timestamp']}</small><br>
                    {message['content']}
                </div>
                """, unsafe_allow_html=True)
            elif message["type"] == "system":
                st.markdown(f"""
                <div class="chat-message system-message">
                    {message['content']}
                </div>
                """, unsafe_allow_html=True)
    else:
        st.info("No messages yet. Send a message to start chatting!")
    
    # Clear messages button
    if st.button("🗑️ Clear Chat History"):
        st.session_state.messages = []
        st.rerun()

else:
    # Not connected
    st.info("👆 Connect to the server using the sidebar to start messaging")
    
    st.subheader("🔐 How it works:")
    st.markdown("""
    1. **Connect** to the E2EE messaging server
    2. **Choose a username** (e.g., alice, bob, charlie)
    3. **Send encrypted messages** to other connected users
    4. **Messages are encrypted** on your device before sending
    5. **Only the recipient** can decrypt and read your messages
    """)
    
    st.subheader("🛡️ Security Features:")
    st.markdown("""
    - **End-to-End Encryption**: Messages encrypted with NaCl (Curve25519)
    - **Zero-Knowledge Server**: Server never sees your plaintext messages
    - **Perfect Forward Secrecy**: New keys generated for each session
    - **No Message Storage**: Messages only stored temporarily in browser
    """)

# Auto-refresh
if auto_refresh and st.session_state.connected:
    time.sleep(2)
    st.rerun()

# Footer
st.markdown("---")
st.markdown("**🔐 E2EE Messaging** | Secure by design | " + 
           f"🕒 {datetime.now().strftime('%H:%M:%S')}")
