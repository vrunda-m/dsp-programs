#!/usr/bin/env python3
"""
End-to-End Encrypted Messaging Client
=====================================
A client that connects to the messaging server and allows secure messaging
using NaCl public-key encryption (Curve25519 + XSalsa20 + Poly1305).
"""

import asyncio
import json
import base64
import ssl
import argparse
from websockets import connect
from nacl.public import PrivateKey, PublicKey, SealedBox
from nacl.encoding import Base64Encoder

class E2EEClient:
    def __init__(self, user_id: str, server_url: str):
        self.user_id = user_id
        self.server_url = server_url
        
        # Generate key pair for this user
        self.private_key = PrivateKey.generate()
        self.public_key = self.private_key.public_key
        self.public_key_b64 = base64.b64encode(bytes(self.public_key)).decode()
        
        print(f"🔑 Generated keypair for user '{user_id}'")
        print(f"🔓 Public key: {self.public_key_b64[:32]}...")
        
        # Storage for other users' public keys
        self.peer_keys = {}
        
    async def receive_messages(self, websocket):
        """Background task to receive and decrypt messages"""
        try:
            while True:
                message = await websocket.recv()
                data = json.loads(message)
                msg_type = data.get("type")
                
                if msg_type == "ack":
                    print(f"✅ Successfully registered as '{data['user_id']}'")
                
                elif msg_type == "pubkey":
                    # Store peer's public key
                    peer_id = data["user_id"]
                    peer_key = data.get("public_key")
                    if peer_key:
                        self.peer_keys[peer_id] = peer_key
                        print(f"🔑 Received public key for '{peer_id}'")
                    else:
                        print(f"❌ No public key available for '{peer_id}'")
                
                elif msg_type == "message":
                    # Decrypt incoming message
                    await self.decrypt_and_display_message(data)
                
                elif msg_type == "pong":
                    print("💓 Server heartbeat")
                
                else:
                    print(f"⚠️ Unknown message type: {msg_type}")
                    
        except Exception as e:
            print(f"❌ Receive error: {e}")
    
    async def decrypt_and_display_message(self, envelope):
        """Decrypt and display an incoming message"""
        try:
            from_user = envelope["from"]
            ciphertext_b64 = envelope["ciphertext"]
            
            # Decode the ciphertext
            ciphertext = base64.b64decode(ciphertext_b64)
            
            # Decrypt using our private key
            sealed_box = SealedBox(self.private_key)
            plaintext_bytes = sealed_box.decrypt(ciphertext)
            plaintext = plaintext_bytes.decode('utf-8')
            
            print(f"\n📨 Message from {from_user}: {plaintext}")
            print("> ", end="", flush=True)  # Restore prompt
            
        except Exception as e:
            print(f"❌ Failed to decrypt message: {e}")
    
    async def send_message(self, websocket, recipient: str, message: str):
        """Encrypt and send a message to a recipient"""
        try:
            # Get recipient's public key if we don't have it
            if recipient not in self.peer_keys:
                await websocket.send(json.dumps({
                    "type": "get_pubkey",
                    "user_id": recipient
                }))
                # Wait a bit for the response
                await asyncio.sleep(0.3)
            
            if recipient not in self.peer_keys:
                print(f"❌ No public key available for '{recipient}'. Make sure they're online.")
                return
            
            # Encrypt the message
            recipient_public_key = PublicKey(base64.b64decode(self.peer_keys[recipient]))
            sealed_box = SealedBox(recipient_public_key)
            ciphertext = sealed_box.encrypt(message.encode('utf-8'))
            ciphertext_b64 = base64.b64encode(ciphertext).decode()
            
            # Send encrypted message
            await websocket.send(json.dumps({
                "type": "send",
                "from": self.user_id,
                "to": recipient,
                "ciphertext": ciphertext_b64
            }))
            
            print(f"✅ Encrypted message sent to '{recipient}'")
            
        except Exception as e:
            print(f"❌ Failed to send message: {e}")
    
    async def get_user_key(self, websocket, user_id: str):
        """Request and display a user's public key"""
        await websocket.send(json.dumps({
            "type": "get_pubkey",
            "user_id": user_id
        }))
        await asyncio.sleep(0.3)
        
        if user_id in self.peer_keys:
            key = self.peer_keys[user_id]
            print(f"🔑 Public key for '{user_id}': {key[:32]}...")
        else:
            print(f"❌ No public key available for '{user_id}'")
    
    def print_help(self):
        """Display available commands"""
        print("\n📋 Available Commands:")
        print("  /msg <user> <message>  - Send encrypted message to user")
        print("  /key <user>           - Show user's public key")
        print("  /users                - List known users")
        print("  /help                 - Show this help")
        print("  /quit                 - Exit the client")
        print()
    
    async def run(self):
        """Main client loop"""
        # Create SSL context (disable verification for demo - DON'T DO THIS IN PRODUCTION!)
        ssl_context = ssl.create_default_context()
        ssl_context.check_hostname = False
        ssl_context.verify_mode = ssl.CERT_NONE
        
        try:
            print(f"🔗 Connecting to server at {self.server_url}...")
            
            # Connect to WebSocket server (note: use None for ssl if server is plain HTTP)
            ssl_param = None if self.server_url.startswith("ws://") else ssl_context
            
            async with connect(self.server_url, ssl=ssl_param) as websocket:
                print("✅ Connected to server")
                
                # Register with server
                await websocket.send(json.dumps({
                    "type": "register",
                    "user_id": self.user_id,
                    "public_key": self.public_key_b64
                }))
                
                # Start background task to receive messages
                receive_task = asyncio.create_task(self.receive_messages(websocket))
                
                # Show help
                self.print_help()
                
                # Main command loop
                while True:
                    try:
                        # Get user input
                        line = await asyncio.get_event_loop().run_in_executor(
                            None, input, "> "
                        )
                        
                        if not line.strip():
                            continue
                        
                        # Parse commands
                        if line.startswith("/quit"):
                            print("👋 Goodbye!")
                            break
                        
                        elif line.startswith("/help"):
                            self.print_help()
                        
                        elif line.startswith("/msg "):
                            try:
                                _, recipient, *message_parts = line.split()
                                message = " ".join(message_parts)
                                if not message:
                                    print("❌ Usage: /msg <user> <message>")
                                    continue
                                await self.send_message(websocket, recipient, message)
                            except ValueError:
                                print("❌ Usage: /msg <user> <message>")
                        
                        elif line.startswith("/key "):
                            try:
                                _, user = line.split(maxsplit=1)
                                await self.get_user_key(websocket, user.strip())
                            except ValueError:
                                print("❌ Usage: /key <user>")
                        
                        elif line.startswith("/users"):
                            if self.peer_keys:
                                print("👥 Known users:")
                                for user in self.peer_keys.keys():
                                    print(f"  - {user}")
                            else:
                                print("👤 No other users known yet")
                        
                        else:
                            print("❌ Unknown command. Type /help for available commands.")
                    
                    except KeyboardInterrupt:
                        print("\n👋 Goodbye!")
                        break
                    except EOFError:
                        print("\n👋 Goodbye!")
                        break
                
                # Cancel background task
                receive_task.cancel()
                
        except Exception as e:
            print(f"❌ Connection error: {e}")

def main():
    parser = argparse.ArgumentParser(description="E2EE Messaging Client")
    parser.add_argument("user_id", help="Your user ID (e.g., alice, bob)")
    parser.add_argument(
        "--server", 
        default="ws://localhost:8000/ws",
        help="WebSocket server URL (default: ws://localhost:8000/ws)"
    )
    
    args = parser.parse_args()
    
    print("🔐 End-to-End Encrypted Messaging Client")
    print("=" * 40)
    
    client = E2EEClient(args.user_id, args.server)
    asyncio.run(client.run())

if __name__ == "__main__":
    main()