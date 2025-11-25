#!/usr/bin/env python3
"""
End-to-End Encrypted Messaging Server
=====================================
A simple WebSocket server that relays encrypted messages between users.
The server never sees plaintext - it only forwards encrypted ciphertext.
"""

import json
import asyncio
from typing import Dict, List
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
import uvicorn

# Global state
app = FastAPI(title="E2EE Messaging Server")
connections: Dict[str, WebSocket] = {}  # user_id -> WebSocket
public_keys: Dict[str, str] = {}  # user_id -> base64 public key
offline_queue: Dict[str, List[dict]] = {}  # user_id -> list of queued messages

@app.get("/")
async def root():
    return {"message": "E2EE Messaging Server", "active_users": len(connections)}

@app.get("/stats")
async def stats():
    return {
        "active_connections": len(connections),
        "registered_users": len(public_keys),
        "queued_messages": sum(len(queue) for queue in offline_queue.values()),
        "users": list(connections.keys())
    }

@app.websocket("/ws")
async def ws_endpoint(ws: WebSocket):
    await ws.accept()
    user_id = None
    
    try:
        print("🔗 New WebSocket connection established")
        
        # Expect a REGISTER message first
        msg = await ws.receive_text()
        envelope = json.loads(msg)
        
        if envelope.get("type") != "register":
            print("❌ First message must be 'register'")
            await ws.close(code=4000, reason="First message must be register")
            return
        
        user_id = envelope["user_id"].strip()
        public_key = envelope.get("public_key", "")
        
        if not user_id or not public_key:
            print("❌ Missing user_id or public_key")
            await ws.close(code=4001, reason="Missing user_id or public_key")
            return
        
        # Store user information
        public_keys[user_id] = public_key  # base64 encoded public key
        connections[user_id] = ws
        
        print(f"✅ User '{user_id}' registered successfully")
        
        # Send acknowledgment
        await ws.send_text(json.dumps({
            "type": "ack", 
            "user_id": user_id,
            "message": "Registration successful"
        }))
        
        # Deliver any queued messages for this user
        queued = offline_queue.pop(user_id, [])
        if queued:
            print(f"📬 Delivering {len(queued)} queued messages to {user_id}")
            for env in queued:
                await ws.send_text(json.dumps(env))
        
        # Main message handling loop
        while True:
            msg = await ws.receive_text()
            data = json.loads(msg)
            msg_type = data.get("type")
            
            if msg_type == "get_pubkey":
                # Request for another user's public key
                target = data["user_id"].strip()
                pk = public_keys.get(target)
                print(f"🔑 Public key request: {user_id} -> {target}")
                
                await ws.send_text(json.dumps({
                    "type": "pubkey",
                    "user_id": target,
                    "public_key": pk
                }))
            
            elif msg_type == "send":
                # Relay encrypted message (server never sees plaintext!)
                to_user = data["to"].strip()
                from_user = data["from"].strip()
                
                envelope = {
                    "type": "message",
                    "from": from_user,
                    "to": to_user,
                    "ciphertext": data["ciphertext"],  # base64 encrypted data
                    "timestamp": asyncio.get_event_loop().time()
                }
                
                target_ws = connections.get(to_user)
                if target_ws:
                    # User is online - deliver immediately
                    await target_ws.send_text(json.dumps(envelope))
                    print(f"📨 Message relayed: {from_user} -> {to_user} (online)")
                else:
                    # User is offline - queue for later delivery
                    offline_queue.setdefault(to_user, []).append(envelope)
                    print(f"📪 Message queued: {from_user} -> {to_user} (offline)")
            
            elif msg_type == "ping":
                # Heartbeat/keep-alive
                await ws.send_text(json.dumps({"type": "pong"}))
            
            else:
                print(f"⚠️ Unknown message type: {msg_type}")
    
    except WebSocketDisconnect:
        print(f"🔌 User '{user_id}' disconnected")
    except Exception as e:
        print(f"❌ Error for user '{user_id}': {e}")
    finally:
        # Cleanup on disconnect
        if user_id:
            connections.pop(user_id, None)
            print(f"🧹 Cleaned up connection for '{user_id}'")

def main():
    print("🚀 Starting E2EE Messaging Server...")
    print("📡 Server will run on http://localhost:8000")
    print("🔗 WebSocket endpoint: ws://localhost:8000/ws")
    print("📊 Stats endpoint: http://localhost:8000/stats")
    print("🛑 Press Ctrl+C to stop")
    
    uvicorn.run(
        app, 
        host="0.0.0.0", 
        port=8000,
        log_level="info"
    )

if __name__ == "__main__":
    main()