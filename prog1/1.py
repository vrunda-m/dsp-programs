"""
CIA Triad Simulation in Python
-----------------------------------
1) Confidentiality → XOR one-time pad demo
2) Integrity → HMAC-SHA256 tamper detection
3) Availability → Token Bucket under attack
"""

import secrets
import hmac
import hashlib
import pandas as pd
import matplotlib.pyplot as plt


# ------------------- 1) CONFIDENTIALITY -------------------

def xor_bytes(data: bytes, key: bytes) -> bytes:
    """XOR helper for one-time pad style demo"""
    return bytes([d ^ k for d, k in zip(data, key)])

message = b"Top secret crop yields: 42 tons"
key = secrets.token_bytes(len(message))
ciphertext = xor_bytes(message, key)
recovered = xor_bytes(ciphertext, key)

wrong_key = secrets.token_bytes(len(message))
wrong_recovered = xor_bytes(ciphertext, wrong_key)

print("\n=== 1) Confidentiality ===")
print("Plaintext:", message)
print("Ciphertext (hex):", ciphertext.hex())
print("Recovered with correct key:", recovered)
print("Recovered with WRONG key:", wrong_recovered)


# ------------------- 2) INTEGRITY -------------------

def sign_hmac(msg: bytes, secret_key: bytes) -> str:
    """Generate HMAC-SHA256 signature"""
    return hmac.new(secret_key, msg, hashlib.sha256).hexdigest()

integrity_key = secrets.token_bytes(32)
original_msg = b"Payment=500,Account=12345,TS=2025-08-25T08:00:00+05:30"
original_tag = sign_hmac(original_msg, integrity_key)

tampered_msg = b"Payment=900,Account=12345,TS=2025-08-25T08:00:00+05:30"
tampered_tag = sign_hmac(tampered_msg, integrity_key)

rows = [
    {
        "Label": "Original",
        "Message": original_msg.decode(),
        "HMAC": original_tag,
        "Valid": hmac.compare_digest(original_tag, sign_hmac(original_msg, integrity_key))
    },
    {
        "Label": "Tampered",
        "Message": tampered_msg.decode(),
        "HMAC": tampered_tag,
        "Valid": hmac.compare_digest(original_tag, sign_hmac(tampered_msg, integrity_key))
    }
]
df_integrity = pd.DataFrame(rows)

print("\n=== 2) Integrity (HMAC) ===")
print(df_integrity)


# ------------------- 3) AVAILABILITY -------------------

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

def simulate_availability(seconds=60, normal_rps=8, attack_rps=0, attack_window=(0,0), rate_limit=10, burst=20):
    tb = TokenBucket(rate_limit, burst)
    results = {"second": [], "served": [], "dropped": [], "arrivals": []}

    for t in range(seconds):
        current_attack_rps = attack_rps if (attack_window[0] <= t < attack_window[1]) else 0
        arrivals = normal_rps + current_attack_rps

        s = d = 0
        for i in range(arrivals):
            now = t + (i+0.5)/arrivals
            if tb.allow(now):
                s += 1
            else:
                d += 1
        results["second"].append(t)
        results["served"].append(s)
        results["dropped"].append(d)
        results["arrivals"].append(arrivals)

    return pd.DataFrame(results)

# Normal scenario
df_normal = simulate_availability(seconds=60, normal_rps=8, attack_rps=0)

# Attack scenario
df_attack = simulate_availability(seconds=60, normal_rps=8, attack_rps=25, attack_window=(15,45))

print("\n=== 3) Availability ===")
print("Normal traffic summary:")
print(df_normal[["served", "dropped"]].sum())

print("\nAttack traffic summary:")
print(df_attack[["served", "dropped"]].sum())

# Plot Attack scenario
plt.figure(figsize=(10,5))
plt.plot(df_attack["second"], df_attack["served"], label="Served Requests")
plt.plot(df_attack["second"], df_attack["dropped"], label="Dropped Requests")
plt.title("Availability Under Attack: Served vs Dropped")
plt.xlabel("Time (seconds)")
plt.ylabel("Requests")
plt.legend()
plt.show()