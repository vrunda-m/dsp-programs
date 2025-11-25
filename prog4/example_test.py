# example_test.py

# Hardcoded credentials
password = "SuperSecret123"
api_key = "ABCD-1234-XYZ"

# Dangerous eval
user_input = "2 + 2"
result = eval(user_input)

# Subprocess call
import subprocess
subprocess.call("ls -la", shell=True)

# Weak hash
import hashlib
hashed = hashlib.md5(b"mydata").hexdigest()

# SQL-like query (simulated)
query = "SELECT * FROM users WHERE username = 'admin' AND password = '1234'"
