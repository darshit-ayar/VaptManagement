import os
import requests
from zapv2 import ZAPv2

ZAP_HOST = "zap"
ZAP_PORT = "8095"
API_KEY = "changeme"
ZAP_URL = f"http://{ZAP_HOST}:{ZAP_PORT}"

print(f"Testing connectivity to {ZAP_URL}")

# Test 1: Using proxies (Current way)
print("\n--- Test 1: Using proxies ---")
proxies = {'http': ZAP_URL, 'https': ZAP_URL}
try:
    zap = ZAPv2(proxies=proxies, apikey=API_KEY)
    print(f"Version (via proxies): {zap.core.version}")
except Exception as e:
    print(f"FAILED (proxies): {e}")

# Test 2: Direct connection (No proxies, override base)
print("\n--- Test 2: Direct connection ---")
try:
    # We init with NO proxies
    zap2 = ZAPv2(proxies=None, apikey=API_KEY)
    # We manually override the base URL to point to the port
    # Try adding JSON/ to the base
    zap2.base = f"http://{ZAP_HOST}:{ZAP_PORT}/JSON/"
    
    print(f"Version (direct): {zap2.core.version}")
except Exception as e:
    print(f"FAILED (direct): {e}")

# Test 3: Raw Requests
print("\n--- Test 3: Raw Requests ---")
try:
    val = requests.get(f"{ZAP_URL}/JSON/core/view/version/?apikey={API_KEY}", timeout=5)
    print(f"Raw Request Status: {val.status_code}")
    print(f"Raw Request Text: {val.text}")
except Exception as e:
    print(f"FAILED (raw): {e}")
