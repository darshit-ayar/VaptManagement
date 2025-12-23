
import os
import sys
import django
import logging
import shutil
import re
from urllib.parse import urlparse
import socket

# Setup Django path with the trailing space as seen in workspace
sys.path.append("/Users/darshitayar/Desktop/VaptManagement ")
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "vaptmanagement.settings")
django.setup()

from networkscanner.views import normalize_input, run_network_scan
import nmap

# Configure Logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

def check_nmap_binary():
    print("\n--- Checking Nmap Binary ---")
    path = shutil.which("nmap")
    print(f"Nmap path: {path}")
    if path:
        print("Nmap is available.")
    else:
        print("CRITICAL: Nmap is NOT available in PATH. Fallback TCP scan will be used.")

def test_normalize_verbose():
    print("\n--- Testing Normalize Input (Verbose) ---")
    inputs = [
        "192.168.1.1",
        "192.168.1.0/24",
        "https://orangetechnolab.net/",
        "http://orangetechnolab.net",
        "orangetechnolab.net",
        "google.com"
    ]
    for raw in inputs:
        print(f"\nRaw Input: '{raw}'")
        try:
            # Re-implement logic here to trace it if import differs, 
            # but better to call the actual function to see what installed code does.
            scheme, host, base = normalize_input(raw)
            print(f"  -> Scheme: {scheme}")
            print(f"  -> Host:   {host}")
            print(f"  -> Base:   {base}")
            
            # Test resolution
            if host and not "/" in host:
                try:
                    ip = socket.gethostbyname(host)
                    print(f"  -> Resolve: {ip}")
                except Exception as e:
                    print(f"  -> Resolve Failed: {e}")
        except Exception as e:
            print(f"  -> ERROR during normalization: {e}")

def test_nmap_specific():
    print("\n--- Testing Scan Execution ---")
    targets = ["orangetechnolab.net"]
    ports = "80,443"
    args = "-sT -Pn -T4 --open"
    
    for t in targets:
        print(f"\nScanning {t}...")
        try:
            results = run_network_scan(t, ports, args)
            print(f"  Result Count: {len(results)}")
            if not results:
                print("  ! Returned empty results list.")
            
            for r in results:
                print(f"  Host: {r.get('host')} ({r.get('ip')})")
                nmap_raw = r.get('nmap_raw') # might not be in the dict returned by run_network_scan if I didn't include it in return
                # run_network_scan returns "entries", not the full raw obj.
                
                ports_list = r.get('ports', [])
                print(f"  Open Ports: {len(ports_list)}")
                for p in ports_list:
                    print(f"    - {p['port']}/{p['protocol']} : {p['state']} ({p['name']})")
                    
                if r.get('error'):
                     print(f"  Error Key: {r.get('error')}")
                     
        except Exception as e:
            print(f"  Scan Exception: {e}")
            import traceback
            traceback.print_exc()

if __name__ == "__main__":
    check_nmap_binary()
    test_normalize_verbose()
    # test_nmap_specific()
