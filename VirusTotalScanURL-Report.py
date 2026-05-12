"""
VirusTotal - URL Report
---------------
Scans a URL using multiple engines and reports back if any of them consider
it Malicious, Suspicious, Harmless or Undetected.

Author: Aaron Dutton
License: MIT

Config:
Set VT_API_KEY in .env file

Requirements:
pip install requests python-dotenv
Or install from file:
pip install -r requirements.txt
"""

import requests
import base64
import os
import sys
from dotenv import load_dotenv

load_dotenv()

API_KEY = os.environ.get("VT_API_KEY")
if not API_KEY:
    print("Error: VT_API_KEY not found in environment.")
    sys.exit(1)

# Prompt for URL with default fallback
user_input = input("Enter URL to scan (press Enter for default test URL): ").strip()
target_url = user_input if user_input else "https://malware.wicar.org/data/eicar.com"

headers = {
    "accept": "application/json",
    "x-apikey": API_KEY
}

# Step 1: Submit URL for analysis
print(f"\nSubmitting URL for analysis: {target_url}")
submit_response = requests.post(
    "https://www.virustotal.com/api/v3/urls",
    headers=headers,
    data={"url": target_url}
)

if submit_response.status_code not in (200, 201):
    print(f"Error submitting URL: HTTP {submit_response.status_code}")
    print(submit_response.text)
    sys.exit(1)

# Step 2: Retrieve the report using the URL ID
url_id = base64.urlsafe_b64encode(target_url.encode()).decode().strip("=")
report_response = requests.get(
    f"https://www.virustotal.com/api/v3/urls/{url_id}",
    headers=headers
)

if report_response.status_code != 200:
    print(f"Error retrieving report: HTTP {report_response.status_code}")
    print(report_response.text)
    sys.exit(1)

data = report_response.json()

# Parse the results
attrs = data["data"]["attributes"]
stats = attrs.get("last_analysis_stats", {})
results = attrs.get("last_analysis_results", {})

print(f"\nURL: {attrs.get('url', target_url)}")
print(f"--- Detection Summary ---")
print(f"  Malicious:  {stats.get('malicious', 0)}")
print(f"  Suspicious: {stats.get('suspicious', 0)}")
print(f"  Harmless:   {stats.get('harmless', 0)}")
print(f"  Undetected: {stats.get('undetected', 0)}")
print(f"  Timeout:    {stats.get('timeout', 0)}")

# Engines that flagged Malicious
malicious_engines = {e: r for e, r in results.items() if r.get("category") == "malicious"}
if malicious_engines:
    print(f"\n--- Engines flagging as Malicious ---")
    for engine, result in malicious_engines.items():
        print(f"  {engine}: {result.get('result', 'N/A')}")
else:
    print("\n  No engines flagged this URL as malicious.")

# Engines that flagged Suspicious
suspicious_engines = {e: r for e, r in results.items() if r.get("category") == "suspicious"}
if suspicious_engines:
    print(f"\n--- Engines flagging as Suspicious ---")
    for engine, result in suspicious_engines.items():
        print(f"  {engine}: {result.get('result', 'N/A')}")