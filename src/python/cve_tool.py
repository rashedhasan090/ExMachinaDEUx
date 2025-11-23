import requests
import json
import csv
import os
from datetime import datetime, timedelta

# Configuration
CVE_FEED_URL = "https://cve.circl.lu/api/last"
OUTPUT_DIR = "data"
OUTPUT_FILE = os.path.join(OUTPUT_DIR, "cves.csv")

def fetch_cves():
    """Fetches the latest 30 CVEs from cve.circl.lu."""
    print(f"Fetching latest CVEs from {CVE_FEED_URL}...")
    try:
        response = requests.get(CVE_FEED_URL)
        response.raise_for_status()
        return response.json()
    except requests.RequestException as e:
        print(f"Error fetching CVEs: {e}")
        return []

def process_cves(cve_list):
    """Processes CVE list and extracts relevant fields."""
    processed_data = []
    for item in cve_list:
        cve_id = item.get("id", "Unknown")
        summary = item.get("summary", "No summary available")
        published = item.get("Published", "")
        cvss = item.get("cvss", 0.0)
        
        # Determine severity based on CVSS
        if cvss:
            cvss = float(cvss)
            if cvss >= 9.0:
                severity = "Critical"
            elif cvss >= 7.0:
                severity = "High"
            elif cvss >= 4.0:
                severity = "Medium"
            else:
                severity = "Low"
        else:
            severity = "Unknown"

        processed_data.append({
            "CVE_ID": cve_id,
            "Published": published,
            "CVSS": cvss,
            "Severity": severity,
            "Summary": summary
        })
    return processed_data

def save_to_csv(data):
    """Saves processed data to CSV."""
    if not os.path.exists(OUTPUT_DIR):
        os.makedirs(OUTPUT_DIR)
    
    keys = ["CVE_ID", "Published", "CVSS", "Severity", "Summary"]
    
    try:
        with open(OUTPUT_FILE, 'w', newline='', encoding='utf-8') as f:
            writer = csv.DictWriter(f, fieldnames=keys)
            writer.writeheader()
            writer.writerows(data)
        print(f"Successfully saved {len(data)} CVEs to {OUTPUT_FILE}")
    except IOError as e:
        print(f"Error saving to CSV: {e}")

def main():
    cves = fetch_cves()
    if cves:
        processed = process_cves(cves)
        save_to_csv(processed)
    else:
        print("No CVEs found or error occurred.")

if __name__ == "__main__":
    main()
