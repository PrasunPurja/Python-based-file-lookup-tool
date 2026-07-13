import os
import sys
import requests

VT_API_KEY = os.environ.get("VT_API_KEY")
VT_URL = "https://www.virustotal.com/api/v3/files/{}"

def check_hash(file_hash: str) -> None:
    headers = {"x-apikey": VT_API_KEY}
    response = requests.get(VT_URL.format(file_hash), headers=headers)

    if response.status_code == 404:
        print(f"[!] Hash not found in VirusTotal: {file_hash}")
        return
    if response.status_code != 200:
        print(f"[!] Error {response.status_code}: {response.text}")
        return

    data = response.json()["data"]["attributes"]
    stats = data["last_analysis_stats"]
    malicious = stats["malicious"]
    total = sum(stats.values())

    print(f"Hash:       {file_hash}")
    print(f"Verdict:    {'MALICIOUS' if malicious > 0 else 'Clean'}")
    print(f"Detections: {malicious}/{total} engines")
    print(f"File type:  {data.get('type_description', 'unknown')}")

if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python hash_checker.py <file_hash>")
        sys.exit(1)
    check_hash(sys.argv[1])