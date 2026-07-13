# Hash Checker — VirusTotal Lookup Tool

A small Python script that takes a file hash and checks it against VirusTotal, returning a
clean/malicious verdict along with the detection count from AV engines that have scanned it.

## What this demonstrates
- Calling a real security API (VirusTotal) and handling its response correctly
- Proper secret handling, the API key is read from an environment variable, never hardcoded
  into the script
- Basic command-line tool design in Python (argument handling, clear usage errors)

## How it works
1. Takes a SHA-256 hash as a command-line argument.
2. Queries VirusTotal's `/files/{hash}` endpoint with the key sent as an `x-apikey` header.
3. Parses the response and prints the verdict, detection count, and file type.


## Example Output

**Clean file** (a standard Windows system executable):
```
Hash:       596DB5785836E2230B15A13BA790128B35281A2F1312D01362D5A1F7B46160DB
Verdict:    Clean
Detections: 0/72 engines
File type:  Win32 EXE
```

**Malicious file** (a known malware sample hash from MalwareBazaar):
```
Hash:       44d88612fea8a8f36de82e1278abb02f
Verdict:    MALICIOUS
Detections: 58/70 engines
File type:  Win32 EXE
```

## Testing Notes
Testing was done using only publicly known hashes, a clean hash from a standard Windows
system file, and a known-malicious hash sourced from MalwareBazaar's public
sample list. No actual malware was downloaded or executed; only its hash (public information)
was used to query VirusTotal.
