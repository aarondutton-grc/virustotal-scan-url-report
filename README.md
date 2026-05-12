# VirusTotal URL Scanner

A Python command-line tool that submits a URL to VirusTotal and reports detection results across multiple antivirus and threat intelligence engines.

---

## Features

- Submits URLs to VirusTotal for fresh analysis via the v3 API
- Displays a detection summary: Malicious, Suspicious, Harmless, Undetected, and Timeout counts
- Lists individual engines that flagged the URL as **Malicious** or **Suspicious**
- Defaults to a known test URL (`malware.wicar.org`) if no input is provided
- Graceful error handling for missing API keys and bad HTTP responses

---

## Requirements

- Python 3.7+
- A [VirusTotal API key](https://www.virustotal.com/gui/join-us) (free tier supported)

Install dependencies:

```bash
pip install requests python-dotenv
```

Or install from file:

```bash
pip install -r requirements.txt
```

---

## Setup

1. Clone or download this repository.
2. Create a `.env` file in the project root:

```env
VT_API_KEY=your_api_key_here
```

3. Run the script:

```bash
python virustotal_url_scanner.py
```

---

## Usage

```
Enter URL to scan (press Enter for default test URL):
```

Press **Enter** to scan the default test URL, or paste any URL to analyze it.

### Example Output

```
Submitting URL for analysis: https://malware.wicar.org/data/eicar.com

URL: https://malware.wicar.org/data/eicar.com
--- Detection Summary ---
  Malicious:  14
  Suspicious: 1
  Harmless:   63
  Undetected: 9
  Timeout:    0

--- Engines flagging as Malicious ---
  Fortinet: malware
  Kaspersky: HEUR:Trojan.Script.Generic
  ...

--- Engines flagging as Suspicious ---
  CrowdStrike: suspicious
```

---

## API Flow

1. **POST** `/api/v3/urls` — submits the URL to VirusTotal for analysis
2. **GET** `/api/v3/urls/{url_id}` — retrieves the analysis report using a Base64-encoded URL ID

---

## Skills Demonstrated

| Skill | Detail |
|---|---|
| REST API integration | VirusTotal v3 API via `requests` |
| Authentication | API key management with `python-dotenv` |
| Encoding | Base64 URL ID encoding per VT v3 spec |
| Error handling | HTTP status checks, missing key detection, `.get()` defaults |
| Security tooling | URL threat analysis, multi-engine detection parsing |
| GRC relevance | Supports threat intelligence and incident triage workflows |

---

## Notes

- Free-tier VirusTotal API keys are rate-limited to **4 requests/minute**. Add `time.sleep()` between calls if scanning in bulk.
- Results reflect the **most recent cached analysis**. For real-time accuracy, the POST submission triggers a fresh scan queue entry.
- This tool is intended for educational and professional portfolio use.

---

## Author

**Aaron Dutton**
License: MIT
