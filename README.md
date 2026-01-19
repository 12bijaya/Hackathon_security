# Security Monitoring and Intrusion Prevention System

A production-ready, Python-based web security monitoring and intrusion prevention tool designed for SOC environments and defensive security operations.

## Features

- **Real SecLists Integration**: Loads payloads directly from SecLists repository (recursive .txt file loading)
- **Multi-Vector Detection**: SQL Injection, XSS, Command Injection, Path Traversal, LFI/RFI, SSRF, Web Fuzzing, Brute Force, Enumeration
- **Behavioral Anomaly Detection**: Detects suspicious patterns even without known payloads
- **Automatic IP Banning**: Instantly bans malicious IPs with persistent storage
- **Comprehensive Logging**: Three-tier logging system (all events, accepted, rejected)
- **RESTful API**: Easy integration with any web application
- **Activity Tracking**: Per-IP behavioral analysis and scoring
- **Production-Ready**: Fully automated, configurable, and audit-ready

## Requirements

- Python 3.8+
- SecLists repository (cloned locally)
- Flask and Flask-CORS

## Installation

1. Clone or download this repository:
```bash
cd security
```

2. Install dependencies:
```bash
pip install -r requirements.txt
```

3. Clone SecLists repository (if not already present):
```bash
git clone https://github.com/danielmiessler/SecLists.git seclists
```

4. Configure the system by editing `config.json`:
```json
{
    "seclists": {
        "path": "./seclists"
    },
    "api": {
        "host": "0.0.0.0",
        "port": 8080
    }
}
```

## Usage

### Starting the Server

```bash
python main.py
```

The server will start on `http://0.0.0.0:8080` by default.

### API Endpoints

#### POST /analyze
Analyze a web request for security threats.

**Request Body:**
```json
{
    "ip": "192.168.1.100",
    "method": "GET",
    "url": "/api/users?id=1",
    "headers": {
        "User-Agent": "Mozilla/5.0...",
        "Accept": "application/json"
    },
    "query_params": {
        "id": "1"
    },
    "body": "",
    "user_agent": "Mozilla/5.0...",
    "timestamp": "2024-01-01T12:00:00"
}
```

**Response (Allowed):**
```json
{
    "allowed": true,
    "decision": "ACCEPT",
    "reason": "Clean request",
    "behavior_score": 5.2,
    "ip": "192.168.1.100"
}
```

**Response (Blocked):**
```json
{
    "allowed": false,
    "decision": "BANNED",
    "reason": "Malicious payload detected: SQL_INJECTION - Payload: ' OR 1=1--",
    "attack_type": "SQL_INJECTION",
    "payload": "' OR 1=1--",
    "ip": "192.168.1.100"
}
```

#### GET /health
Health check endpoint.

#### GET /status
Get system status and statistics.

#### GET /ip/<ip_address>
Get detailed information about a specific IP address.

#### POST /ip/<ip_address>/ban
Manually ban an IP address.

**Request Body:**
```json
{
    "reason": "Manual ban due to suspicious activity",
    "permanent": false
}
```

#### POST /ip/<ip_address>/unban
Unban an IP address.

#### GET /banned
Get list of all currently banned IPs.

## Integration Example

### Python Integration
```python
import requests

def check_request(ip, method, url, headers, query_params, body, user_agent):
    payload = {
        "ip": ip,
        "method": method,
        "url": url,
        "headers": headers,
        "query_params": query_params,
        "body": body,
        "user_agent": user_agent
    }
    
    response = requests.post("http://localhost:8080/analyze", json=payload)
    result = response.json()
    
    if not result["allowed"]:
        # Block the request
        return False, result["reason"]
    
    return True, "Request allowed"
```

### Web Application Integration
Integrate this system into your web application by sending request data to the `/analyze` endpoint before processing requests. If `allowed` is `false`, reject the request and return a 403 Forbidden response.

## Configuration

Edit `config.json` to customize:

- **API Settings**: Host, port, debug mode
- **SecLists Path**: Location of SecLists repository
- **Detection Flags**: Enable/disable specific attack detection types
- **Anomaly Detection**: Thresholds for behavioral analysis
- **IP Banning**: Auto-ban settings and ban duration
- **Logging**: Log file paths and log level
- **Activity Tracking**: Tracking window and limits

## Log Files

The system maintains three log files:

- **log.txt**: All events (accepted, rejected, banned, system events)
- **accept_log.txt**: Only clean/allowed requests
- **reject_log.txt**: Only blocked/malicious requests

Each log entry includes:
- Timestamp
- IP address
- Decision (ACCEPT/REJECT/BANNED)
- Reason
- Attack type (if detected)
- Payload (if malicious)
- Endpoint accessed
- HTTP method
- User-Agent
- Behavior score
- Request count

## Architecture

```
security/
├── main.py                 # Main API server and orchestration
├── config.py              # Configuration management
├── payload_detector.py    # SecLists payload loading and detection
├── anomaly_detector.py    # Behavioral anomaly detection
├── ip_manager.py          # IP banning and management
├── logger.py              # Multi-file logging system
├── activity_tracker.py    # Per-IP activity tracking
├── config.json            # Configuration file
├── banned_ips.txt         # Persistent ban list
├── log.txt                # All events log
├── accept_log.txt         # Accepted requests log
├── reject_log.txt         # Rejected requests log
└── requirements.txt       # Python dependencies
```

## Security Features

1. **Payload Detection**: Matches requests against real SecLists payloads
2. **Pattern Matching**: Regex-based detection for common attack vectors
3. **Behavioral Analysis**: Tracks request rates, endpoint diversity, user agent patterns
4. **Anomaly Scoring**: Calculates behavior scores to detect suspicious activity
5. **Automatic Banning**: Instantly bans IPs on detection
6. **Persistent Bans**: Bans survive server restarts
7. **Comprehensive Logging**: Full audit trail of all security events

## Notes

- The system requires SecLists to be cloned locally
- Banned IPs are stored in `banned_ips.txt` and persist across restarts
- Log files are appended to, not overwritten
- The system is designed for defensive security only
- All detection is based on real-world attack patterns and payloads

## License

This tool is designed for defensive security purposes only. Use responsibly and in accordance with applicable laws and regulations.
