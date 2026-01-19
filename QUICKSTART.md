# Quick Start Guide

## Prerequisites

1. Python 3.8 or higher
2. SecLists repository (cloned locally)

## Setup Steps

### 1. Install Dependencies

```bash
pip install -r requirements.txt
```

### 2. Clone SecLists (if not already present)

```bash
git clone https://github.com/danielmiessler/SecLists.git seclists
```

**Note:** The SecLists repository is large (~500MB). Make sure you have sufficient disk space.

### 3. Configure (Optional)

Edit `config.json` to customize settings:
- API host and port
- SecLists path
- Detection thresholds
- Log file paths

### 4. Start the Server

```bash
python main.py
```

You should see:
```
================================================================================
Security Monitoring System - Initialized
================================================================================
API Server: 0.0.0.0:8080
SecLists Path: ./seclists
Banned IPs: 0
================================================================================

Starting Security Monitoring API Server on 0.0.0.0:8080
Endpoints:
  POST /analyze - Analyze a web request
  GET  /health  - Health check
  GET  /status  - System status
  GET  /ip/<ip> - Get IP information
  POST /ip/<ip>/ban - Ban an IP
  POST /ip/<ip>/unban - Unban an IP
  GET  /banned - List all banned IPs

Press Ctrl+C to stop
```

### 5. Test the System

In another terminal, run:

```bash
python example_usage.py
```

Or test manually with curl:

```bash
# Health check
curl http://localhost:8080/health

# Analyze a request
curl -X POST http://localhost:8080/analyze \
  -H "Content-Type: application/json" \
  -d '{
    "ip": "192.168.1.100",
    "method": "GET",
    "url": "/api/users",
    "headers": {},
    "query_params": {},
    "body": "",
    "user_agent": "Mozilla/5.0"
  }'
```

## Integration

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
        "user_agent": user_agent,
        "timestamp": datetime.now().isoformat()
    }
    
    response = requests.post("http://localhost:8080/analyze", json=payload)
    result = response.json()
    
    return result["allowed"], result
```

### Web Application Integration

Before processing any request in your web application:

1. Extract request data (IP, method, URL, headers, query params, body, user-agent)
2. Send to `/analyze` endpoint
3. If `allowed` is `false`, return 403 Forbidden
4. If `allowed` is `true`, process the request normally

## Monitoring

### View Logs

- **All events**: `log.txt`
- **Accepted requests**: `accept_log.txt`
- **Blocked requests**: `reject_log.txt`

### Check Banned IPs

```bash
# Via API
curl http://localhost:8080/banned

# Or view file
cat banned_ips.txt
```

### System Status

```bash
curl http://localhost:8080/status
```

## Troubleshooting

### SecLists Not Found

If you see "Warning: SecLists path not found", ensure:
1. SecLists is cloned in the correct location
2. The path in `config.json` matches the actual location
3. The directory contains .txt files

### Port Already in Use

If port 8080 is already in use, change it in `config.json`:
```json
{
    "api": {
        "port": 8081
    }
}
```

### Import Errors

Make sure all dependencies are installed:
```bash
pip install -r requirements.txt
```

## Production Deployment

For production use:

1. Use a production WSGI server (e.g., Gunicorn):
```bash
pip install gunicorn
gunicorn -w 4 -b 0.0.0.0:8080 main:app
```

2. Set up proper logging rotation
3. Configure firewall rules
4. Use HTTPS/TLS
5. Set up monitoring and alerting
6. Regular backups of `banned_ips.txt` and log files

## Security Notes

- This tool is for **defensive security only**
- Use in accordance with applicable laws and regulations
- Review and adjust detection thresholds based on your environment
- Regularly update SecLists for latest attack patterns
- Monitor log files for false positives
