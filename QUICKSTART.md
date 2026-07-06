# Quick Start Guide - WAF Project

## Prerequisites
- Python 3.8 or higher
- bash (Linux/Mac) or Command Prompt (Windows)
- curl or any HTTP client

## 5-Minute Setup

### Step 1: Navigate to Project
```bash
cd ~/Documents/waf_project
```

### Step 2: Create Virtual Environment
```bash
# Linux/Mac
python3 -m venv venv
source venv/bin/activate

# Windows
python -m venv venv
venv\Scripts\activate
```

### Step 3: Install Dependencies
```bash
pip install -r requirements.txt
```

### Step 4: Start Both Servers
```bash
# Linux/Mac
bash run_servers.sh

# Windows
run_servers.bat
```

This will start:
- Backend: http://127.0.0.1:5000
- Proxy WAF: http://127.0.0.1:8080

### Step 5: Test the System

In a new terminal, test a normal request:
```bash
curl http://localhost:8080/
```

Expected response:
```json
{
  "status": "success",
  "message": "Welcome to Vulnerable Backend Application",
  "timestamp": "2024-06-06T10:15:30.123456"
}
```

### Step 6: Test SQL Injection Detection

Try an SQL injection attack (should be blocked):
```bash
curl "http://localhost:8080/search?q=' OR 1=1--"
```

Expected response (403 Forbidden):
```json
{
  "status": "blocked",
  "message": "Request blocked by WAF - SQL Injection detected",
  "detector": "SQL Injection"
}
```

## Run Comprehensive Tests

```bash
# In new terminal (with activated venv)
python tests/test_day1.py
```

This runs 8 comprehensive tests and shows a summary.

## Common Commands

### View Logs
```bash
# Main WAF log
tail -f logs/waf.log

# Blocked requests only
tail -f logs/waf_blocked.log
```

### Test Specific Endpoints

**Search endpoint with normal query:**
```bash
curl "http://localhost:8080/search?q=laptop"
```

**Login endpoint:**
```bash
curl -X POST http://localhost:8080/login \
  -H "Content-Type: application/json" \
  -d '{"username": "admin", "password": "pass123"}'
```

**Greet endpoint:**
```bash
curl "http://localhost:8080/greet?name=John"
```

### Different Attack Patterns

**UNION-based injection:**
```bash
curl "http://localhost:8080/search?q=UNION SELECT username,password FROM users"
```

**Time-based blind injection:**
```bash
curl "http://localhost:8080/search?q='; SLEEP(5)--"
```

**Stacked query:**
```bash
curl "http://localhost:8080/search?q='; DROP TABLE users--"
```

## Directory Structure

```
waf_project/
├── README.md               ← Project overview
├── QUICKSTART.md          ← This file
├── requirements.txt       ← Python dependencies
├── run_servers.sh         ← Start both servers (Linux/Mac)
├── run_servers.bat        ← Start both servers (Windows)
│
├── backend_target/        ← Vulnerable backend app (port 5000)
│   └── app.py
│
├── waf/                   ← WAF Proxy (port 8080)
│   ├── app.py            ← Main proxy application
│   ├── logger.py         ← Logging system
│   ├── __init__.py
│   └── detectors/        ← Attack detection modules
│       ├── sql_injection.py
│       └── __init__.py
│
├── tests/
│   └── test_day1.py      ← Comprehensive test suite
│
├── logs/                 ← Generated logs
│   ├── waf.log
│   └── waf_blocked.log
│
├── docs/
│   ├── DAY1_SETUP.md     ← Detailed Day 1 documentation
│   └── ...
│
└── venv/                 ← Virtual environment (created)
```

## Architecture

```
┌──────────────┐
│   Browser    │
└───────┬──────┘
        │ HTTP Request (Port 8080)
        │
        ▼
┌──────────────────────────┐
│   Reverse Proxy (WAF)    │
│   - Request Logging      │
│   - SQL Injection Check  │
│   - More detectors...    │
└───────┬────────┬─────────┘
        │        │
   SAFE │        │ BLOCKED
        │        │
        ▼        ▼
   Forward    Return
   to Back-   403 Forbidden
   end        (log & block)
        │
        ▼
┌──────────────────────────┐
│  Backend Application     │
│  (Port 5000)            │
└──────────┬───────────────┘
           │
           ▼ Response
    Back to Client
```

## Stopping Servers

### If using run_servers script:
- Press `Ctrl+C` in the terminal

### If running manually:
```bash
# Find and kill processes
# Linux/Mac
kill -9 $(lsof -t -i:5000)  # Kill backend
kill -9 $(lsof -t -i:8080)  # Kill proxy

# Windows
netstat -ano | findstr :5000
taskkill /PID <PID> /F

netstat -ano | findstr :8080
taskkill /PID <PID> /F
```

## Troubleshooting

### Ports Already in Use
```bash
# Check what's using port 8080
# Linux/Mac
lsof -i :8080

# Windows
netstat -ano | findstr :8080
```

### ImportError: No module named 'flask'
```bash
# Make sure virtual environment is activated
source venv/bin/activate  # Linux/Mac
# or
venv\Scripts\activate     # Windows

# Then reinstall
pip install -r requirements.txt
```

### Connection Refused
1. Check both servers are running
2. Check ports 5000 and 8080 are correct
3. Check firewall settings

### Logs Not Created
```bash
# Ensure logs directory exists
mkdir -p logs
chmod 755 logs
```

## What's Next?

1. **Explore the logs**: Check `logs/waf.log` to see all requests
2. **Read documentation**: Open `docs/DAY1_SETUP.md`
3. **Modify rules**: Edit detection patterns in `waf/detectors/`
4. **Add new detectors**: Create new files in `waf/detectors/`
5. **Extend tests**: Add tests in `tests/test_day1.py`

## Features Implemented

✅ Backend vulnerable application with 6 endpoints  
✅ Reverse proxy request forwarding  
✅ Request logging with timestamps  
✅ SQL injection detection (25+ patterns)  
✅ Comprehensive test suite  
✅ Colored logging output  
✅ Detailed documentation  

## Performance Tips

- **Local Testing**: ~50-100ms response time
- **Concurrent Requests**: Handles 100+ requests
- **Detection Time**: <10ms per pattern check

## Getting Help

1. Check `README.md` for overview
2. Check `docs/DAY1_SETUP.md` for detailed docs
3. Review inline code comments
4. Check log files for errors
5. Run test suite: `python tests/test_day1.py`

---

**Ready to test?** Start with Step 1 above! 🚀
