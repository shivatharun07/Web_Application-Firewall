# WAF - Web Application Firewall (Reverse Proxy)

A comprehensive Web Application Firewall built as a reverse proxy to detect and block common web attacks.

## Quick Start

### Prerequisites
- Python 3.8+
- Linux/Mac/Windows

### Setup

1. **Create Virtual Environment**
```bash
cd waf_project
python3 -m venv venv
source venv/bin/activate  # Linux/Mac
# or
venv\Scripts\activate  # Windows
```

2. **Install Dependencies**
```bash
pip install Flask requests redis mysql-connector-python python-dotenv colorlog PyYAML
```

3. **Run Backend Application** (Terminal 1)
```bash
python backend_target/app.py
# Backend running on http://127.0.0.1:5000
```

4. **Run WAF Proxy** (Terminal 2)
```bash
python waf/app.py
# Proxy running on http://127.0.0.1:8080
```

5. **Test the System** (Terminal 3)
```bash
# Normal request (should pass)
curl http://localhost:8080/

# SQL Injection attempt (should be blocked - 403)
curl "http://localhost:8080/search?q=' OR 1=1--"
```

## Architecture

```
Client Request (Port 8080)
    │
    ├─→ Logging
    ├─→ SQL Injection Detection
    ├─→ (Additional detectors)
    │
    ├─→ If Malicious: Return 403 Forbidden
    │
    └─→ If Safe: Forward to Backend (Port 5000)
        │
        └─→ Backend Response → Return to Client
```

## Features Implemented

### Day 1 ✓
- [x] Environment Setup
- [x] Project Structure
- [x] Vulnerable Backend Application (6 endpoints)
- [x] Reverse Proxy with request forwarding
- [x] Request logging system
- [x] SQL Injection detection (25+ patterns)
- [x] Test suite

### Day 2+ (Planned)
- [ ] XSS Detection
- [ ] CSRF Protection
- [ ] Rate Limiting
- [ ] IP-based Blocking
- [ ] Configuration Management (YAML)
- [ ] Redis Caching
- [ ] Database Logging
- [ ] Web Dashboard
- [ ] SSL/TLS Support

## Project Structure

```
waf_project/
├── backend_target/       # Vulnerable backend app (port 5000)
│   └── app.py
├── waf/                  # WAF proxy (port 8080)
│   ├── app.py           # Main application
│   ├── logger.py        # Logging system
│   ├── detectors/       # Detection modules
│   │   └── sql_injection.py
│   └── __init__.py
├── logs/                # Log files
│   ├── waf.log          # All requests
│   └── waf_blocked.log  # Blocked requests only
├── tests/               # Test scripts
│   └── test_day1.py
├── docs/                # Documentation
│   └── DAY1_SETUP.md
├── rules/               # Rule configurations (future)
├── dashboard/           # Web dashboard (future)
├── certs/               # SSL certificates (future)
└── venv/                # Python virtual environment
```

## Endpoints

### Backend (Port 5000)

| Method | Endpoint | Parameters | Notes |
|--------|----------|-----------|-------|
| GET | `/` | - | Home page |
| GET | `/search` | `q` | Query search |
| GET | `/greet` | `name` | Greeting |
| GET | `/page` | `file` | File retrieval |
| POST | `/login` | `{username, password}` | User login |
| POST | `/exec` | `{cmd}` | Command execution |

### WAF Proxy (Port 8080)

- All backend endpoints accessible through proxy
- Extra endpoint: `/waf/status` - Check WAF health

## Testing

Run the comprehensive test suite:

```bash
python tests/test_day1.py
```

Tests include:
- Backend connectivity
- Proxy connectivity
- Normal requests
- Search functionality
- Login endpoint
- SQL Injection detection (5 attack vectors)
- HTTP methods support
- Logging system

## Logging

### Locations
- **Main Log**: `logs/waf.log` - All requests
- **Blocked Log**: `logs/waf_blocked.log` - Only blocked requests

### View Logs
```bash
# Real-time monitoring
tail -f logs/waf.log

# View blocked requests
tail -f logs/waf_blocked.log

# View last 20 lines
tail -n 20 logs/waf.log
```

## Detection Patterns

### SQL Injection (Current)
- `' OR 1=1--`
- `' OR '1'='1`
- `UNION SELECT`
- `UNION ALL SELECT`
- `; DROP TABLE`
- `SLEEP()`, `BENCHMARK()`
- `WAITFOR DELAY`
- `AND 1=1`, `AND 1=2`
- `extractvalue()`, `updatexml()`
- `information_schema`
- And 15+ more patterns...

## Example Requests

### Normal Request
```bash
curl http://localhost:8080/
# Response: 200 OK
```

### SQL Injection (Blocked)
```bash
curl "http://localhost:8080/search?q=' OR 1=1--"
# Response: 403 Forbidden
```

### Login Request
```bash
curl -X POST http://localhost:8080/login \
  -H "Content-Type: application/json" \
  -d '{"username": "user", "password": "pass"}'
# Response: 200 OK
```

## Troubleshooting

### Port Already in Use
```bash
# Find and kill process on port 5000
kill -9 $(lsof -t -i:5000)

# Find and kill process on port 8080
kill -9 $(lsof -t -i:8080)
```

### Permission Denied
```bash
# Make scripts executable
chmod +x backend_target/app.py
chmod +x waf/app.py
```

### Virtual Environment Issues
```bash
# Deactivate current env
deactivate

# Remove old env
rm -rf venv

# Create new env
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

## Documentation

- **[Day 1 Setup](docs/DAY1_SETUP.md)** - Detailed Day 1 implementation guide
- Additional docs coming soon...

## Security Notes

⚠️ **This is an educational project**
- Backend application is intentionally vulnerable
- Not suitable for production use
- For testing and learning purposes only
- Use in isolated development environments

## Performance Metrics

- **Proxy Latency**: < 100ms (local)
- **Detection Time**: < 10ms per request
- **Concurrent Requests**: Tested up to 100+

## Contributing

This is a learning project. Feel free to extend and improve!

## License

Educational Use Only

---

**Status**: Day 1 Complete ✓  
**Last Updated**: June 6, 2024  
**Python Version**: 3.8+  
**Framework**: Flask  
