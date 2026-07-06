#!/bin/bash
# Start servers and run Day 2 tests

cd /home/dharaneesh/Documents/waf_project

# Start backend in background
echo "Starting backend..."
/home/dharaneesh/Documents/waf_project/venv/bin/python backend_target/app.py > logs/backend.log 2>&1 &
BACKEND_PID=$!
sleep 3

# Start proxy in background
echo "Starting proxy..."
/home/dharaneesh/Documents/waf_project/venv/bin/python waf/app.py > logs/proxy.log 2>&1 &
PROXY_PID=$!
sleep 2

# Run tests
echo "Running tests..."
/home/dharaneesh/Documents/waf_project/venv/bin/python tests/test_day2.py

# Cleanup
echo "Cleaning up..."
kill $BACKEND_PID $PROXY_PID 2>/dev/null
