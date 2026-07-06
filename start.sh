#!/bin/bash

echo "Starting MySQL container..."
docker start waf-mysql

echo "Starting Redis..."
redis-server --daemonize yes

echo "Activating virtual environment..."
source venv/bin/activate

echo "Starting Backend..."
python backend_target/app.py > backend.log 2>&1 &

echo "Starting Frontend..."
cd dashboard
python -m http.server 3000 > frontend.log 2>&1 &
cd ..

echo "Starting WAF..."
python -m waf.app