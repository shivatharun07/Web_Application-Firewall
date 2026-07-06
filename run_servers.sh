#!/bin/bash
# Run both WAF proxy and backend server

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Get script directory
SCRIPT_DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" && pwd )"
cd "$SCRIPT_DIR"

# Check if venv exists
if [ ! -d "venv" ]; then
    echo -e "${RED}❌ Virtual environment not found!${NC}"
    echo -e "${YELLOW}Please run: python3 -m venv venv${NC}"
    exit 1
fi

# Activate virtual environment
echo -e "${BLUE}Activating virtual environment...${NC}"
source venv/bin/activate

# Check if port 5000 is in use
if lsof -Pi :5000 -sTCP:LISTEN -t >/dev/null ; then
    echo -e "${RED}⚠️  Port 5000 is already in use!${NC}"
    echo -e "${YELLOW}Kill process: kill -9 \$(lsof -t -i:5000)${NC}"
    exit 1
fi

# Check if port 8080 is in use
if lsof -Pi :8080 -sTCP:LISTEN -t >/dev/null ; then
    echo -e "${RED}⚠️  Port 8080 is already in use!${NC}"
    echo -e "${YELLOW}Kill process: kill -9 \$(lsof -t -i:8080)${NC}"
    exit 1
fi

# Create logs directory if it doesn't exist
mkdir -p logs

echo -e "${GREEN}✓ Starting WAF System...${NC}\n"

# Start backend in background
echo -e "${BLUE}🚀 Starting Backend Application (Port 5000)...${NC}"
python backend_target/app.py > logs/backend.log 2>&1 &
BACKEND_PID=$!
echo -e "${GREEN}✓ Backend PID: $BACKEND_PID${NC}"

# Wait for backend to start
sleep 2

# Start proxy
echo -e "\n${BLUE}🚀 Starting Reverse Proxy WAF (Port 8080)...${NC}"
python waf/app.py > logs/proxy.log 2>&1 &
PROXY_PID=$!
echo -e "${GREEN}✓ Proxy PID: $PROXY_PID${NC}"

echo -e "\n${GREEN}═══════════════════════════════════════════════════${NC}"
echo -e "${GREEN}✓ WAF System Started Successfully!${NC}"
echo -e "${GREEN}═══════════════════════════════════════════════════${NC}\n"

echo -e "${YELLOW}Services:${NC}"
echo -e "  Backend:  ${BLUE}http://127.0.0.1:5000${NC}"
echo -e "  Proxy:    ${BLUE}http://127.0.0.1:8080${NC}"
echo -e "\n${YELLOW}Logs:${NC}"
echo -e "  Backend:  logs/backend.log"
echo -e "  Proxy:    logs/proxy.log"
echo -e "  WAF:      logs/waf.log"
echo -e "  Blocked:  logs/waf_blocked.log"

echo -e "\n${YELLOW}Quick Test:${NC}"
echo -e "  Normal:   ${BLUE}curl http://localhost:8080/${NC}"
echo -e "  SQL Inj:  ${BLUE}curl \"http://localhost:8080/search?q=' OR 1=1--\"${NC}"

echo -e "\n${YELLOW}Stop Services:${NC}"
echo -e "  Press ${RED}Ctrl+C${NC} or run: ${BLUE}kill $BACKEND_PID $PROXY_PID${NC}\n"

# Wait for signals
trap 'echo -e "\n${RED}Shutting down...${NC}"; kill $BACKEND_PID $PROXY_PID 2>/dev/null; exit' INT TERM

while true; do
    sleep 1
done
