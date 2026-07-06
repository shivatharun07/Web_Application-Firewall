"""
Vulnerable Backend Application for WAF Testing
Port: 5000

This is intentionally vulnerable to demonstrate various attack vectors
that the WAF will detect and block.
"""

import sys

from click import Path
from flask import Flask, request, jsonify
import logging
import sys
from pathlib import Path
sys.path.insert(
    0,
    str(Path(__file__).resolve().parent.parent)
)
from datetime import datetime
from waf.database import (
    log_attack,
    get_attack_stats,
    get_recent_attacks
)
from flask import Response
from io import StringIO
import csv

app = Flask(__name__)

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


@app.route('/', methods=['GET'])
def home():
    """Default home endpoint"""
    logger.info(f"Home page accessed from {request.remote_addr}")
    return jsonify({
        "status": "success",
        "message": "Welcome to Vulnerable Backend Application",
        "timestamp": datetime.now().isoformat()
    })


@app.route('/search', methods=['GET'])
def search():
    """
    Search endpoint - Vulnerable to SQL Injection
    Usage: /search?q=<query>
    """
    query = request.args.get('q', '')
    logger.info(f"Search query: {query}")
    
    # Vulnerable: Direct string concatenation (for demonstration only)
    # In real code, this would execute: SELECT * FROM products WHERE name LIKE '{}';
    response = {
        "status": "success",
        "query": query,
        "results": [
            {"id": 1, "name": "Product A", "price": 100},
            {"id": 2, "name": "Product B", "price": 200}
        ]
    }
    return jsonify(response)


@app.route('/greet', methods=['GET'])
def greet():
    """
    Greeting endpoint - Vulnerable to XSS
    Usage: /greet?name=<name>
    """
    name = request.args.get('name', 'Guest')
    logger.info(f"Greet request for: {name}")
    
    # Vulnerable: Direct user input in response
    response = {
        "status": "success",
        "message": f"Hello, {name}!"
    }
    return jsonify(response)


@app.route('/page', methods=['GET'])
def page():
    """
    Page endpoint - Vulnerable to Path Traversal
    Usage: /page?file=<filename>
    """
    filename = request.args.get('file', 'index.html')
    logger.info(f"Requested file: {filename}")
    
    # Vulnerable: No path sanitization
    # In real code, this might read: open(f"templates/{filename}")
    response = {
        "status": "success",
        "file": filename,
        "content": f"Content of {filename}"
    }
    return jsonify(response)


@app.route('/login', methods=['POST'])
def login():
    """
    Login endpoint - Vulnerable to SQL Injection and Authentication Bypass
    Expects JSON: {"username": "...", "password": "..."}
    """
    data = request.get_json() or {}
    username = data.get('username', '')
    password = data.get('password', '')
    
    logger.info(f"Login attempt: {username}")
    
    # Vulnerable: Direct query with user input
    # In real code: SELECT * FROM users WHERE username='{}' AND password='{}';
    
    if username and password:
        response = {
            "status": "success",
            "message": "Login successful",
            "token": "dummy_token_12345",
            "user": {
                "id": 1,
                "username": username,
                "email": f"{username}@example.com"
            }
        }
    else:
        response = {
            "status": "error",
            "message": "Missing username or password"
        }
    
    return jsonify(response)


@app.route('/exec', methods=['POST'])
def execute():
    """
    Command execution endpoint - Vulnerable to Command Injection
    Expects JSON: {"cmd": "..."}
    """
    data = request.get_json() or {}
    cmd = data.get('cmd', '')
    
    logger.info(f"Execution request: {cmd}")
    
    # Vulnerable: Direct command execution
    # In real code: os.system(cmd)
    
    response = {
        "status": "success",
        "command": cmd,
        "output": f"Command executed: {cmd}",
        "exit_code": 0
    }
    return jsonify(response)


@app.errorhandler(404)
def not_found(error):
    """Handle 404 errors"""
    return jsonify({
        "status": "error",
        "message": "Endpoint not found"
    }), 404

@app.route('/waf/export', methods=['GET'])
def export_attacks():

    try:

        attacks = get_recent_attacks(1000)

        output = StringIO()

        writer = csv.writer(output)

        writer.writerow([
            "ID",
            "Timestamp",
            "Client IP",
            "Attack Type",
            "Method",
            "Detector"
        ])

        for attack in attacks:

            writer.writerow([
                attack["id"],
                attack["timestamp"],
                attack["client_ip"],
                attack["attack_type"],
                attack["method"],
                attack["detector"]
            ])

        return Response(
            output.getvalue(),
            mimetype="text/csv",
            headers={
                "Content-Disposition":
                "attachment; filename=attacks_report.csv"
            }
        )

    except Exception as e:

        return jsonify({
            "status": "error",
            "message": str(e)
        }), 500
@app.errorhandler(500)
def server_error(error):
    """Handle 500 errors"""
    return jsonify({
        "status": "error",
        "message": "Internal server error"
    }), 500



if __name__ == '__main__':
    logger.info("Starting Vulnerable Backend Application on port 5000")
    app.run(host='192.168.100.20', port=5000, debug=True)
