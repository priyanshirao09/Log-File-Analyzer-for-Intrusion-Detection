import sys
import os

# Insert backend path to resolve local imports
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "backend"))

from backend.parser import parse_apache_line, parse_ssh_line
from backend.detector import detect_threats

def test_apache_parser():
    print("[*] Testing Apache Log Parser...")
    
    # Combined Log Format Line
    line = '198.51.100.42 - - [14/Jun/2026:20:30:15 +0530] "GET /products.php?id=12 HTTP/1.1" 200 4520 "http://referrer.com" "Mozilla/5.0"'
    parsed = parse_apache_line(line)
    
    assert parsed is not None, "Apache line should parse successfully"
    assert parsed["ip"] == "198.51.100.42"
    assert parsed["method"] == "GET"
    assert parsed["path"] == "/products.php?id=12"
    assert parsed["status"] == 200
    assert parsed["size"] == 4520
    assert parsed["referrer"] == "http://referrer.com"
    assert parsed["log_type"] == "apache"
    
    print("[+] Apache Log Parser passed.")

def test_ssh_parser():
    print("[*] Testing SSH Log Parser...")
    
    # 1. Failed Password
    fail_line = "Jun 14 20:30:15 dev-server sshd[12345]: Failed password for invalid user admin from 45.227.254.10 port 54321 ssh2"
    parsed_fail = parse_ssh_line(fail_line)
    assert parsed_fail is not None, "Failed SSH line should parse successfully"
    assert parsed_fail["ip"] == "45.227.254.10"
    assert parsed_fail["user"] == "admin"
    assert parsed_fail["status"] == "failed"
    assert parsed_fail["event_type"] == "auth_failure"
    
    # 2. Accepted Password
    ok_line = "Jun 14 20:30:20 dev-server sshd[12345]: Accepted password for root from 192.168.1.50 port 54322 ssh2"
    parsed_ok = parse_ssh_line(ok_line)
    assert parsed_ok is not None, "Accepted SSH line should parse successfully"
    assert parsed_ok["ip"] == "192.168.1.50"
    assert parsed_ok["user"] == "root"
    assert parsed_ok["status"] == "success"
    assert parsed_ok["event_type"] == "auth_success"

    print("[+] SSH Log Parser passed.")

def test_threat_signatures():
    print("[*] Testing Threat Signature Detections...")
    
    # 1. Test SQL Injection Detection
    sqli_line = {
        "ip": "10.0.0.1",
        "timestamp": "2026-06-14 20:30:00",
        "method": "GET",
        "path": "/products?q=UNION SELECT username, password FROM users",
        "status": 200,
        "log_type": "apache"
    }
    alerts = detect_threats([sqli_line])
    assert len(alerts) == 1, "SQL Injection payload should trigger an alert"
    assert alerts[0]["type"] == "SQL Injection (SQLi)"
    assert alerts[0]["severity"] == "Critical"
    
    # 2. Test Path Traversal
    lfi_line = {
        "ip": "10.0.0.2",
        "timestamp": "2026-06-14 20:30:05",
        "method": "GET",
        "path": "/download.php?file=../../../../etc/passwd",
        "status": 403,
        "log_type": "apache"
    }
    alerts = detect_threats([lfi_line])
    assert len(alerts) == 1, "Path traversal should trigger an alert"
    assert alerts[0]["type"] == "Path Traversal (LFI/RFI)"
    assert alerts[0]["severity"] == "High"

    print("[+] Threat Signatures passed.")

def test_brute_force_detection():
    print("[*] Testing Brute-Force Alert Generators...")
    
    # SSH brute force: 6 failures from same IP in 2 minutes
    entries = []
    for i in range(6):
        entries.append({
            "ip": "45.227.254.10",
            "timestamp": f"2026-06-14 20:10:0{i}",
            "user": "root",
            "status": "failed",
            "log_type": "ssh",
            "raw": f"Failed password for root from 45.227.254.10 port {50000+i} ssh2"
        })
        
    alerts = detect_threats(entries)
    
    # We should have at least 1 SSH Brute Force alert
    bf_alerts = [a for a in alerts if a["type"] == "SSH Brute-Force"]
    assert len(bf_alerts) >= 1, "Concentrated SSH failures should trigger SSH Brute-Force alert"
    assert bf_alerts[0]["ip"] == "45.227.254.10"
    
    print("[+] SSH Brute-Force rules passed.")

if __name__ == "__main__":
    print("=========================================")
    print("  RUNNING SOC DETECTION ENGINE TESTS     ")
    print("=========================================")
    try:
        test_apache_parser()
        test_ssh_parser()
        test_threat_signatures()
        test_brute_force_detection()
        print("=========================================")
        print("  ALL TESTS PASSED SUCCESSFULLY!         ")
        print("=========================================")
        sys.exit(0)
    except AssertionError as e:
        print(f"[-] TEST FAILURE: {e}")
        sys.exit(1)
