import re
from datetime import datetime

# Regex for Apache Combined Log Format:
# 127.0.0.1 - - [14/Jun/2026:20:30:15 +0530] "GET /index.html HTTP/1.1" 200 1043 "http://referrer.com" "Mozilla/5.0"
APACHE_REGEX = re.compile(
    r'^(\S+) (\S+) (\S+) \[(.*?)\] "(.*?)" (\d{3}) (\S+)(?: "(.*?)" "(.*?)")?$'
)

# Regexes for SSH Secure Log Format:
SSH_FAILED_REGEX = re.compile(
    r'Failed (password|publickey) for (invalid user )?(\S+) from (\S+) port (\d+)(?: ssh2)?'
)
SSH_ACCEPTED_REGEX = re.compile(
    r'Accepted (password|publickey) for (\S+) from (\S+) port (\d+)(?: ssh2)?'
)
SSH_INVALID_USER_REGEX = re.compile(
    r'Invalid user (\S+) from (\S+) port (\d+)'
)
SSH_GENERAL_IP_REGEX = re.compile(
    r'from (\S+) port (\d+)'
)

def parse_apache_line(line):
    """Parses a single Apache Combined log line."""
    line = line.strip()
    if not line:
        return None
        
    match = APACHE_REGEX.match(line)
    if not match:
        return None
    
    ip, ident, authuser, timestamp_str, request, status, size, referrer, user_agent = match.groups()
    
    # Parse request field: "METHOD PATH PROTOCOL"
    request_parts = request.split(' ')
    if len(request_parts) >= 3:
        method = request_parts[0]
        path = ' '.join(request_parts[1:-1])
        protocol = request_parts[-1]
    elif len(request_parts) == 2:
        method = request_parts[0]
        path = request_parts[1]
        protocol = "-"
    elif len(request_parts) == 1:
        method = "-"
        path = request_parts[0]
        protocol = "-"
    else:
        method = "-"
        path = "-"
        protocol = "-"

    # Parse response size
    try:
        size = int(size)
    except ValueError:
        size = 0

    # Parse status
    try:
        status = int(status)
    except ValueError:
        status = 0

    # Parse timestamp
    dt = None
    try:
        # e.g., "14/Jun/2026:20:30:15 +0530" -> split on space to get time part
        dt_str = timestamp_str.split(' ')[0]
        dt = datetime.strptime(dt_str, "%d/%b/%Y:%H:%M:%S")
    except Exception:
        pass

    return {
        "ip": ip,
        "timestamp": dt,
        "timestamp_str": timestamp_str,
        "method": method,
        "path": path,
        "protocol": protocol,
        "status": status,
        "size": size,
        "referrer": referrer or "-",
        "user_agent": user_agent or "-",
        "raw": line,
        "log_type": "apache"
    }

def parse_ssh_line(line):
    """Parses a single SSH authentication log line."""
    line = line.strip()
    if not line:
        return None
        
    # Example format: Jun 14 20:30:15 my-server sshd[12345]: Failed password for root from 192.168.1.50 port 54321 ssh2
    parts = line.split(': ', 1)
    if len(parts) < 2:
        return None
    
    header, message = parts[0], parts[1]
    header_parts = header.split()
    if len(header_parts) < 3:
        return None
    
    # SSH logs typically don't have a year, default to current year
    # Timestamp parts are usually: Month Day HH:MM:SS
    timestamp_str = " ".join(header_parts[0:3])
    
    dt = None
    try:
        current_year = datetime.now().year
        dt = datetime.strptime(f"{current_year} {timestamp_str}", "%Y %b %d %H:%M:%S")
    except Exception:
        pass

    ip = "-"
    user = "-"
    port = "-"
    event_type = "info"
    status = "info"
    description = message

    # Check for failure
    failed_match = SSH_FAILED_REGEX.search(message)
    if failed_match:
        method, invalid, user, ip, port = failed_match.groups()
        event_type = "auth_failure"
        status = "failed"
        description = f"Failed SSH login attempt for {user} using {method}"
    else:
        # Check for success
        accepted_match = SSH_ACCEPTED_REGEX.search(message)
        if accepted_match:
            method, user, ip, port = accepted_match.groups()
            event_type = "auth_success"
            status = "success"
            description = f"Successful SSH login for {user} using {method}"
        else:
            # Check for invalid user
            invalid_match = SSH_INVALID_USER_REGEX.search(message)
            if invalid_match:
                user, ip, port = invalid_match.groups()
                event_type = "invalid_user"
                status = "failed"
                description = f"Attempted login with invalid username: {user}"
            else:
                # General IP extraction helper
                ip_match = SSH_GENERAL_IP_REGEX.search(message)
                if ip_match:
                    ip, port = ip_match.groups()
                
                if "connection closed" in message.lower() or "disconnected" in message.lower():
                    event_type = "disconnect"
                    status = "info"
                    description = message
                else:
                    event_type = "general"
                    status = "info"
                    description = message

    return {
        "ip": ip,
        "timestamp": dt,
        "timestamp_str": timestamp_str,
        "user": user,
        "port": port,
        "event_type": event_type,
        "status": status,
        "description": description,
        "raw": line,
        "log_type": "ssh"
    }

def parse_log_file(file_content, log_type):
    """Parses a full log file from raw text content."""
    lines = file_content.splitlines()
    parsed_entries = []
    
    for line in lines:
        if not line.strip():
            continue
        if log_type == "apache":
            parsed = parse_apache_line(line)
        elif log_type == "ssh":
            parsed = parse_ssh_line(line)
        else:
            parsed = None
            
        if parsed:
            parsed_entries.append(parsed)
            
    return parsed_entries
