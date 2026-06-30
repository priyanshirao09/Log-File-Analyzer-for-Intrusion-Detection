import pandas as pd
from datetime import datetime, timedelta
import re
from urllib.parse import unquote

# Default thresholds for IDS alerts
DEFAULT_CONFIG = {
    "ssh_bf_attempts": 5,        # SSH failed password attempts
    "ssh_bf_window_min": 5,      # SSH window in minutes
    "web_bf_attempts": 10,       # Web login attempts
    "web_bf_window_min": 3,      # Web window in minutes
    "web_scan_threshold": 15,    # Web 404/403 status code count
    "web_scan_window_min": 2,    # Web scanning window in minutes
    "dos_rate_limit": 60,        # Max requests per IP in a 10s window
}

# Web attack signatures for request URI paths
WEB_SIGNATURES = [
    ("SQL Injection (SQLi)", "Critical", 
     re.compile(r"(UNION\s+SELECT|SELECT\s+.*\s+FROM|INSERT\s+INTO|UPDATE\s+.*SET|DELETE\s+FROM|' --|OR\s+\d+\s*=\s*\d+|OR\s+'\w+'\s*=\s*'\w+')", re.IGNORECASE),
     "Detected database commands or SQL syntax pattern in request path."),
    
    ("Path Traversal (LFI/RFI)", "High", 
     re.compile(r"(\.\./|\.\.\\|/etc/passwd|/windows/win\.ini|boot\.ini)", re.IGNORECASE),
     "Detected relative path transitions or sensitive configuration file paths."),
    
    ("Cross-Site Scripting (XSS)", "High", 
     re.compile(r"(<script|javascript:|onerror\s*=|onload\s*=|alert\()", re.IGNORECASE),
     "Detected active HTML/JS injection strings inside the URL parameters."),
     
    ("Sensitive File Probing", "Medium", 
     re.compile(r"(\.env|\.git/|wp-config\.php|config\.json|phpmyadmin)", re.IGNORECASE),
     "Attempt to query server configuration files, repository structure, or administrative tools.")
]

def detect_threats(parsed_entries, config=None):
    """
    Performs analytical threat detection across parsed log entries using pandas.
    Returns a list of alert dictionaries sorted by timestamp descending.
    """
    if not parsed_entries:
        return []
        
    if config is None:
        config = DEFAULT_CONFIG

    # Load entries into DataFrame
    df = pd.DataFrame(parsed_entries)
    
    # Ensure timestamp column is parsed as datetime and sorted
    df['timestamp'] = pd.to_datetime(df['timestamp'])
    df = df.dropna(subset=['timestamp'])
    df = df.sort_values('timestamp').reset_index(drop=True)
    
    alerts = []

    # --- 1. Denial of Service (DoS) Detection ---
    # Scans for extreme request rates from a single IP address
    for ip, ip_df in df.groupby('ip'):
        if ip == '-':
            continue
        # Set index for rolling calculation
        ip_df_time = ip_df.set_index('timestamp')
        
        # Calculate rolling count of requests within a 10 second window
        col = 'raw' if 'raw' in ip_df_time.columns else ip_df_time.columns[0]
        rolling_counts = ip_df_time.rolling('10s')[col].count()
        
        # Filter rolling windows exceeding threshold
        exceeded = rolling_counts[rolling_counts > config["dos_rate_limit"]]
        if not exceeded.empty:
            max_val = int(exceeded.max())
            peak_time = exceeded.idxmax()
            alerts.append({
                "ip": ip,
                "timestamp": peak_time.strftime("%Y-%m-%d %H:%M:%S"),
                "type": "Denial of Service (DoS)",
                "severity": "High",
                "description": f"DoS condition: IP sent {max_val} requests within a 10s window.",
                "details": f"Peak frequency: {max_val} requests/10s (limit: {config['dos_rate_limit']}) triggered at {peak_time}."
            })

    # --- 2. SSH Brute Force Detection ---
    ssh_df = df[df['log_type'] == 'ssh']
    if not ssh_df.empty:
        ssh_fails = ssh_df[ssh_df['status'] == 'failed']
        if not ssh_fails.empty:
            for ip, ip_df in ssh_fails.groupby('ip'):
                if ip == '-':
                    continue
                ip_df = ip_df.sort_values('timestamp')
                ip_df_time = ip_df.set_index('timestamp')
                window_str = f"{config['ssh_bf_window_min']}min"
                
                # Roll count over T minutes window
                col = 'raw' if 'raw' in ip_df_time.columns else ip_df_time.columns[0]
                rolling_fails = ip_df_time.rolling(window_str)[col].count()
                exceeded = rolling_fails[rolling_fails >= config["ssh_bf_attempts"]]
                
                if not exceeded.empty:
                    max_val = int(exceeded.max())
                    peak_time = exceeded.idxmax()
                    
                    # Fetch unique login credentials attempted within window
                    window_start = peak_time - timedelta(minutes=config['ssh_bf_window_min'])
                    attempted_users = ip_df[(ip_df['timestamp'] <= peak_time) & (ip_df['timestamp'] >= window_start)]['user'].unique()
                    users_list = ", ".join([str(u) for u in attempted_users if u != '-'])
                    
                    alerts.append({
                        "ip": ip,
                        "timestamp": peak_time.strftime("%Y-%m-%d %H:%M:%S"),
                        "type": "SSH Brute-Force",
                        "severity": "Critical",
                        "description": f"SSH brute-force: {max_val} failed logins from IP in {config['ssh_bf_window_min']}m.",
                        "details": f"Targeted accounts: [{users_list or 'unknown'}]. Threshold limit: {config['ssh_bf_attempts']} attempts."
                    })

    # --- 3. Web Brute Force Detection (Apache logs) ---
    apache_df = df[df['log_type'] == 'apache']
    if not apache_df.empty:
        auth_paths = ['/login', '/wp-login.php', '/admin', '/signin', '/auth']
        # Check HTTP POST requests to administrative or auth folders
        web_auth = apache_df[
            (apache_df['method'] == 'POST') & 
            (apache_df['path'].str.lower().apply(lambda x: any(p in x for p in auth_paths)))
        ]
        
        if not web_auth.empty:
            for ip, ip_df in web_auth.groupby('ip'):
                if ip == '-':
                    continue
                ip_df = ip_df.sort_values('timestamp')
                ip_df_time = ip_df.set_index('timestamp')
                window_str = f"{config['web_bf_window_min']}min"
                
                col = 'raw' if 'raw' in ip_df_time.columns else ip_df_time.columns[0]
                rolling_posts = ip_df_time.rolling(window_str)[col].count()
                exceeded = rolling_posts[rolling_posts >= config["web_bf_attempts"]]
                
                if not exceeded.empty:
                    max_val = int(exceeded.max())
                    peak_time = exceeded.idxmax()
                    alerts.append({
                        "ip": ip,
                        "timestamp": peak_time.strftime("%Y-%m-%d %H:%M:%S"),
                        "type": "Web Brute-Force",
                        "severity": "High",
                        "description": f"Web brute-force: {max_val} POST requests to login path in {config['web_bf_window_min']}m.",
                        "details": f"Heavy traffic to login endpoints detected. Peak frequency: {max_val} POSTs (limit: {config['web_bf_attempts']})."
                    })

    # --- 4. Directory Scanning Detection (404/403 errors) ---
    if not apache_df.empty:
        scans_df = apache_df[apache_df['status'].isin([403, 404])]
        if not scans_df.empty:
            for ip, ip_df in scans_df.groupby('ip'):
                if ip == '-':
                    continue
                ip_df = ip_df.sort_values('timestamp')
                ip_df_time = ip_df.set_index('timestamp')
                window_str = f"{config['web_scan_window_min']}min"
                
                col = 'raw' if 'raw' in ip_df_time.columns else ip_df_time.columns[0]
                rolling_errors = ip_df_time.rolling(window_str)[col].count()
                exceeded = rolling_errors[rolling_errors >= config["web_scan_threshold"]]
                
                if not exceeded.empty:
                    max_val = int(exceeded.max())
                    peak_time = exceeded.idxmax()
                    alerts.append({
                        "ip": ip,
                        "timestamp": peak_time.strftime("%Y-%m-%d %H:%M:%S"),
                        "type": "Directory Scanning",
                        "severity": "Medium",
                        "description": f"Directory scan: {max_val} client error status codes (403/404) in {config['web_scan_window_min']}m.",
                        "details": f"Attacker IP is probing directory paths. Peak error rate: {max_val} (limit: {config['web_scan_threshold']})."
                    })

    # --- 5. Signature-Based Payload Injection Detection ---
    if not apache_df.empty:
        for _, row in apache_df.iterrows():
            path_str = row['path']
            if not isinstance(path_str, str):
                continue
            
            # Perform URL decoding
            try:
                decoded_path = unquote(path_str)
            except Exception:
                decoded_path = path_str
                
            for name, severity, pattern, reason in WEB_SIGNATURES:
                if pattern.search(decoded_path):
                    # Check row timestamp type
                    ts = row['timestamp']
                    ts_str = ts.strftime("%Y-%m-%d %H:%M:%S") if isinstance(ts, datetime) else str(ts)
                    alerts.append({
                        "ip": row['ip'],
                        "timestamp": ts_str,
                        "type": name,
                        "severity": severity,
                        "description": f"{name} attempt detected from IP {row['ip']}.",
                        "details": f"Matched Payload: \"{decoded_path}\". {reason}"
                    })
                    break # Trigger max 1 signature alert per log row
                    
    # Deduplicate matching alert signatures at the same exact second
    unique_alerts = []
    seen = set()
    for alert in alerts:
        key = (alert['ip'], alert['type'], alert['timestamp'])
        if key not in seen:
            seen.add(key)
            unique_alerts.append(alert)
            
    # Sort list with newest alerts first
    unique_alerts.sort(key=lambda x: x['timestamp'], reverse=True)
    return unique_alerts
