import os
from datetime import datetime
from flask import Flask, request, jsonify, send_from_directory, Response
import pandas as pd

# Import parsing, detection, threat intel, report, and simulation modules
try:
    from backend.parser import parse_log_file
    from backend.detector import detect_threats, DEFAULT_CONFIG
    from backend.threat_intel import lookup_ip, get_blacklist_summary
    from backend.report import generate_analytics, export_as_json, export_as_csv, export_as_html
    from backend.utils import generate_apache_logs, generate_ssh_logs
except ImportError:
    from parser import parse_log_file
    from detector import detect_threats, DEFAULT_CONFIG
    from threat_intel import lookup_ip, get_blacklist_summary
    from report import generate_analytics, export_as_json, export_as_csv, export_as_html
    from utils import generate_apache_logs, generate_ssh_logs


# Point Flask to look for frontend assets in the sibling directory
FRONTEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'frontend'))

app = Flask(__name__, static_folder=None)

# In-memory storage state to hold active logs, alerts, configuration, and filenames
STATE = {
    "parsed_entries": [],
    "alerts": [],
    "filename": "No log file loaded",
    "log_type": None,
    "config": DEFAULT_CONFIG.copy()
}

@app.route('/')
def index():
    """Serves the main SOC Dashboard landing page."""
    return send_from_directory(FRONTEND_DIR, 'index.html')

@app.route('/<path:filename>')
def serve_frontend(filename):
    """Serves static files (HTML, CSS, JS, Fonts, Images) from the frontend folder."""
    return send_from_directory(FRONTEND_DIR, filename)

@app.route('/api/config', methods=['GET', 'POST'])
def handle_config():
    """Retrieves or updates the detection rule thresholds (brute force rates, DoS count, etc.)."""
    if request.method == 'POST':
        data = request.json or {}
        for key in STATE['config']:
            if key in data:
                try:
                    STATE['config'][key] = int(data[key])
                except (ValueError, TypeError):
                    pass
        # Re-run threat detection with the updated rules
        if STATE['parsed_entries']:
            STATE['alerts'] = detect_threats(STATE['parsed_entries'], STATE['config'])
        return jsonify({"status": "success", "config": STATE['config']})
    return jsonify(STATE['config'])

@app.route('/api/generate-samples', methods=['POST'])
def generate_samples():
    """Generates simulated Apache or SSH log files on-the-fly, parses, and analyzes them."""
    data = request.json or {}
    log_type = data.get("type", "apache")
    
    if log_type == "apache":
        content = generate_apache_logs(1300)
        filename = "simulated_apache_access.log"
    elif log_type == "ssh":
        content = generate_ssh_logs(450)
        filename = "simulated_ssh_secure.log"
    else:
        return jsonify({"error": "Unsupported log type"}), 400
        
    entries = parse_log_file(content, log_type)
    alerts = detect_threats(entries, STATE['config'])
    
    STATE['parsed_entries'] = entries
    STATE['alerts'] = alerts
    STATE['filename'] = filename
    STATE['log_type'] = log_type
    
    return jsonify({
        "status": "success",
        "filename": filename,
        "total_parsed": len(entries),
        "total_alerts": len(alerts)
    })

@app.route('/api/upload', methods=['POST'])
def upload_file():
    """Processes uploaded Apache/SSH logs, parsing and running detection rules."""
    if 'file' not in request.files:
        return jsonify({"error": "No file part in request"}), 400
    file = request.files['file']
    if file.filename == '':
        return jsonify({"error": "No file selected"}), 400
        
    log_type = request.form.get("log_type", "apache")
    if log_type not in ("apache", "ssh"):
        return jsonify({"error": "Invalid log format specified"}), 400
        
    try:
        content = file.read().decode('utf-8', errors='ignore')
    except Exception as e:
        return jsonify({"error": f"Failed to read file contents: {str(e)}"}), 400
        
    entries = parse_log_file(content, log_type)
    if not entries:
        return jsonify({"error": "No valid log entries could be parsed. Verify format."}), 400
        
    alerts = detect_threats(entries, STATE['config'])
    
    STATE['parsed_entries'] = entries
    STATE['alerts'] = alerts
    STATE['filename'] = file.filename
    STATE['log_type'] = log_type
    
    return jsonify({
        "status": "success",
        "filename": file.filename,
        "total_parsed": len(entries),
        "total_alerts": len(alerts)
    })

@app.route('/api/dashboard-stats', methods=['GET'])
def get_dashboard_stats():
    """Compiles aggregations for the front-end dashboard metrics and graphs."""
    if not STATE['parsed_entries']:
        return jsonify({"loaded": False})
        
    analytics = generate_analytics(STATE['parsed_entries'], STATE['alerts'], STATE['filename'])
    
    # Resample request rates into 5-minute intervals for visualization
    df = pd.DataFrame(STATE['parsed_entries'])
    df['timestamp'] = pd.to_datetime(df['timestamp'])
    df = df.dropna(subset=['timestamp'])
    df.set_index('timestamp', inplace=True)
    
    # Downsample and count requests
    req_resampled = df.resample('5min')['raw'].count().fillna(0) if not df.empty else pd.Series(dtype=int)
    timeline_labels = [t.strftime("%H:%M") for t in req_resampled.index]
    request_data = [int(val) for val in req_resampled.values]
    
    # Downsample and count alerts matching request timeline
    alert_data = [0] * len(timeline_labels)
    if STATE['alerts']:
        df_alerts = pd.DataFrame(STATE['alerts'])
        df_alerts['timestamp'] = pd.to_datetime(df_alerts['timestamp'])
        df_alerts = df_alerts.dropna(subset=['timestamp'])
        if not df_alerts.empty and not req_resampled.empty:
            df_alerts.set_index('timestamp', inplace=True)
            alert_resampled = df_alerts.resample('5min')['ip'].count().reindex(req_resampled.index, fill_value=0)
            alert_data = [int(val) for val in alert_resampled.values]
        
    return jsonify({
        "loaded": True,
        "filename": STATE['filename'],
        "log_type": STATE['log_type'],
        "total_entries": analytics['total_entries'],
        "unique_ips": analytics['unique_ips'],
        "total_alerts": analytics['total_alerts'],
        "severities": analytics['severities'],
        "types": analytics['types'],
        "top_ips": analytics['top_ips'],
        "timeline": {
            "labels": timeline_labels,
            "requests": request_data,
            "alerts": alert_data
        }
    })

@app.route('/api/alerts', methods=['GET'])
def get_alerts():
    """Lists current alerts with optional filters."""
    severity = request.args.get("severity")
    alert_type = request.args.get("type")
    
    filtered = STATE['alerts']
    if severity:
        filtered = [a for a in filtered if a['severity'].lower() == severity.lower()]
    if alert_type:
        filtered = [a for a in filtered if alert_type.lower() in a['type'].lower()]
        
    return jsonify(filtered)

@app.route('/api/logs', methods=['GET'])
def get_logs():
    """Lists parsed log entries with pagination, status filters, and query search."""
    search = request.args.get("search", "").strip().lower()
    log_type = request.args.get("type", "")
    status_filter = request.args.get("status", "")
    page = int(request.args.get("page", 1))
    per_page = int(request.args.get("per_page", 50))
    
    filtered = STATE['parsed_entries']
    
    if log_type:
        filtered = [e for e in filtered if e['log_type'] == log_type]
        
    if status_filter:
        try:
            status_code = int(status_filter)
            filtered = [e for e in filtered if e.get('status') == status_code]
        except ValueError:
            filtered = [e for e in filtered if str(e.get('status')).lower() == status_filter.lower()]
            
    if search:
        filtered = [
            e for e in filtered 
            if search in e['ip'].lower() or 
               search in e['raw'].lower() or 
               search in str(e.get('path', '')).lower() or 
               search in str(e.get('user', '')).lower()
        ]
        
    total = len(filtered)
    start = (page - 1) * per_page
    end = start + per_page
    paginated = filtered[start:end]
    
    # Serialize datetime to standard string format for UI
    serialized = []
    for item in paginated:
        item_copy = item.copy()
        if isinstance(item_copy.get('timestamp'), datetime):
            item_copy['timestamp'] = item_copy['timestamp'].strftime("%Y-%m-%d %H:%M:%S")
        serialized.append(item_copy)
        
    return jsonify({
        "total": total,
        "page": page,
        "per_page": per_page,
        "logs": serialized
    })

@app.route('/api/lookup-ip', methods=['GET'])
def lookup_ip_endpoint():
    """Performs thread IP lookup and returns intelligence metrics."""
    ip = request.args.get("ip", "").strip()
    if not ip:
        return jsonify({"error": "Missing IP parameter"}), 400
    res = lookup_ip(ip)
    return jsonify(res)

@app.route('/api/blacklist', methods=['GET'])
def get_blacklist():
    """Gets lists of known threat-feed blacklisted IPs."""
    return jsonify(get_blacklist_summary())

@app.route('/api/export', methods=['GET'])
def export_report():
    """Downloads threat reports in JSON, CSV, or printing-formatted HTML."""
    export_format = request.args.get("format", "json").lower()
    
    if not STATE['parsed_entries']:
        return jsonify({"error": "No log analysis in memory to export."}), 400
        
    analytics = generate_analytics(STATE['parsed_entries'], STATE['alerts'], STATE['filename'])
    
    if export_format == "csv":
        content = export_as_csv(analytics)
        mimetype = "text/csv"
        filename = f"intrusion_report_{int(datetime.now().timestamp())}.csv"
    elif export_format == "html":
        content = export_as_html(analytics)
        mimetype = "text/html"
        filename = f"intrusion_report_{int(datetime.now().timestamp())}.html"
    else:
        content = export_as_json(analytics)
        mimetype = "application/json"
        filename = f"intrusion_report_{int(datetime.now().timestamp())}.json"
        
    return Response(
        content,
        mimetype=mimetype,
        headers={
            "Content-Disposition": f"attachment;filename={filename}",
            "Content-Type": mimetype
        }
    )

if __name__ == '__main__':
    # Default local development port
    app.run(host='127.0.0.1', port=5000, debug=True)
