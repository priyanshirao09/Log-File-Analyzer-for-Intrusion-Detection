import json
import pandas as pd
from datetime import datetime

def generate_analytics(parsed_entries, alerts, filename="log_file.log"):
    """
    Aggregates log and threat details using pandas.
    Returns a unified analytics dictionary.
    """
    total_entries = len(parsed_entries)
    total_alerts = len(alerts)
    
    # Return empty template if no entries parsed
    if total_entries == 0:
        return {
            "filename": filename,
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "total_entries": 0,
            "unique_ips": 0,
            "total_alerts": 0,
            "severities": {"Critical": 0, "High": 0, "Medium": 0, "Info": 0},
            "types": {},
            "top_ips": [],
            "remediations": [],
            "alerts": []
        }
        
    df_entries = pd.DataFrame(parsed_entries)
    unique_ips = int(df_entries['ip'].nunique())
    
    # Defaults
    severities = {"Critical": 0, "High": 0, "Medium": 0, "Info": 0}
    types_count = {}
    top_ips = []
    remediations = []
    
    if total_alerts > 0:
        df_alerts = pd.DataFrame(alerts)
        
        # Severity grouping counts
        severity_counts = df_alerts['severity'].value_counts().to_dict()
        for s_name, s_val in severity_counts.items():
            if s_name in severities:
                severities[s_name] = int(s_val)
            else:
                severities[s_name] = int(s_val)
                
        # Alert type grouping counts
        type_counts = df_alerts['type'].value_counts().to_dict()
        types_count = {str(k): int(v) for k, v in type_counts.items()}
        
        # Top 5 offending IPs generating security flags
        top_ip_counts = df_alerts['ip'].value_counts().head(5).to_dict()
        top_ips = [{"ip": str(ip), "count": int(count)} for ip, count in top_ip_counts.items()]
        
        # Propose immediate SOC remediations for Severe (Critical & High) alerts
        severe_ips = df_alerts[df_alerts['severity'].isin(['Critical', 'High'])]['ip'].unique()
        for ip in severe_ips:
            if ip and ip != '-':
                remediations.append({
                    "ip": ip,
                    "action": "Block hostile host at firewall edge.",
                    "commands": [
                        f"sudo iptables -A INPUT -s {ip} -j DROP",
                        f"sudo ufw deny from {ip}"
                    ]
                })

    return {
        "filename": filename,
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "total_entries": total_entries,
        "unique_ips": unique_ips,
        "total_alerts": total_alerts,
        "severities": severities,
        "types": types_count,
        "top_ips": top_ips,
        "remediations": remediations,
        "alerts": alerts
    }

def export_as_json(analytics):
    """Serializes the analytics dictionary into format-indented JSON."""
    return json.dumps(analytics, indent=2)

def export_as_csv(analytics):
    """Flattens the flagged alerts array into a CSV text table."""
    alerts = analytics.get("alerts", [])
    if not alerts:
        return "IP,Timestamp,Type,Severity,Description,Details\n"
        
    df = pd.DataFrame(alerts)
    columns_ordering = ['ip', 'timestamp', 'type', 'severity', 'description', 'details']
    # Filter only columns present in the dataframe
    present_cols = [col for col in columns_ordering if col in df.columns]
    df = df[present_cols]
    return df.to_csv(index=False)

def export_as_html(analytics):
    """Generates a premium print-ready HTML page representing the incident audit report."""
    alerts_rows = ""
    for a in analytics.get("alerts", []):
        sev_class = f"badge-{a['severity'].lower()}"
        alerts_rows += f"""
        <tr>
            <td>{a['timestamp']}</td>
            <td><code>{a['ip']}</code></td>
            <td>{a['type']}</td>
            <td><span class="badge {sev_class}">{a['severity']}</span></td>
            <td>{a['description']}</td>
        </tr>
        """
        
    remed_rows = ""
    for r in analytics.get("remediations", []):
        commands_str = "<br>".join([f"<code>{cmd}</code>" for cmd in r['commands']])
        remed_rows += f"""
        <tr>
            <td><code>{r['ip']}</code></td>
            <td>{r['action']}</td>
            <td>{commands_str}</td>
        </tr>
        """
        
    if not remed_rows:
        remed_rows = "<tr><td colspan='3'>No critical/high threats. No urgent firewall actions required.</td></tr>"
    if not alerts_rows:
        alerts_rows = "<tr><td colspan='5'>No security anomalies flagged. Log file appears clean.</td></tr>"

    html = f"""
    <!DOCTYPE html>
    <html>
    <head>
        <title>SOC Incident Detection Summary Report</title>
        <style>
            body {{ font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; color: #2d3748; line-height: 1.6; margin: 30px; background: #f7fafc; }}
            .container {{ max-width: 960px; margin: 0 auto; background: white; padding: 40px; border-radius: 12px; box-shadow: 0 10px 25px rgba(0,0,0,0.05); }}
            .header-panel {{ display: flex; justify-content: space-between; align-items: center; border-bottom: 3px solid #4f46e5; padding-bottom: 15px; margin-bottom: 20px; }}
            h1 {{ margin: 0; color: #1a202c; font-size: 26px; }}
            h2 {{ color: #2d3748; margin-top: 35px; font-size: 18px; border-bottom: 1px solid #e2e8f0; padding-bottom: 8px; text-transform: uppercase; letter-spacing: 0.5px; }}
            .meta-grid {{ display: grid; grid-template-columns: repeat(2, 1fr); gap: 15px; margin-bottom: 30px; background: #edf2f7; padding: 15px 20px; border-radius: 8px; }}
            .meta-item {{ font-size: 14px; }}
            .meta-label {{ font-weight: 600; color: #4a5568; }}
            .meta-value {{ color: #2d3748; font-family: monospace; }}
            .stat-grid {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 20px; margin-bottom: 30px; }}
            .stat-box {{ background: #ebf8ff; border: 1px solid #bee3f8; padding: 20px 10px; border-radius: 8px; text-align: center; }}
            .stat-box.alerts {{ background: #fff5f5; border: 1px solid #fed7d7; }}
            .stat-num {{ font-size: 28px; font-weight: 700; color: #2b6cb0; }}
            .stat-box.alerts .stat-num {{ color: #c53030; }}
            .stat-lbl {{ font-size: 11px; color: #718096; text-transform: uppercase; font-weight: 600; margin-top: 5px; }}
            table {{ width: 100%; border-collapse: collapse; margin-top: 15px; font-size: 13px; }}
            th, td {{ border: 1px solid #e2e8f0; padding: 12px 14px; text-align: left; }}
            th {{ background: #edf2f7; color: #4a5568; font-weight: 600; text-transform: uppercase; font-size: 11px; }}
            tr:nth-child(even) {{ background: #fafafa; }}
            .badge {{ display: inline-block; padding: 3px 8px; border-radius: 9999px; font-size: 10px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.5px; }}
            .badge-critical {{ background: #fed7d7; color: #9b2c2c; border: 1px solid #feb2b2; }}
            .badge-high {{ background: #feebc8; color: #9c4221; border: 1px solid #fbd38d; }}
            .badge-medium {{ background: #feebc8; color: #b7791f; border: 1px solid #fbd38d; }}
            .badge-info {{ background: #e2e8f0; color: #4a5568; border: 1px solid #cbd5e0; }}
            code {{ font-family: 'Courier New', Courier, monospace; background: #edf2f7; padding: 2px 5px; border-radius: 4px; font-size: 13px; color: #2d3748; }}
            td code {{ color: #e53e3e; }}
            .footer {{ margin-top: 50px; font-size: 11px; color: #a0aec0; border-top: 1px solid #e2e8f0; padding-top: 15px; text-align: center; }}
        </style>
    </head>
    <body>
        <div class="container">
            <div class="header-panel">
                <h1>SOC Audit Report</h1>
                <span class="badge badge-critical" style="padding: 6px 14px; font-size: 11px;">Restricted</span>
            </div>
            
            <div class="meta-grid">
                <div class="meta-item"><span class="meta-label">Analyzed File:</span> <span class="meta-value">{analytics['filename']}</span></div>
                <div class="meta-item"><span class="meta-label">Generation Time:</span> <span class="meta-value">{analytics['timestamp']}</span></div>
            </div>
            
            <div class="stat-grid">
                <div class="stat-box">
                    <div class="stat-num">{analytics['total_entries']}</div>
                    <div class="stat-lbl">Total parsed lines</div>
                </div>
                <div class="stat-box">
                    <div class="stat-num">{analytics['unique_ips']}</div>
                    <div class="stat-lbl">Unique source IPs</div>
                </div>
                <div class="stat-box alerts">
                    <div class="stat-num">{analytics['total_alerts']}</div>
                    <div class="stat-lbl">Flagged Alerts</div>
                </div>
                <div class="stat-box">
                    <div class="stat-num">{analytics['severities']['Critical'] + analytics['severities']['High']}</div>
                    <div class="stat-lbl">Severe Anomalies</div>
                </div>
            </div>
            
            <h2>Anomalies Severity Breakdown</h2>
            <table>
                <tr>
                    <th style="width: 25%;">Critical</th>
                    <th style="width: 25%;">High</th>
                    <th style="width: 25%;">Medium</th>
                    <th style="width: 25%;">Info / Low</th>
                </tr>
                <tr>
                    <td><strong style="color: #9b2c2c; font-size: 18px;">{analytics['severities']['Critical']}</strong></td>
                    <td><strong style="color: #9c4221; font-size: 18px;">{analytics['severities']['High']}</strong></td>
                    <td><strong style="color: #b7791f; font-size: 18px;">{analytics['severities']['Medium']}</strong></td>
                    <td><strong style="color: #4a5568; font-size: 18px;">{analytics['severities']['Info']}</strong></td>
                </tr>
            </table>

            <h2>Recommended Edge Protections (Firewall ACL rules)</h2>
            <table>
                <tr>
                    <th style="width: 20%;">Host IP Address</th>
                    <th style="width: 30%;">Recommended Firewall Action</th>
                    <th style="width: 50%;">Suggested Mitigation Command Rules</th>
                </tr>
                {remed_rows}
            </table>
            
            <h2>Flagged Intrusion Indicators</h2>
            <table>
                <tr>
                    <th style="width: 18%;">Timestamp</th>
                    <th style="width: 15%;">Source IP</th>
                    <th style="width: 20%;">Anomaly Type</th>
                    <th style="width: 12%;">Severity</th>
                    <th style="width: 35%;">Incident Description</th>
                </tr>
                {alerts_rows}
            </table>
            
            <div class="footer">
                Security Information & Event Management (SIEM) Log File Analyzer Report.<br>
                National Forensic Sciences University Placement Showcase &copy; 2026.
            </div>
        </div>
    </body>
    </html>
    """
    return html
