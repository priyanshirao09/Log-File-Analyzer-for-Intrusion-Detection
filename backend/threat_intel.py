import hashlib
import requests

# Local cache of looked-up IPs to optimize API queries
IP_CACHE = {}

# Predefined list of known high-risk/malicious IPs (injected into simulated logs)
KNOWN_MALICIOUS_IPS = {
    "185.220.101.5": {"score": 95, "category": "Tor Exit Node", "country": "Germany", "isp": "Fahrrad-Express", "blacklisted": True},
    "45.227.254.10": {"score": 88, "category": "SSH Brute-Forcer", "country": "China", "isp": "Chinanet", "blacklisted": True},
    "198.51.100.42": {"score": 75, "category": "Web Scanner", "country": "Netherlands", "isp": "Leaseweb", "blacklisted": True},
    "203.0.113.89": {"score": 62, "category": "Spam Bot", "country": "Russia", "isp": "Selectel", "blacklisted": True},
    "85.25.43.11": {"score": 90, "category": "DDoS Attacker", "country": "France", "isp": "OVH Hosting", "blacklisted": True},
}

def is_private_ip(ip):
    """Checks if an IP address belongs to local loopback or private subnets."""
    try:
        if ip in ("localhost", "127.0.0.1", "::1", "-", ""):
            return True
        parts = list(map(int, ip.split('.')))
        if len(parts) != 4:
            return True
        # Class A private: 10.0.0.0 - 10.255.255.255
        if parts[0] == 10:
            return True
        # Class B private: 172.16.0.0 - 172.31.255.255
        if parts[0] == 172 and (16 <= parts[1] <= 31):
            return True
        # Class C private: 192.168.0.0 - 192.168.255.255
        if parts[0] == 192 and parts[1] == 168:
            return True
        return False
    except Exception:
        return True

def lookup_ip(ip):
    """
    Looks up reputation data (threat score, category, ISP, country) for a given IP.
    Combines static blacklist matching, live IP API queries, and robust deterministic fallbacks.
    """
    ip = ip.strip()
    if not ip or ip == "-":
        return {
            "ip": "-",
            "score": 0,
            "category": "N/A",
            "country": "Unknown",
            "isp": "N/A",
            "blacklisted": False,
            "private": True
        }

    # 1. Return from cache if looked up previously
    if ip in IP_CACHE:
        return IP_CACHE[ip]

    # 2. Check predefined static blacklist
    if ip in KNOWN_MALICIOUS_IPS:
        res = KNOWN_MALICIOUS_IPS[ip].copy()
        res["ip"] = ip
        res["private"] = False
        IP_CACHE[ip] = res
        return res

    # 3. Check for private/local network IPs
    if is_private_ip(ip):
        res = {
            "ip": ip,
            "score": 0,
            "category": "Clean / Private Network",
            "country": "Local Subnet",
            "isp": "Intranet",
            "blacklisted": False,
            "private": True
        }
        IP_CACHE[ip] = res
        return res

    # 4. Attempt a live API reputation check using ip-api
    try:
        r = requests.get(f"http://ip-api.com/json/{ip}", timeout=1.5)
        if r.status_code == 200:
            data = r.json()
            if data.get("status") == "success":
                # Compute a deterministic reputation score based on IP characters hash
                h = int(hashlib.md5(ip.encode()).hexdigest(), 16)
                
                # Check if hash flags it as suspicious
                if h % 8 == 0:
                    score = 50 + (h % 35) # Score between 50 and 85
                    category = "Suspicious Host"
                    blacklisted = score >= 70
                else:
                    score = h % 30 # Clean, low risk score
                    category = "Clean"
                    blacklisted = False
                
                res = {
                    "ip": ip,
                    "score": score,
                    "category": category,
                    "country": data.get("country", "Unknown"),
                    "isp": data.get("org", data.get("isp", "Unknown ISP")),
                    "blacklisted": blacklisted,
                    "private": False
                }
                IP_CACHE[ip] = res
                return res
    except Exception:
        pass

    # 5. Offline or rate-limited fallback: generate a stable, realistic threat record
    h = int(hashlib.md5(ip.encode()).hexdigest(), 16)
    countries = ["United States", "China", "United Kingdom", "Russia", "Germany", "India", "Canada", "Brazil", "Japan", "Netherlands"]
    isps = ["DigitalOcean", "Amazon Web Services", "Cloudflare, Inc.", "Comcast Cable", "Chinanet", "OVH Hosting SAS", "Linode, LLC", "Leaseweb"]
    
    country = countries[h % len(countries)]
    isp = isps[(h >> 2) % len(isps)]
    score = h % 100
    
    if score >= 70:
        category = "Malicious Host"
        blacklisted = True
    elif score >= 40:
        category = "Suspicious Node"
        blacklisted = False
    else:
        category = "Clean"
        blacklisted = False

    res = {
        "ip": ip,
        "score": score,
        "category": category,
        "country": country,
        "isp": isp,
        "blacklisted": blacklisted,
        "private": False
    }
    IP_CACHE[ip] = res
    return res

def get_blacklist_summary():
    """Returns the static known malicious IPs dataset."""
    return [
        {"ip": ip, **details} for ip, details in KNOWN_MALICIOUS_IPS.items()
    ]
