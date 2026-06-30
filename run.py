import os
import sys
import subprocess
import webbrowser
import time
import threading
import importlib.util

def install_requirements():
    """Validates that key dependencies (Flask, Pandas, Requests) are present, installing them if necessary."""
    print("====================================================")
    print("    SOC Intrusion Detection System Bootstrapper     ")
    print("====================================================")
    print("Validating system requirements...")
    
    missing_dependencies = False
    for package in ["flask", "pandas", "requests"]:
        if importlib.util.find_spec(package) is None:
            missing_dependencies = True
            break
            
    if not missing_dependencies:
        print("Success: All python package dependencies are satisfied.")
    else:
        print("Warning: Missing dependencies. Executing pip automatic install...")
        try:
            base_dir = os.path.dirname(os.path.abspath(__file__))
            req_path = os.path.join(base_dir, "requirements.txt")
            subprocess.check_call([sys.executable, "-m", "pip", "install", "-r", req_path])
            print("Success: Dependency packages installed successfully.")
        except Exception as e:
            print(f"Error: Automated installation failed: {e}")
            print("Manual mitigation: Run 'pip install flask pandas requests'")
            sys.exit(1)

def launch_dashboard():
    """Sets up import paths, spins up a browser launch thread, and runs the Flask app."""
    base_dir = os.path.dirname(os.path.abspath(__file__))
    if base_dir not in sys.path:
        sys.path.insert(0, base_dir)
        
    from backend.app import app
    
    # Open default browser after giving the server 1.5 seconds to bind to port 5000
    def open_browser():
        time.sleep(1.5)
        print("\nOpening SOC Dashboard in your browser...")
        try:
            webbrowser.open("http://127.0.0.1:5000")
        except Exception as e:
            print(f"Could not open browser automatically: {e}")
            print("Please open: http://127.0.0.1:5000 manually.")
            
    browser_thread = threading.Thread(target=open_browser)
    browser_thread.daemon = True
    browser_thread.start()
    
    print("\nStarting local SIEM server on http://127.0.0.1:5000")
    print("Press Ctrl+C to terminate application.")
    print("====================================================")
    
    # Run production-like server (debug=False prevents thread spawning loops)
    app.run(host='127.0.0.1', port=5000, debug=False)

if __name__ == "__main__":
    install_requirements()
    launch_dashboard()
