import sys
import os
from fpdf import FPDF
from fpdf.enums import XPos, YPos

class SOCReportPDF(FPDF):
    def header(self):
        # We draw the header on every page, but the first page will have a more prominent title.
        if self.page_no() > 1:
            self.set_font("Helvetica", "I", 8)
            self.set_text_color(110, 120, 130)
            self.cell(90, 8, "Project Report: SOC SIEM & Intrusion Detection System", new_x=XPos.RIGHT, new_y=YPos.TOP, align="L")
            self.cell(90, 8, "National Forensic Sciences University", new_x=XPos.LMARGIN, new_y=YPos.NEXT, align="R")
            
            # Draw a subtle header line
            self.set_draw_color(210, 215, 223)
            self.set_line_width(0.3)
            self.line(15, 18, 195, 18)
            self.ln(3)

    def footer(self):
        # Draw a footer line
        self.set_draw_color(210, 215, 223)
        self.set_line_width(0.3)
        self.line(15, 282, 195, 282)
        
        self.set_y(-15)
        self.set_font("Helvetica", "I", 8)
        self.set_text_color(110, 120, 130)
        self.cell(90, 10, "CONFIDENTIAL - SOC OPERATIONS INTERNSHIP REPORT", new_x=XPos.RIGHT, new_y=YPos.TOP, align="L")
        self.cell(90, 10, f"Page {self.page_no()} of {{nb}}", new_x=XPos.LMARGIN, new_y=YPos.NEXT, align="R")

    def chapter_title(self, label):
        self.set_font("Helvetica", "B", 11)
        self.set_text_color(26, 54, 93)  # Deep Navy Blue
        self.ln(1)
        self.cell(0, 6, label, new_x=XPos.LMARGIN, new_y=YPos.NEXT, align="L")
        
        # Subtle horizontal accent bar under section headers
        y = self.get_y()
        self.set_fill_color(79, 70, 229)  # Indigo Accent
        self.rect(15, y, 15, 0.8, 'F')
        self.ln(2)

def create_report():
    pdf = SOCReportPDF(orientation="P", unit="mm", format="A4")
    pdf.set_margins(15, 15, 15)  # 15mm margins on all sides (gives 267mm printable height)
    pdf.set_auto_page_break(auto=True, margin=18)
    pdf.alias_nb_pages()
    
    # ------------------ PAGE 1 ------------------
    pdf.add_page()
    print("Page 1 added.")
    
    # Title Block
    pdf.set_font("Helvetica", "B", 15)
    pdf.set_text_color(26, 54, 93)  # Deep Navy Blue
    pdf.cell(0, 8, "PROJECT REPORT: SECURITY OPERATIONS CENTER", new_x=XPos.LMARGIN, new_y=YPos.NEXT, align="C")
    pdf.cell(0, 6, "SIEM & INTRUSION DETECTION SYSTEM (IDS)", new_x=XPos.LMARGIN, new_y=YPos.NEXT, align="C")
    
    pdf.ln(1)
    
    # Subtitle Block
    pdf.set_font("Helvetica", "B", 9.5)
    pdf.set_text_color(79, 70, 229)  # Indigo
    pdf.cell(0, 5, "Master's in Cybersecurity Placement Portfolio Project Showcase", new_x=XPos.LMARGIN, new_y=YPos.NEXT, align="C")
    pdf.set_font("Helvetica", "I", 8.5)
    pdf.set_text_color(100, 110, 120)
    pdf.cell(0, 4.5, "National Forensic Sciences University (NFSU), Gandhinagar", new_x=XPos.LMARGIN, new_y=YPos.NEXT, align="C")
    
    # Author & Date Information Card
    pdf.ln(2)
    pdf.set_fill_color(243, 244, 246)  # Very light grey
    pdf.set_draw_color(229, 231, 235)
    pdf.set_line_width(0.2)
    
    # Dynamic card using cells instead of hardcoded coordinates
    start_y = pdf.get_y()
    pdf.rect(15, start_y, 180, 13, 'DF')
    pdf.set_y(start_y + 1.5)
    pdf.set_font("Helvetica", "B", 8.5)
    pdf.set_text_color(55, 65, 81)
    pdf.cell(90, 5, "   Candidate: Priyanshi Rao", new_x=XPos.RIGHT, new_y=YPos.TOP, align="L")
    pdf.cell(90, 5, "Organization: Elevate Labs Internship   ", new_x=XPos.LMARGIN, new_y=YPos.NEXT, align="R")
    pdf.set_font("Helvetica", "", 8.5)
    pdf.cell(90, 5, "   Topic: Localhost SIEM & Pandas IDS Engine", new_x=XPos.RIGHT, new_y=YPos.TOP, align="L")
    pdf.cell(90, 5, "Date of Completion: June 16, 2026   ", new_x=XPos.LMARGIN, new_y=YPos.NEXT, align="R")
    
    pdf.ln(3)
    
    # Abstract Card (using multicell with border and fill)
    pdf.set_fill_color(239, 246, 255)  # Light blue background
    pdf.set_draw_color(191, 219, 254)  # Light blue border
    pdf.set_line_width(0.3)
    
    abstract_text = (
        "Abstract: The Security Operations Center (SOC) SIEM & Intrusion Detection System "
        "(IDS) is an interactive, localhost-driven security analytics platform designed to ingest, "
        "parse, and analyze web server access logs (Apache Combined format) and authentication secure logs "
        "(Linux SSH auth format). The system employs regular expression pattern matching and pandas-based "
        "rolling window computations to identify potential security incidents in real time. These incidents "
        "include Denial of Service (DoS) attacks, brute-force SSH and web logins, directory/vulnerability "
        "scanning, and signature-based web injections (SQLi, XSS, Path Traversal, and Config Probing). "
        "It integrates a live Threat Intelligence lookup engine with IP reputation indicators and geolocates "
        "threat actors. The parsed data, aggregated alert counts, and remediation steps are rendered via an "
        "interactive, dark-themed, glassmorphic dashboard UI built using vanilla technologies and Chart.js."
    )
    
    pdf.set_font("Helvetica", "I", 9)
    pdf.set_text_color(30, 41, 59)
    # Renders border and fill dynamically
    pdf.multi_cell(180, 4.2, f"  {abstract_text}", border=1, fill=True, align="J")
    
    pdf.ln(3)
    
    # Introduction Section
    print(f"Adding Section 1 at Page {pdf.page_no()}, Y={pdf.get_y()}")
    pdf.chapter_title("1. Introduction")
    pdf.set_font("Helvetica", "", 9.5)
    pdf.set_text_color(55, 65, 81)
    
    intro_p1 = (
        "Modern Security Operations Centers (SOCs) depend heavily on Security Information and Event "
        "Management (SIEM) tools to collect, correlate, and analyze log data from heterogeneous network "
        "environments. This project presents a fully functional, containerizable SIEM and analytical Intrusion "
        "Detection System (IDS) engine designed to run efficiently on localhost. As organizations face growing "
        "vectors of attacks ranging from volumetric Denial of Service (DoS) to sophisticated injection payloads, "
        "there is a clear demand for lightweight, low-overhead parsing engines that can analyze logs locally before "
        "transmitting consolidated alerts to high-capacity enterprise SIEM systems."
    )
    pdf.multi_cell(180, 4.8, intro_p1, border=0, align="J")
    pdf.ln(2)
    
    intro_p2 = (
        "This project addresses this need by combining standard regular expression parsing with pythonic pandas "
        "analytical processing. The application is tailored as a placement portfolio piece highlighting practical "
        "security engineering skills, false-positive mitigation, threshold calibration, and interactive dashboard design. "
        "It empowers system administrators to upload raw log files, run simulations, configure rules in real time, and "
        "export actionable firewall remediation scripts."
    )
    pdf.multi_cell(180, 4.8, intro_p2, border=0, align="J")
    pdf.ln(3)
    
    # Tools & Technologies Section
    print(f"Adding Section 2 at Page {pdf.page_no()}, Y={pdf.get_y()}")
    pdf.chapter_title("2. Tools & Technologies Used")
    
    # Create a structured table for tools
    pdf.set_font("Helvetica", "B", 8.5)
    pdf.set_fill_color(30, 41, 59)  # Dark charcoal header
    pdf.set_text_color(255, 255, 255)
    
    pdf.cell(45, 5.5, " Component / Layer", border=1, new_x=XPos.RIGHT, new_y=YPos.TOP, fill=True)
    pdf.cell(50, 5.5, " Technology / Library", border=1, new_x=XPos.RIGHT, new_y=YPos.TOP, fill=True)
    pdf.cell(85, 5.5, " Primary Responsibility in Project", border=1, new_x=XPos.LMARGIN, new_y=YPos.NEXT, fill=True)
    
    pdf.set_font("Helvetica", "", 8.5)
    pdf.set_text_color(55, 65, 81)
    
    tools_data = [
        ("Backend Web Server", "Python 3.x / Flask", "REST API, route controller, serves static frontend assets."),
        ("Log Processing", "Regular Expressions (re)", "Matches and extracts details from Apache CLF & SSH auth logs."),
        ("Security Analysis Engine", "Pandas (DataFrame / Series)", "Timeseries grouping, rolling window math, severity metrics."),
        ("Threat Intelligence", "Requests / ip-api.com API", "IP reputation lookup, geolocation, local caching mechanism."),
        ("Operations Interface", "HTML5 / CSS3 / ES6 JS", "Futuristic glassmorphic dark-theme UI with responsive grids."),
        ("Data Visualization", "Chart.js (CDN)", "Renders interactive timelines, doughnut graphs, and top IP metrics."),
        ("Testing Suite", "Python Unittest Framework", "Automates assertions on detection engine rules and exceptions.")
    ]
    
    bg_toggle = False
    for comp, tech, resp in tools_data:
        if bg_toggle:
            pdf.set_fill_color(249, 250, 251)
        else:
            pdf.set_fill_color(255, 255, 255)
        bg_toggle = not bg_toggle
        
        pdf.cell(45, 5.2, f" {comp}", border=1, new_x=XPos.RIGHT, new_y=YPos.TOP, fill=True)
        pdf.cell(50, 5.2, f" {tech}", border=1, new_x=XPos.RIGHT, new_y=YPos.TOP, fill=True)
        pdf.cell(85, 5.2, f" {resp}", border=1, new_x=XPos.LMARGIN, new_y=YPos.NEXT, fill=True)
        
    # ------------------ PAGE 2 ------------------
    # Force add page if not already added to maintain neat separation
    if pdf.page_no() == 1:
        pdf.add_page()
        print("Forced Page 2 transition.")
        
    print(f"Adding Section 3 at Page {pdf.page_no()}, Y={pdf.get_y()}")
    pdf.chapter_title("3. Steps Involved in Building the Project")
    pdf.set_font("Helvetica", "", 9.5)
    pdf.set_text_color(55, 65, 81)
    
    steps = [
        ("Step 1: Requirement Gathering & Architectural Design",
         "Defined core threat models, including DoS rate thresholds, brute-force frequencies, and web injection signatures. "
         "Designed a modular architecture splitting the backend log parsing, analysis, and threat reputation layers "
         "from the static, responsive single-page operations interface."),
         
        ("Step 2: Building the Log Parsing Engines (backend/parser.py)",
         "Coded standard regular expression models matching Apache Combined Log Format and SSH secure authentication logs. "
         "Structured the output of parsing functions into standardized dictionary records containing IP, timestamp, method, "
         "requested URL paths, status codes, user accounts, and raw log lines."),
         
        ("Step 3: Creating the Threat Detection Engine (backend/detector.py)",
         "Implemented rule-based detection pipelines using Pandas:\n"
         "- DoS Detection: Evaluated single-IP request counts over sliding 10-second rolling windows.\n"
         "- SSH & Web Brute-Force: Monitored failed authentication clusters over 5-minute (SSH) and 3-minute (Web POST) windows.\n"
         "- Directory Scanning: Tracked elevated client-error status sequences (403/404) indicating fuzzer probing.\n"
         "- Payload Signature Scans: Decoded query parameters to match regex signatures of SQLi, XSS, and LFI/RFI."),
         
        ("Step 4: Implementing Threat Intelligence & Reporting (backend/threat_intel.py & report.py)",
         "Constructed a threat lookup tool querying live IP geolocations with deterministic fallbacks and private IP exemptions. "
         "Developed formatting engines exporting security audit records into JSON structures, flat CSV lists, and "
         "print-formatted HTML templates featuring automated firewall blocking rule proposals (iptables/ufw rules)."),
         
        ("Step 5: Developing the Flask Server Controller (backend/app.py)",
         "Programmed REST API endpoints to load, clear, and parse log streams. Set up an on-the-fly sample generator "
         "simulating authentic and attack traffic streams for testing, and integrated endpoints for real-time config updates."),
         
        ("Step 6: Constructing the Futuristic UI Dashboard (frontend/)",
         "Engineered a glassmorphism dark-themed dashboard. Wrote JavaScript modules using Fetch APIs to bind "
         "backend metrics to dynamic UI segments: timeline area graphs, alert breakdown doughnut charts, paginated event search "
         "grids, IP lookup panels, and threshold settings controllers.")
    ]
    
    for title, description in steps:
        # Step Title
        pdf.set_font("Helvetica", "B", 9)
        pdf.set_text_color(26, 54, 93)
        pdf.cell(180, 4.2, f"{title}", new_x=XPos.LMARGIN, new_y=YPos.NEXT, align="L")
        
        # Step Description
        pdf.set_font("Helvetica", "", 8.5)
        pdf.set_text_color(55, 65, 81)
        pdf.multi_cell(180, 3.8, description, border=0, align="J")
        pdf.ln(1.5)
        
    pdf.ln(1)
    
    # Conclusion Section
    print(f"Adding Section 4 at Page {pdf.page_no()}, Y={pdf.get_y()}")
    pdf.chapter_title("4. Conclusion")
    pdf.set_font("Helvetica", "", 9)
    pdf.set_text_color(55, 65, 81)
    
    conclusion_text = (
        "The local SOC SIEM & IDS platform successfully demonstrates that Python, Pandas, and lightweight web frameworks "
        "can form a high-performance security monitoring system with minimal computing overhead. By avoiding resource-intensive "
        "JVM-based indexing databases for initial log parsing, the platform offers real-time indicators of compromise "
        "that are easy to interpret and modify. The modular architecture ensures easy maintainability and scaling.\n\n"
        "Future enhancements could include implementing live Unix socket stream tailing for real-time log ingestion, "
        "introducing machine learning models for behavioral anomaly detection (clustering web traffic deviations), "
        "and building export conduits to stream structured alerts directly into enterprise-grade security platforms "
        "like Splunk, Sentinel, or Elasticsearch."
    )
    pdf.multi_cell(180, 4.5, conclusion_text, border=0, align="J")
    
    pdf.ln(3)
    
    # Sign-off Area
    current_y = pdf.get_y()
    # Check if we have enough room for the sign-off lines, otherwise trigger page break or adjust y
    if current_y > 255:
        pdf.add_page()
        current_y = pdf.get_y()
        print("Page transition for signatures.")
        
    pdf.set_y(current_y + 2)
    pdf.set_draw_color(200, 200, 200)
    pdf.set_line_width(0.3)
    
    sig_y = pdf.get_y()
    pdf.line(15, sig_y, 80, sig_y)
    pdf.line(115, sig_y, 180, sig_y)
    
    pdf.set_y(sig_y + 1)
    pdf.set_font("Helvetica", "B", 7.5)
    pdf.set_text_color(100, 110, 120)
    pdf.cell(90, 4, "Candidate Signature (Priyanshi Rao)", new_x=XPos.RIGHT, new_y=YPos.TOP, align="L")
    pdf.cell(90, 4, "Examiner / Supervisor Signature", new_x=XPos.LMARGIN, new_y=YPos.NEXT, align="R")
    
    # Output to File
    output_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "SOC_SIEM_Project_Report.pdf")
    pdf.output(output_path)
    print(f"Report generated successfully. Final page count: {pdf.page_no()}")

if __name__ == "__main__":
    create_report()
