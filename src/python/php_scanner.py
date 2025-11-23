import os
import re
import argparse

# Define dangerous patterns (signatures)
SIGNATURES = [
    {
        "id": "RCE_EVAL",
        "pattern": r"eval\s*\(",
        "description": "Use of eval() detected. High risk of Remote Code Execution.",
        "severity": "CRITICAL"
    },
    {
        "id": "RCE_EXEC",
        "pattern": r"(exec|shell_exec|system|passthru|popen|proc_open)\s*\(",
        "description": "System command execution detected. Ensure input is sanitized.",
        "severity": "HIGH"
    },
    {
        "id": "SQLI_RAW",
        "pattern": r"(SELECT|INSERT|UPDATE|DELETE).*?\$",
        "description": "Potential SQL Injection. Variable interpolation in SQL string detected.",
        "severity": "HIGH"
    },
    {
        "id": "XSS_ECHO_GET",
        "pattern": r"echo\s*\$_GET\[",
        "description": "Potential Reflected XSS. Direct echo of $_GET variable.",
        "severity": "MEDIUM"
    },
    {
        "id": "XSS_ECHO_POST",
        "pattern": r"echo\s*\$_POST\[",
        "description": "Potential Reflected XSS. Direct echo of $_POST variable.",
        "severity": "MEDIUM"
    },
    {
        "id": "FILE_INCLUDE",
        "pattern": r"(include|require|include_once|require_once)\s*\(?\s*\$.*?\)?",
        "description": "Dynamic file inclusion detected. Risk of LFI/RFI.",
        "severity": "MEDIUM"
    }
]

def scan_file(filepath):
    """Scans a single PHP file for patterns."""
    findings = []
    try:
        with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
            lines = f.readlines()
            for line_num, line in enumerate(lines, 1):
                for sig in SIGNATURES:
                    if re.search(sig["pattern"], line, re.IGNORECASE):
                        findings.append({
                            "file": filepath,
                            "line": line_num,
                            "code": line.strip(),
                            "issue": sig["description"],
                            "severity": sig["severity"]
                        })
    except Exception as e:
        print(f"Error reading {filepath}: {e}")
    return findings

def scan_directory(directory):
    """Recursively scans a directory for .php files."""
    all_findings = []
    print(f"Scanning directory: {directory} for PHP files...")
    for root, _, files in os.walk(directory):
        for file in files:
            if file.endswith(".php"):
                filepath = os.path.join(root, file)
                findings = scan_file(filepath)
                all_findings.extend(findings)
    return all_findings

def generate_report(findings):
    """Prints a report of findings."""
    print("\n" + "="*60)
    print("PHP SECURITY SCAN REPORT")
    print("="*60)
    
    if not findings:
        print("No obvious vulnerabilities found (based on simple signatures).")
        return

    # Group by severity
    severity_order = {"CRITICAL": 1, "HIGH": 2, "MEDIUM": 3, "LOW": 4}
    findings.sort(key=lambda x: severity_order.get(x["severity"], 99))

    for f in findings:
        print(f"[{f['severity']}] {f['issue']}")
        print(f"  File: {f['file']}:{f['line']}")
        print(f"  Code: {f['code']}")
        print("-" * 60)
    
    print(f"\nTotal Issues Found: {len(findings)}")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Simple PHP Static Analysis Tool")
    parser.add_argument("target", help="Directory or file to scan")
    args = parser.parse_args()

    if os.path.isfile(args.target):
        results = scan_file(args.target)
    elif os.path.isdir(args.target):
        results = scan_directory(args.target)
    else:
        print("Invalid target path.")
        exit(1)

    generate_report(results)
