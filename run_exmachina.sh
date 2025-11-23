#!/bin/bash

# ExMachinaDEUx Runner Script

echo "Starting ExMachinaDEUx..."

# Define Python path (using Anaconda python where requests is installed)
PYTHON_EXEC="/Users/admin0513-27/anaconda3/bin/python3"

# 1. Run Python CVE Fetcher
echo "[1/2] Fetching latest CVEs..."
if [ -x "$PYTHON_EXEC" ]; then
    "$PYTHON_EXEC" src/python/cve_tool.py
else
    echo "Warning: Specific Python path not found, trying default 'python3'..."
    python3 src/python/cve_tool.py
fi

if [ $? -ne 0 ]; then
    echo "Error: Python script failed."
    exit 1
fi

# 2. Run R Analysis
echo "[2/2] Analyzing data with R..."
if command -v Rscript &> /dev/null; then
    Rscript src/r/cve_analysis.R
    if [ $? -ne 0 ]; then
        echo "Error: R script failed."
        exit 1
    fi
else
    echo "Warning: 'Rscript' not found. Skipping R analysis."
    echo "Please install R to enable visualization features."
fi

# 3. Run PHP Security Scanner (if target directory provided)
echo "[3/3] Running PHP Security Scanner..."
TARGET_DIR="${1:-.}" # Default to current directory if no argument provided
if [ -x "$PYTHON_EXEC" ]; then
    "$PYTHON_EXEC" src/python/php_scanner.py "$TARGET_DIR"
else
    python3 src/python/php_scanner.py "$TARGET_DIR"
fi

echo "Done! Check the 'data' directory for results."
