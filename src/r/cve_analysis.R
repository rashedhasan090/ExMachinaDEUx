# Load necessary libraries
# Check if packages are installed, if not, print a message (auto-installing might be too aggressive)
if (!require("ggplot2", quietly = TRUE)) {
  warning("The package 'ggplot2' is not installed. Visualization will be skipped.")
}
if (!require("dplyr", quietly = TRUE)) {
  warning("The package 'dplyr' is not installed. Data manipulation might fail.")
}

# Configuration
INPUT_FILE <- "data/cves.csv"
OUTPUT_PLOT <- "data/severity_distribution.png"

# Read Data
if (file.exists(INPUT_FILE)) {
  cve_data <- read.csv(INPUT_FILE, stringsAsFactors = FALSE)
  
  cat("Loaded", nrow(cve_data), "CVEs from", INPUT_FILE, "\n")
  
  # Basic Statistics
  cat("\n--- Vulnerability Summary ---\n")
  
  # Severity Counts
  severity_counts <- table(cve_data$Severity)
  print(severity_counts)
  
  # Top Critical CVEs
  critical_cves <- subset(cve_data, Severity == "Critical")
  if (nrow(critical_cves) > 0) {
    cat("\n--- Critical Vulnerabilities ---\n")
    print(critical_cves[, c("CVE_ID", "CVSS", "Summary")])
  } else {
    cat("\nNo Critical vulnerabilities found in the latest batch.\n")
  }

  # Visualization
  if (require("ggplot2", quietly = TRUE)) {
    p <- ggplot(cve_data, aes(x = Severity)) +
      geom_bar(fill = "steelblue") +
      theme_minimal() +
      labs(title = "Distribution of CVE Severity",
           x = "Severity",
           y = "Count")
    
    ggsave(OUTPUT_PLOT, plot = p, width = 6, height = 4)
    cat("\nSaved severity plot to", OUTPUT_PLOT, "\n")
  }

} else {
  stop(paste("Input file not found:", INPUT_FILE, "- Run the Python fetcher first."))
}
