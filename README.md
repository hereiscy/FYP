# Intelligent Malware Detection System

A modern, full-featured malware detection platform with a web interface and CLI tools.  
Built for fast, intelligent scanning of Windows executables using hash databases, YARA rules, and machine learning.

## 🚀 Features

- **Web Application**
  - Upload or drag-and-drop files for instant malware scanning.
  - Scan files by SHA256 hash.
  - View detailed scan results, including:
    - Hash-based detection (MalwareBazaar signatures)
    - YARA rule matches
    - Machine learning verdicts with confidence scores
    - Raw JSON details for advanced users
  - Export scan results as JSON.
  - System status dashboard showing last update times for all detection engines.
  - Responsive, theme-aware UI (light/dark mode).

- **Automatic Updates**
  - Hash signature database and YARA rules update automatically in the background.
  - Always uses the latest threat intelligence.

- **Command-Line Tools**
  - Fast hash lookup, directory and ZIP scanning.
  - ML and YARA detection available from the CLI.

## 🖥️ How to Use

1. **Start the Web App**
   ```
   python app.py
   ```
   - Visit `http://localhost:5000` in your browser.
   - Upload files or enter hashes to scan.

2. **Scan from the Command Line**
   ```
   python scanner.py --file path/to/file.exe
   python scanner.py --dir path/to/folder --ext .exe
   python scanner.py --zip path/to/archive.zip
   python scanner.py --hash <sha256>
   ```
   - Add `--yara` for YARA scanning.
   - Add `--ml` for machine learning detection.

3. **Manual Database Updates**
   ```
   python hash_downloader.py      # Update hash database
   python yara_downloader.py      # Update YARA rules
   ```

## 📊 Logs & Status

- All scan results and update logs are saved for troubleshooting and review.
- The web dashboard shows the health and update status of all detection engines.

---

**Built for advanced malware analysis, research, and real-world protection.  
Shareable, extensible, and ready for integration into your workflow.**


## 🔍 Malware Detection System Demo

## 🔍 Malware Detection System Demo

<div style="overflow-x: auto; width: 100%;">
  Demo.gif
</div>

This demo showcases:
- Hash scanning
- File classification (benign vs. malware)
- System status updates
- Theme toggling and navigation


