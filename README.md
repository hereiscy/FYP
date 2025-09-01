### Intelligent Malware Detection System

This project provides a **dynamic malware detection system** with both a modern **web interface** and a flexible **command-line interface (CLI)**.  
It features automatic, scheduled updates of hash signature databases and YARA rules, and supports machine learning-based detection.

## Features

- **Web App**: Upload or drag-and-drop files for scanning, scan by hash, and view system update status.
- **Automatic Updates**: Background threads keep hash and YARA rule databases up-to-date.
- **CLI Tools**: Fast hash lookup, directory and ZIP scanning, and ML-based detection.
- **Manual Update & Logging**: Update databases manually and check logs for troubleshooting.

## Tools & Environment

- **Python:** 3.10 or newer (tested on 3.10/3.11)
- **pip:** Python package manager


### Special Notes for Dependencies

- **yara-python:**  
  - On Windows, you may need to install [Microsoft Visual C++ Build Tools](https://visualstudio.microsoft.com/visual-cpp-build-tools/) if you encounter build errors.
  - On Linux/Mac, install YARA and its development headers via your package manager before installing `yara-python`:
    - Ubuntu: `sudo apt-get install libyara-dev`
    - Mac: `brew install yara`
- **python-magic-bin:**  
  - Used for Windows.  
  - On Linux/Mac, use `python-magic` and install `libmagic`:
    - Ubuntu: `sudo apt-get install libmagic1`
    - Mac: `brew install libmagic`

## Installation 
- **Install dependencies**:
    pip install -r requirements.txt

## Usage

### 1. **Web Application (Recommended)**

Start the web server: python app.py

**Automatic Updates:**  
- Recent hash DB: every 5 minutes  
- Full hash DB: every 1 hour  
- YARA rules: every 24 hours  
All updates run in the background; the web app remains responsive.

### 2. **Command-Line Interface (CLI)**

You can use scanner.py for fast, scriptable malware scanning:

#### **Scan a file:**
python scanner.py --file path/to/file.exe 

#### **Scan a directory:**
python scanner.py --dir path/to/folder --ext .exe 

#### **Scan a ZIP archive:**
python scanner.py --zip path/to/archive.zip 

#### **Lookup a hash:**
python scanner.py --hash <sha256>

- Add `--yara` to enable YARA scanning.
- Add `--ml` to enable machine learning detection.
- Add `--ext` to specify file extension type.

### 3. **Manual Database Updates**

You can manually update the hash signature database or YARA rules:

#### **Update hash database:**
python hash_downloader.py

#### **Update YARA rules:**
python yara_downloader.py


### 4. **Logs and Status**

- **csv_import.log**: Details of hash DB imports (when running hash_downloader.py directly).
- **health.log**: Records successful manual DB updates.
- **your_log_file.log**: Flask web app logs.
- **scanner.log**: CLI scan logs.
- **update_status.json**: Tracks last update times for each component (used by the web app status page).



