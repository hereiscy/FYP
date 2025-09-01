import hashlib
import sqlite3
import os
import magic
import concurrent.futures
import pyzipper
import json
import pandas as pd
import joblib
import subprocess
import tempfile
import logging
import uuid
import numpy as np
from datetime import datetime

from yara_downloader import load_yara_rules, scan_file_with_yara, scan_data_with_yara

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "signatures.db")
ZIP_PASSWORD = b'infected'

# --- Logging setup ---
logging.basicConfig(
    filename="scanner.log",
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s"
)

def to_python_types(obj):
    if isinstance(obj, dict):
        return {k: to_python_types(v) for k, v in obj.items()}
    elif isinstance(obj, list):
        return [to_python_types(i) for i in obj]
    elif isinstance(obj, (np.generic,)):
        return obj.item()
    else:
        return obj

def log_error(msg):
    print(f"[ERROR] {msg}")
    logging.error(msg)

def log_info(msg):
    print(f"[INFO] {msg}")
    logging.info(msg)

# --- YARA Family Extraction ---
def extract_yara_families(yara_matches):
    families = set()
    for match in yara_matches:
        if match.get('tags'):
            families.update(match['tags'])
        else:
            families.add(match['rule'])
    return list(families)

def get_file_type(file_path):
    try:
        mime = magic.Magic(mime=True)
        return mime.from_file(file_path)
    except Exception as e:
        log_error(f"Failed to get file type for {file_path}: {e}")
        return "unknown"

def calculate_sha256(file_path):
    try:
        with open(file_path, "rb") as f:
            return hashlib.sha256(f.read()).hexdigest()
    except Exception as e:
        log_error(f"Failed to calculate SHA256 for {file_path}: {e}")
        return None

def lookup_sha256(sha256_hash):
    try:
        conn = sqlite3.connect(DB_PATH, timeout=30)
        c = conn.cursor()
        c.execute("SELECT label, signature, tags FROM signatures WHERE sha256 = ?", (sha256_hash,))
        row = c.fetchone()
        conn.close()
        return row if row else None
    except Exception as e:
        log_error(f"DB lookup failed for {sha256_hash}: {e}")
        return None

def extract_features_for_file(file_path, output_csv):
    try:
        cmd = [
            "python", "feature_extractor.py",
            "--single", file_path,
            "--output", output_csv,
            "--label", "0"
        ]
        subprocess.run(cmd, check=True)
    except Exception as e:
        log_error(f"Feature extraction failed for {file_path}: {e}")

def ml_predict(new_features_csv, threshold=0.5):
    df_new = pd.read_csv(new_features_csv, delimiter='|')
    if df_new.shape[0] == 0:
        return "Unknown", 0.0

    feature_columns = joblib.load('Model/feature_columns.joblib')
    X_new = df_new.reindex(columns=feature_columns, fill_value=0)
    clf = joblib.load('Model/best_malware_detector.pkl')
    proba = clf.predict_proba(X_new)[:, 1]

    verdict = "Malware" if proba[0] >= threshold else "Benign"
    print(f"ML Prediction: {verdict} (Malware probability: {proba[0]:.3f})")
    return verdict, proba[0]

def intelligent_malware_detection(file_path):
    feature_csv = f"new_features_{uuid.uuid4().hex}.csv"
    try:
        extract_features_for_file(file_path, feature_csv)
        verdict, probability = ml_predict(feature_csv, threshold=0.2)
    finally:
        if os.path.exists(feature_csv):
            os.remove(feature_csv)
    log_info(f"Intelligent Malware Detection: {verdict} (Confidence: {probability:.2%})")
    return verdict, probability

def is_executable_file(file_path):
    file_type = get_file_type(file_path)
    return "application/x-dosexec" in file_type or file_path.lower().endswith(('.exe', '.dll', '.vir', '.com', '.bat', '.scr'))

def scan_file(file_path, yara_rules=None, use_ml=True):
    result = {
        "filename": file_path,
        "sha256": None,
        "file_type": None,
        "hash_detection": {
            "found": False,
            "label": None,
            "signature": None,
            "tags": []
        },
        "yara_matches": [],
        "yara_families": [],
        "ml_verdict": None,
        "ml_probability": None,
        "final_verdict": "Unknown"
    }

    if not os.path.exists(file_path):
        result["final_verdict"] = "File Not Found"
        log_error(f"File not found: {file_path}")
        return to_python_types(result)

    file_type = get_file_type(file_path)
    result["file_type"] = file_type
    sha256 = calculate_sha256(file_path)
    result["sha256"] = sha256

    # Hash-based detection
    hash_info = lookup_sha256(sha256)
    if hash_info:
        label, signature, tags = hash_info
        result["hash_detection"]["found"] = True
        result["hash_detection"]["label"] = label
        result["hash_detection"]["signature"] = signature
        result["hash_detection"]["tags"] = tags.split(",") if tags else []
        result["final_verdict"] = "Malware"
        if yara_rules:
            try:
                yara_results = scan_file_with_yara(file_path, yara_rules)
                for match in yara_results:
                    result["yara_matches"].append({
                        "rule": match.rule,
                        "tags": match.tags
                    })
                result["yara_families"] = extract_yara_families(result["yara_matches"])
            except Exception as e:
                log_error(f"YARA scan failed for {file_path}: {e}")
    else:
        # Not found in hash DB
        if is_executable_file(file_path):
            verdict, probability = intelligent_malware_detection(file_path)
            result["ml_verdict"] = verdict
            result["ml_probability"] = float(probability)
            result["final_verdict"] = verdict
            if verdict == "Malware" and yara_rules:
                try:
                    yara_results = scan_file_with_yara(file_path, yara_rules)
                    for match in yara_results:
                        result["yara_matches"].append({
                            "rule": match.rule,
                            "tags": match.tags
                        })
                    result["yara_families"] = extract_yara_families(result["yara_matches"])
                except Exception as e:
                    log_error(f"YARA scan failed for {file_path}: {e}")
        else:
            result["final_verdict"] = "Failed"
            result["ml_verdict"] = None
            result["ml_probability"] = None
            result["error"] = "File is not a supported executable format. Please upload a .exe, .dll, .vir, .com, .bat, or .scr file."

    if result["final_verdict"] != "Malware":
        result["yara_matches"] = []
        result["yara_families"] = []

    return to_python_types(result)

def scan_directory(directory, extension=None, yara_rules=None, use_ml=False):
    files = []
    for root, _, filenames in os.walk(directory):
        for fname in filenames:
            if extension is None or fname.lower().endswith(extension.lower()):
                files.append(os.path.join(root, fname))
    if not files:
        log_info(f"No files found in directory {directory} with extension {extension}")
        return []
    log_info(f"Scanning {len(files)} files in directory {directory} ...")

    def scan_file_wrapper(args):
        file_path, yara_rules, use_ml = args
        return scan_file(file_path, yara_rules, use_ml)

    results = []
    with concurrent.futures.ThreadPoolExecutor() as executor:
        for result in executor.map(scan_file_wrapper, [(f, yara_rules, use_ml) for f in files]):
            print_scan_result(result)
            results.append(result)
    return to_python_types(results)

def scan_zip(zip_path, extension=None, yara_rules=None, use_ml=False):
    log_info(f"Scanning ZIP archive: {zip_path}")
    results = []
    with pyzipper.AESZipFile(zip_path) as zf:
        zf.pwd = ZIP_PASSWORD
        filelist = [zi for zi in zf.infolist() if not zi.is_dir()]
        if extension:
            filelist = [zi for zi in filelist if zi.filename.lower().endswith(extension.lower())]

        if not filelist:
            log_info(f"No files found in ZIP {zip_path} with extension {extension}")
            return []

        def scan_zip_entry(zi):
            try:
                data = zf.read(zi)
                ext = os.path.splitext(zi.filename)[1]
                temp_path = os.path.join(tempfile.gettempdir(), f"{uuid.uuid4().hex}{ext}")

                with open(temp_path, "wb") as tempf:
                    tempf.write(data)
                result = scan_file(
                    file_path=temp_path,
                    yara_rules=yara_rules,
                    use_ml=use_ml
                )
                # Set the filename to the actual file inside the zip
                result["filename"] = zi.filename
                result["zip_filename"] = os.path.basename(zip_path)
                return to_python_types(result)
            except Exception as e:
                log_error(f"Could not scan {zi.filename}: {e}")
                return {
                    "filename": zi.filename,
                    "sha256": None,
                    "file_type": None,
                    "hash_detection": {"found": False, "label": None, "signature": None, "tags": []},
                    "yara_matches": [],
                    "yara_families": [],
                    "ml_verdict": None,
                    "ml_probability": None,
                    "final_verdict": f"Error: {e}",
                    "zip_filename": os.path.basename(zip_path)
                }

        with concurrent.futures.ThreadPoolExecutor() as executor:
            for result in executor.map(scan_zip_entry, filelist):
                print_scan_result(result)
                results.append(result)
    return to_python_types(results)

def save_results_to_json(results, output_path):
    try:
        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(results, f, indent=2)
        log_info(f"Results saved to {output_path}")
    except Exception as e:
        log_error(f"Failed to save results to {output_path}: {e}")

def print_scan_result(result):
    print("\n=================== Scan Result ===================")
    print(f"📄 Filename: {result['filename']}")
    print(f"🔑 SHA256: {result['sha256']}")
    print(f"📑 File Type: {result['file_type']}")

    print("\n🔍 HASH-Based Detection:")
    if result["hash_detection"]["found"]:
        print(f"  🛡️ Status: ⚠️ {result['hash_detection']['label']}")
        print(f"  🔬 Signature: {result['hash_detection']['signature']}")
        print(f"  🏷️ Tags: {', '.join(result['hash_detection']['tags'])}")
    else:
        print("  ❌ No hash match found.")

    print("\n🎯 YARA-Based Detection:")
    if result["yara_matches"]:
        for match in result["yara_matches"]:
            print(f"  - Rule: {match['rule']} | Tags: {', '.join(match['tags'])}")
        if result["yara_families"]:
            print(f"🦠 Detected Malware Families: {', '.join(result['yara_families'])}")
    else:
        print("  🔍 No YARA rule match.")

    if result["ml_verdict"] is not None:
        print(f"\n🤖 ML-Based Detection: {result['ml_verdict']} (Confidence: {result['ml_probability']:.2%})")

    print(f"\n✅ Final Verdict: {result['final_verdict']}")
    print("=====================================================\n")

if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Fast hash-based malware scanner with multiprocessing and flexible input + optional YARA/ML detection.")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--file", help="File path to scan")
    group.add_argument("--dir", help="Directory to scan recursively")
    group.add_argument("--zip", help="ZIP file to scan (MalwareBazaar ZIPs use password 'infected')")
    group.add_argument("--hash", help="SHA256 hash to look up")

    parser.add_argument("--ext", help="Only scan files with this extension (e.g. .exe, .dll, .sh)")
    parser.add_argument("--yara", action="store_true", help="Enable YARA rule scanning")
    parser.add_argument("--ml", action="store_true", help="Enable ML-based detection for all files")

    args = parser.parse_args()

    yara_rules = None
    if args.yara:
        yara_rules = load_yara_rules()
        log_info(f"Loaded {len(yara_rules) if yara_rules else 0} YARA rules.")

    if args.file:
        result = scan_file(args.file, yara_rules, use_ml=args.ml)
        print_scan_result(result)
        save_results_to_json([result], "scan_results.json")
    elif args.dir:
        results = scan_directory(args.dir, args.ext, yara_rules, use_ml=args.ml)
        save_results_to_json(results, "scan_results.json")
    elif args.zip:
        results = scan_zip(args.zip, args.ext, yara_rules, use_ml=args.ml)
        save_results_to_json(results, "scan_results.json")
    elif args.hash:
        sha256_hash = args.hash
        hash_info = lookup_sha256(sha256_hash)
        if hash_info:
            label, signature, tags = hash_info
            result = {
                "sha256": sha256_hash,
                "hash_detection": {
                    "found": True,
                    "label": label,
                    "signature": signature,
                    "tags": tags.split(",") if tags else []
                },
                "final_verdict": "Malicious"
            }
        else:
            result = {
                "sha256": sha256_hash,
                "hash_detection": {
                    "found": False,
                    "label": None,
                    "signature": None,
                    "tags": []
                },
                "final_verdict": "Clean"
            }
        save_results_to_json([result], "scan_results.json")