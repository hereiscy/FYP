# yara_scanner.py

import os
import yara
import requests
import logging
import zipfile
from io import BytesIO
import shutil

# === CONFIG ===
YARA_RULES_DIR = "yara_rules"
YARAIFY_RULES_ZIP_URL = "https://yaraify.abuse.ch/yarahub/yaraify-rules.zip"

# === LOGGING ===
logging.basicConfig(level=logging.ERROR, format="%(asctime)s [%(levelname)s] %(message)s")

# === DOWNLOAD LATEST YARAIFY RULES ===
def download_yaraify_rules():
    try:
        logging.info("📥 Downloading YARAIFY rules...")
        response = requests.get(YARAIFY_RULES_ZIP_URL, stream=True)
        response.raise_for_status()

        # Prepare rules directory
        if not os.path.exists(YARA_RULES_DIR):
            os.makedirs(YARA_RULES_DIR)
        else:
            # Clean old rules
            for f in os.listdir(YARA_RULES_DIR):
                os.remove(os.path.join(YARA_RULES_DIR, f))

        # Extract zip contents
        with zipfile.ZipFile(BytesIO(response.content)) as zip_ref:
            zip_ref.extractall(YARA_RULES_DIR)

        logging.info("✅ Downloaded and extracted YARAIFY rules.")
    except Exception as e:
        logging.error(f"❌ Failed to download YARAIFY rules: {e}")

# === FILTER AND KEEP ONLY VALID YARA RULES ===
def filter_valid_yara_rules():
    valid_files = []
    for filename in os.listdir(YARA_RULES_DIR):
        if filename.endswith(".yar") or filename.endswith(".yara"):
            filepath = os.path.join(YARA_RULES_DIR, filename)
            try:
                yara.compile(filepath)
                valid_files.append(filename)
                logging.info(f"✅ Valid: {filename}")
            except yara.SyntaxError as e:
                logging.warning(f"❌ Invalid: {filename} ({e})")
                os.remove(filepath)
            except Exception as e:
                logging.warning(f"❌ Error in {filename}: {e}")
                os.remove(filepath)
    logging.info(f"Filtering complete. {len(valid_files)} valid rules remain.")

# === LOAD ALL YARA RULES FROM LOCAL FOLDER ===

def load_yara_rules(rules_dir="yara_rules"):
    rules = {}
    if not os.path.exists(rules_dir):
        return rules
    for filename in os.listdir(rules_dir):
        filepath = os.path.join(rules_dir, filename)
        if not os.path.isfile(filepath):
            continue
        try:
            rule = yara.compile(filepath)
            rules[filename] = rule
        except yara.Error as e:
            # Optionally log or print the error
            continue
    return rules

# === SCAN RAW BYTES WITH YARA ===
def scan_data_with_yara(data, rules):
    matches = []
    for name, rule in rules.items():
        try:
            m = rule.match(data=data)
            if m:
                matches.extend(m)
        except Exception as e:
            logging.warning(f"⚠️ Yara scanning error with rule {name}: {e}")
    return matches

# === SCAN FILE PATH WITH YARA ===
def scan_file_with_yara(filepath, rules):
    try:
        with open(filepath, "rb") as f:
            data = f.read()
        return scan_data_with_yara(data, rules)
    except Exception as e:
        logging.warning(f"⚠️ Could not scan file {filepath} with Yara: {e}")
        return []

if __name__ == "__main__":
    download_yaraify_rules()
    filter_valid_yara_rules()
    print("Files in yara_rules:", os.listdir(YARA_RULES_DIR))