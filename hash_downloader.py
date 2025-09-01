import os
import csv
import sqlite3
import logging
import requests
import zipfile
from io import TextIOWrapper
from datetime import datetime
from filelock import FileLock
DB_PATH = "signatures.db"
FULL_ZIP_URL = "https://bazaar.abuse.ch/export/csv/full/"
RECENT_ZIP_URL = "https://bazaar.abuse.ch/export/csv/recent/"
LOG_FILE = "csv_import.log"
FIRST_RUN = not os.path.exists(DB_PATH)

print("[DEBUG] Current working directory:", os.getcwd())

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(message)s',
    handlers=[
        logging.FileHandler(LOG_FILE, encoding='utf-8'),
    ]
)

def init_db():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("""
        CREATE TABLE IF NOT EXISTS signatures (
            sha256 TEXT PRIMARY KEY,
            file_type TEXT,
            signature TEXT,
            tags TEXT,
            label TEXT
        )
    """)
    conn.commit()
    conn.close()

import time

def download_zip(url, output_file, retries=3, delay=10):
    """
    Download a file from the given URL with retry logic.
    Returns True if successful, False otherwise.
    """
    for attempt in range(1, retries + 1):
        try:
            logging.info(f"Downloading from {url} (attempt {attempt}/{retries}) ...")
            response = requests.get(url, stream=True, timeout=60)
            response.raise_for_status()
            with open(output_file, "wb") as f:
                for chunk in response.iter_content(chunk_size=8192):
                    f.write(chunk)
            logging.info("Download complete.")
            logging.info(f"Downloaded file size: {os.path.getsize(output_file)} bytes")
            return True
        except Exception as e:
            logging.error(f"Download failed (attempt {attempt}/{retries}): {e}")
            if os.path.exists(output_file):
                os.remove(output_file)
            if attempt < retries:
                time.sleep(delay)
    return False

def clean_field(field):
    return field.strip().strip('"')

def import_csv_to_db(file_path):
    inserted = 0
    skipped = 0
    lock = FileLock("signatures.db.lock")

    try:
        with lock:
            is_zip = False
            if file_path.endswith(".zip"):
                try:
                    with zipfile.ZipFile(file_path, 'r') as zip_ref:
                        csv_filename = zip_ref.namelist()[0]
                        logging.info(f"Extracting: {csv_filename}")
                        with zip_ref.open(csv_filename) as csv_file:
                            wrapper = TextIOWrapper(csv_file, encoding='utf-8', errors='ignore')
                            reader = csv.reader(wrapper)
                            # Skip comment/header lines
                            for row in reader:
                                if not row or row[0].startswith("#"):
                                    continue
                                if len(row) < 9:
                                    skipped += 1
                                    logging.error(f"Row import error: row too short ({len(row)} columns): {row}")
                                    continue
                                if not all(row[i].strip() for i in [1, 6, 7, 8]):
                                    skipped += 1
                                    logging.error(f"Row import error: required field missing: {row}")
                                    continue
                                try:
                                    sha256 = clean_field(row[1])
                                    file_type = clean_field(row[6])
                                    signature = clean_field(row[7])
                                    tags = clean_field(row[8])
                                    label = "Malicious"
                                    conn = sqlite3.connect(DB_PATH, timeout=30)
                                    c = conn.cursor()
                                    c.execute("""
                                        INSERT OR IGNORE INTO signatures
                                        (sha256, file_type, signature, tags, label)
                                        VALUES (?, ?, ?, ?, ?)
                                    """, (sha256, file_type, signature, tags, label))
                                    conn.commit()
                                    conn.close()
                                    inserted += 1
                                except Exception as row_e:
                                    skipped += 1
                                    logging.error(f"Row import error: {row_e}")
                                    continue
                            is_zip = True
                except zipfile.BadZipFile as zip_e:
                    is_zip = False
                    logging.error(f"Bad zip file: {zip_e}")

            if not is_zip:
                try:
                    with open(file_path, "r", encoding="utf-8", errors="ignore") as csv_file:
                        reader = csv.reader(csv_file)
                        for row in reader:
                            if not row or row[0].startswith("#"):
                                continue
                            if len(row) < 9:
                                skipped += 1
                                logging.error(f"Row import error: row too short ({len(row)} columns): {row}")
                                continue
                            if not all(row[i].strip() for i in [1, 6, 7, 8]):
                                skipped += 1
                                logging.error(f"Row import error: required field missing: {row}")
                                continue
                            try:
                                sha256 = clean_field(row[1])
                                file_type = clean_field(row[6])
                                signature = clean_field(row[7])
                                tags = clean_field(row[8])
                                label = "Malicious"
                                conn = sqlite3.connect(DB_PATH, timeout=30)
                                c = conn.cursor()
                                c.execute("""
                                    INSERT OR IGNORE INTO signatures
                                    (sha256, file_type, signature, tags, label)
                                    VALUES (?, ?, ?, ?, ?)
                                """, (sha256, file_type, signature, tags, label))
                                conn.commit()
                                conn.close()
                                inserted += 1
                            except Exception as row_e:
                                skipped += 1
                                logging.error(f"Row import error: {row_e}")
                                continue
                except Exception as csv_e:
                    logging.error(f"CSV import error: {csv_e}")
                    raise

    except Exception as e:
        logging.error(f"Failed to process zip/csv: {e}", exc_info=True)
        return

    logging.info(f"Import complete: {inserted} inserted, {skipped} skipped.")

if __name__ == "__main__":
    init_db()

    if FIRST_RUN:
        logging.info("First run detected. Downloading full database...")
        LOCAL_FILE = "malwarebazaar_download.zip"
        if not download_zip(FULL_ZIP_URL, LOCAL_FILE):
            logging.error("All download attempts failed. Skipping update.")
            exit(1)
    else:
        logging.info("Incremental update. Downloading recent updates...")
        LOCAL_FILE = "malwarebazaar_download.csv"
        if not download_zip(RECENT_ZIP_URL, LOCAL_FILE):
            logging.error("All download attempts failed. Skipping update.")
            exit(1)

    import_csv_to_db(LOCAL_FILE)

    if os.path.exists(LOCAL_FILE):
        os.remove(LOCAL_FILE)

    logging.info("Database update finished.")

    # === HEALTH CHECK LOG ===
    HEALTH_LOG = "health.log"
    try:
        with open(HEALTH_LOG, "a", encoding="utf-8") as f:
            f.write(f"[{datetime.now()}] ✅ Update successful\n")
    except Exception as e:
        logging.error(f"Health log failed: {e}")