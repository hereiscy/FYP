import os
import threading
from datetime import datetime

from scanner import (
    scan_file as _scan_file,
    scan_zip as _scan_zip,
    scan_directory,
    lookup_sha256,
)
from hash_downloader import (
    init_db,
    download_zip,
    import_csv_to_db,
    FULL_ZIP_URL,
    RECENT_ZIP_URL,
)
from yara_downloader import (
    download_yaraify_rules,
    filter_valid_yara_rules,
    load_yara_rules,
)

UPDATE_STATUS_FILE = "update_status.json"

def _save_update_status(status):
    import json
    with open(UPDATE_STATUS_FILE, "w") as f:
        json.dump(status, f, indent=2)

def _load_update_status():
    import json
    if not os.path.exists(UPDATE_STATUS_FILE):
        return {}
    with open(UPDATE_STATUS_FILE, "r") as f:
        return json.load(f)

def set_update_time(key):
    status = _load_update_status()
    status[key] = datetime.now().isoformat()
    _save_update_status(status)

def get_update_times():
    return _load_update_status()

def update_full_hash_db():
    init_db()
    LOCAL_FILE = "malwarebazaar_download.zip"
    success = download_zip(FULL_ZIP_URL, LOCAL_FILE)
    if success:
        try:
            import_csv_to_db(LOCAL_FILE)
            set_update_time("hash_full")
        except Exception as e:
            print(f"[ERROR] Full hash DB import failed: {e}")

def update_recent_hash_db():
    init_db()
    LOCAL_FILE = "malwarebazaar_download.csv"
    success = download_zip(RECENT_ZIP_URL, LOCAL_FILE)
    if success:
        try:
            import_csv_to_db(LOCAL_FILE)
            set_update_time("hash_recent")
        except Exception as e:
            print(f"[ERROR] Recent hash DB import failed: {e}")

def update_yara_rules():
    try:
        download_yaraify_rules()
        filter_valid_yara_rules()
        set_update_time("yara_rules")
    except Exception as e:
        print(f"[ERROR] YARA rules update failed: {e}")

def schedule_periodic_updates(flask_app=None):
    import time

    def run_recent_hash_update():
        print("[DEBUG] Recent hash update thread started")
        while True:
            try:
                update_recent_hash_db()
            except Exception as e:
                print(f"[ERROR] Recent hash DB update failed: {e}")
            time.sleep(5 * 60)  # 5 minutes

    def run_yara_update():
        print("[DEBUG] YARA update thread started")
        while True:
            try:
                update_yara_rules()
            except Exception as e:
                print(f"[ERROR] YARA rules update failed: {e}")
            time.sleep(24 * 60 * 60)  # 24 hours

    def run_full_hash_update():
        print("[DEBUG] Full hash update thread started")
        while True:
            try:
                update_full_hash_db()
            except Exception as e:
                print(f"[ERROR] Full hash DB update failed: {e}")
            time.sleep(60 * 60)  # 1 hour

    threading.Thread(target=run_recent_hash_update, daemon=True).start()
    threading.Thread(target=run_yara_update, daemon=True).start()
    threading.Thread(target=run_full_hash_update, daemon=True).start()

def scan_file(*args, **kwargs):
    return _scan_file(*args, **kwargs)

def scan_zip(*args, **kwargs):
    return _scan_zip(*args, **kwargs)

__all__ = [
    "scan_file",
    "scan_zip",
    "scan_directory",
    "lookup_sha256",
    "load_yara_rules",
    "update_full_hash_db",
    "update_recent_hash_db",
    "update_yara_rules",
    "schedule_periodic_updates",
    "get_update_times",
]