import logging

logging.basicConfig(
    level=logging.ERROR,
    format='%(asctime)s [%(levelname)s] %(message)s',
    handlers=[
        logging.FileHandler("your_log_file.log", encoding='utf-8'),
        logging.StreamHandler()  # Optional: keep logs in terminal too
    ]
)

from flask import Flask, request, jsonify, render_template, session
from core import (
    scan_file, scan_zip, load_yara_rules,
    schedule_periodic_updates, get_update_times
)
import tempfile
import os
import zipfile
import uuid
from scanner import to_python_types


app = Flask(__name__)
app.secret_key = 'your_super_secret_key'  # Add this line for session support

yara_rules = load_yara_rules()

@app.route('/scan', methods=['POST'])
def handle_scan():
    if 'file' not in request.files:
        return jsonify({"error": "No file part"}), 400
    uploaded = request.files['file']
    if uploaded.filename == '':
        return jsonify({"error": "No selected file"}), 400

    filename = uploaded.filename
    ext = os.path.splitext(filename)[1]
    tempf_path = os.path.join(tempfile.gettempdir(), f"{uuid.uuid4().hex}{ext}")
    uploaded.save(tempf_path)

    try:
        is_zip = zipfile.is_zipfile(tempf_path)
        scan_func = scan_zip if is_zip else scan_file
        result = scan_func(
            tempf_path,
            yara_rules=yara_rules,
            use_ml=True
        )
        # --- Fix filenames in result ---
        if is_zip:
            # result is a list of dicts, each for a file inside the zip
            for r in result:
                r["zip_filename"] = filename  # original uploaded ZIP name
        else:
            # result is a single dict in a list
            for r in result if isinstance(result, list) else [result]:
                r["filename"] = filename  # original uploaded file name
    except Exception as e:
        result = {"error": f"Scan failed: {str(e)}"}
    finally:
        try:
            os.remove(tempf_path)
        except Exception:
            pass

    return jsonify(result)

@app.route('/scan_hash', methods=['POST'])
def scan_hash():
    data = request.get_json()
    hash_value = data.get('hash')
    if not hash_value:
        return jsonify({"error": "No hash provided"}), 400
    from scanner import lookup_sha256
    result = lookup_sha256(hash_value)
    if result:
        label, signature, tags = result
        # Build a result object similar to scan_file
        scan_result = {
            "filename": None,
            "sha256": hash_value,
            "file_type": None,
            "hash_detection": {
                "found": True,
                "label": label,
                "signature": signature,
                "tags": tags.split(",") if tags else []
            },
            "yara_matches": [],
            "yara_families": [],
            "ml_verdict": None,
            "ml_probability": None,
            "final_verdict": "Malware"
        }
        return jsonify({"found": True, "result": scan_result})
    else:
        return jsonify({"found": False, "label": None})

@app.route('/status', methods=['GET'])
def status():
    status_data = get_update_times()
    return render_template('status.html', status_data=status_data)

@app.route('/')
def index():
    from flask import session
    scan_result = session.get('scan_result')
    return render_template('index.html', scan_result=scan_result)

if __name__ == "__main__":
    # Only start background updates in the main process, not the reloader
    if os.environ.get("WERKZEUG_RUN_MAIN") == "true" or not app.debug:
        schedule_periodic_updates()
    app.run(debug=True)