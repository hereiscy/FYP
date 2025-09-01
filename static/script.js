// Preserve original IDs and behaviors while adding UI improvements & theme awareness.

// Element refs (kept same)
const dropZone = document.getElementById('dropZone');
const fileInput = document.getElementById('fileInput');
const browseBtn = document.getElementById('browseBtn');
const scanBtn = document.getElementById('scanBtn');
const selectedFileDiv = document.getElementById('selectedFile');
const scanStatus = document.getElementById('scanStatus');
const hashScanBtn = document.getElementById('hashScanBtn');
const hashInput = document.getElementById('hashInput');
const hashScanStatus = document.getElementById('hashScanStatus');
const resultsContainer = document.getElementById('resultsContainer');
const exportBtn = document.getElementById('exportBtn');

let selectedFile = null;
let lastScanResults = null;

// Helper: create a small badge element for verdict
function createVerdictBadge(verdict) {
    const v = (verdict || 'Unknown').toString();
    const el = document.createElement('span');
    el.className = 'verdict-badge';
    el.style.display = 'inline-block';

    // Use strong colors for visibility in both themes
    if (v.toLowerCase().includes('malware') || v.toLowerCase().includes('malicious') || v.toLowerCase().includes('trojan')) {
        el.style.background = '#C94F7C'; // magenta for malicious
        el.style.color = '#fff';
    } else if (v.toLowerCase().includes('benign') || v.toLowerCase().includes('clean')) {
        el.style.background = '#4FC9B4'; // teal for benign/clean
        el.style.color = '#fff';
    } else if (v.toLowerCase().includes('suspicious')) {
        el.style.background = '#E8B04F'; // gold for suspicious
        el.style.color = '#222';
    } else {
        el.style.background = 'var(--accent)';
        el.style.color = '#fff';
    }
    el.innerText = v;
    el.style.padding = '6px 14px';
    el.style.borderRadius = '999px';
    el.style.fontWeight = '600';
    el.style.fontSize = '.92rem';
    return el;
}
// Utility to render small info boxes
function makeAlertHTML(kind, innerHTML) {
    // kind: 'info','danger','warning'
    const colors = {
        info: 'background: linear-gradient(90deg, rgba(0,240,255,0.06), rgba(124,92,255,0.03)); padding:10px; border-radius:8px; color:var(--muted);',
        danger: 'background: rgba(255,107,107,0.06); padding:10px; border-radius:8px; color:var(--danger);',
        warning: 'background: rgba(255,195,60,0.05); padding:10px; border-radius:8px; color: #ffcf66;'
    };
    return `<div style="${colors[kind] || colors.info}">${innerHTML}</div>`;
}

// ---------- Hash scan logic (unchanged endpoints) ----------
hashScanBtn.addEventListener('click', async () => {
    const hash = hashInput.value.trim();
    hashScanStatus.innerHTML = '';
    resultsContainer.innerHTML = ''; // Clear previous results
    if (!hash) {
        hashScanStatus.innerHTML = makeAlertHTML('warning', 'Please enter a hash value.');
        return;
    }
    hashScanBtn.disabled = true;
    hashScanStatus.innerHTML = makeAlertHTML('info', 'Scanning hash — contacting the server...');

    try {
        const response = await fetch('/scan_hash', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ hash })
        });
        const result = await response.json();
        if (result.error) {
            hashScanStatus.innerHTML = makeAlertHTML('danger', result.error);
        } else if (result.found && result.result) {
            hashScanStatus.innerHTML = '';
            displayResults(result.result); // Show the details card in resultsContainer
            hashInput.value = ''; // Clear the input after scan
        } else {
            hashScanStatus.innerHTML = makeAlertHTML('info', 'Hash not found in database.');
        }
    } catch (err) {
        hashScanStatus.innerHTML = makeAlertHTML('danger', `Scan failed: ${err.message}`);
    }
    hashScanBtn.disabled = false;
});

// Allow Enter key to trigger hash scan
hashInput.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') {
        hashScanBtn.click();
    }
});

// ---------- Drag & drop handlers ----------
dropZone.addEventListener('dragover', (e) => {
    e.preventDefault();
    dropZone.classList.add('dragover');
});
dropZone.addEventListener('dragleave', () => dropZone.classList.remove('dragover'));
dropZone.addEventListener('drop', (e) => {
    e.preventDefault();
    dropZone.classList.remove('dragover');
    if (e.dataTransfer.files && e.dataTransfer.files[0]) {
        setFile(e.dataTransfer.files[0]);
    }
});

// Browse button & file input
browseBtn.addEventListener('click', (e) => {
    e.preventDefault();
    fileInput.click();
});
fileInput.addEventListener('change', (e) => {
    if (e.target.files && e.target.files[0]) {
        setFile(e.target.files[0]);
    }
});

// Set file and enable scan button
function setFile(file) {
    selectedFile = file;
    selectedFileDiv.textContent = `Selected: ${file.name}`;
    scanBtn.disabled = false;
    resultsContainer.innerHTML = '';
    scanStatus.textContent = '';
}

// ---------- Scan button click ----------
scanBtn.addEventListener('click', async () => {
    if (!selectedFile) return;
    scanBtn.disabled = true;
    const origText = selectedFileDiv.textContent;
    selectedFileDiv.textContent = "Scanning... This may take a while.";
    hashScanStatus.innerHTML = '';

    const formData = new FormData();
    formData.append('file', selectedFile);

    try {
        const response = await fetch('/scan', { method: 'POST', body: formData });
        const result = await response.json();
        displayResults(result);
        selectedFileDiv.textContent = "Scan completed!";
        hashInput.value = ''; // clear hash input after scan
    } catch (error) {
        displayResults({error: 'Scan failed: ' + error.message});
        selectedFileDiv.textContent = "Scan failed!";
    }

    // re-enable
    scanBtn.disabled = false;
});

// ---------- Display results (keeps JSON details, YARA, ML, hash areas) ----------

function displayResults(results) {
    exportBtn.style.display = "none";
    lastScanResults = results;

    if (!results) {
        resultsContainer.innerHTML = makeAlertHTML('warning', 'No results returned from server.');
        return;
    }

    // If error, show error
    if (results.error) {
        resultsContainer.innerHTML = makeAlertHTML('danger', results.error);
        return;
    }

    const resultsArr = Array.isArray(results) ? results : [results];
    resultsContainer.innerHTML = ''; // clear

    resultsArr.forEach((result, idx) => {
        const card = document.createElement('div');
        card.className = 'p-4 glass rounded-xl neon';
        card.style.border = '1px solid rgba(255,255,255,0.03)';

        // Header row
        const header = document.createElement('div');
        header.className = 'flex items-center justify-between';

        const title = document.createElement('div');
        title.innerHTML = `<div class="font-semibold text-lg">${result.filename || ''}</div>
                           <div style="color:var(--muted); font-size:0.9rem">${result.filesize ? (result.filesize + ' bytes') : ''}</div>`;
        header.appendChild(title);

        const verdictEl = createVerdictBadge(result.final_verdict || 'Unknown');
        header.appendChild(verdictEl);

        card.appendChild(header);

        // Known hash detection
        if (result.hash_detection && result.hash_detection.found) {
            const div = document.createElement('div');
            div.className = 'malicious-alert';
            div.style.marginTop = '12px';
            div.innerHTML = `<strong>Known Malware:</strong> ${result.hash_detection.label || 'Matched'}`;
            card.appendChild(div);
        }

        // YARA matches
        if (result.yara_matches && result.yara_matches.length > 0) {
            const wrapper = document.createElement('div');
            wrapper.className = 'yara-alert';
            wrapper.style.marginTop = '12px';
            wrapper.innerHTML = `<strong>YARA Matches:</strong>`;
            const ul = document.createElement('ul');
            ul.style.marginTop = '6px';
            ul.style.marginLeft = '14px';
            result.yara_matches.forEach(m => {
                const li = document.createElement('li');
                li.textContent = (m.rule || m);
                ul.appendChild(li);
            });
            wrapper.appendChild(ul);
            card.appendChild(wrapper);
        }

        // ML verdict
        if (result.ml_verdict) {
            const ml = document.createElement('div');
            ml.style.marginTop = '12px';
            const prob = result.ml_probability ? ` (${(result.ml_probability*100).toFixed(1)}% confidence)` : '';
            ml.innerHTML = `<strong>Machine Learning Analysis:</strong> ${result.ml_verdict}${prob}`;
            if (result.ml_verdict.toLowerCase().includes('benign') || result.ml_verdict.toLowerCase().includes('clean')) {
                ml.className = 'ml-benign';
            } else if (result.ml_verdict.toLowerCase().includes('malware') || result.ml_verdict.toLowerCase().includes('malicious')) {
                ml.className = 'ml-malicious';
            } else {
                ml.style.padding = '8px';
                ml.style.borderRadius = '8px';
                ml.style.background = 'rgba(255,255,255,0.02)';
                ml.style.color = 'var(--text)';
            }
            card.appendChild(ml);
        }

        // Raw JSON details
        const details = document.createElement('details');
        details.style.marginTop = '12px';
        const summary = document.createElement('summary');
        summary.textContent = 'Show raw JSON';
        summary.style.cursor = 'pointer';
        details.appendChild(summary);

        const pre = document.createElement('pre');
        pre.className = 'alert-pre';
        pre.textContent = JSON.stringify(result, null, 2);
        details.appendChild(pre);

        card.appendChild(details);
        resultsContainer.appendChild(card);
    });

    exportBtn.style.display = "inline-block";
}

// ---------- Export JSON functionality ----------
exportBtn.addEventListener('click', () => {
    if (!lastScanResults) return;
    const dataStr = "data:text/json;charset=utf-8," + encodeURIComponent(JSON.stringify(lastScanResults, null, 2));
    const dlAnchorElem = document.createElement('a');
    dlAnchorElem.setAttribute("href", dataStr);
    dlAnchorElem.setAttribute("download", "scan_results.json");
    dlAnchorElem.click();
});

// Optional: when hitting page with a URL that included a hash param, auto-fill (helpful for testing)
(function autoFillFromQuery() {
    try {
        const params = new URLSearchParams(window.location.search);
        if (params.has('hash')) {
            hashInput.value = params.get('hash');
        }
    } catch (e) { /* ignore */ }
})();
