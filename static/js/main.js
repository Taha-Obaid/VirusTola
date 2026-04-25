document.addEventListener('DOMContentLoaded', () => {
    const tabs = document.querySelectorAll('.tab-btn');
    const contents = document.querySelectorAll('.tab-content');
    
    // Tab Switching
    tabs.forEach(tab => {
        tab.addEventListener('click', () => {
            tabs.forEach(t => t.classList.remove('active'));
            contents.forEach(c => c.classList.remove('active'));
            
            tab.classList.add('active');
            document.getElementById(tab.dataset.target).classList.add('active');
        });
    });

    // File Upload handling
    const dropZone = document.getElementById('drop-zone');
    const fileInput = document.getElementById('file-input');
    const fileSelectedArea = document.getElementById('file-selected-area');
    const fileNameDisplay = document.getElementById('file-name-display');
    const scanFileBtn = document.getElementById('scan-file-btn');
    
    let selectedFile = null;

    dropZone.addEventListener('dragover', (e) => {
        e.preventDefault();
        dropZone.classList.add('dragover');
    });

    dropZone.addEventListener('dragleave', () => {
        dropZone.classList.remove('dragover');
    });

    dropZone.addEventListener('drop', (e) => {
        e.preventDefault();
        dropZone.classList.remove('dragover');
        if (e.dataTransfer.files.length) {
            handleFileSelect(e.dataTransfer.files[0]);
        }
    });

    fileInput.addEventListener('change', (e) => {
        if (e.target.files.length) {
            handleFileSelect(e.target.files[0]);
        }
    });

    function handleFileSelect(file) {
        selectedFile = file;
        dropZone.classList.add('hidden');
        fileSelectedArea.classList.remove('hidden');
        fileNameDisplay.textContent = `Selected: ${file.name} (${(file.size / 1024 / 1024).toFixed(2)} MB)`;
    }

    // URL Scanning
    const scanUrlBtn = document.getElementById('scan-url-btn');
    const urlInput = document.getElementById('url-input');

    const loader = document.getElementById('loader');
    const resultsContainer = document.getElementById('results-container');
    const scannerBox = document.querySelector('.scanner-box');
    const scoreText = document.getElementById('score-text');
    const scoreCircle = document.querySelector('.score-circle');
    const statusText = document.getElementById('status-text');
    const detailsBox = document.getElementById('details-box');
    const newScanBtn = document.getElementById('new-scan-btn');

    function showLoader() {
        loader.classList.remove('hidden');
    }

    function hideLoader() {
        loader.classList.add('hidden');
    }

    function showResults(data) {
        hideLoader();
        scannerBox.classList.add('hidden');
        resultsContainer.classList.remove('hidden');

        scoreText.textContent = `${data.engines_detected} / ${data.engines_total}`;
        
        if (data.is_malicious) {
            statusText.textContent = `Malicious Activity: ${data.status} Detected`;
        } else {
            statusText.textContent = 'No engines detected this file (Clean)';
        }
        
        // Reset classes
        scoreCircle.className = 'score-circle';
        statusText.className = 'status-text';
        
        if (data.is_malicious) {
            scoreCircle.classList.add('malicious');
            statusText.classList.add('malicious');
        } else {
            scoreCircle.classList.add('clean');
            statusText.classList.add('clean');
        }

        detailsBox.innerHTML = '';
        for (const [key, value] of Object.entries(data.details)) {
            const div = document.createElement('div');
            div.className = 'detail-item';
            div.innerHTML = `<span class="detail-label">${key}</span> <span>${value}</span>`;
            detailsBox.appendChild(div);
        }
    }

    scanUrlBtn.addEventListener('click', async () => {
        const url = urlInput.value.trim();
        if (!url) {
            alert('Please enter a URL');
            return;
        }

        showLoader();
        try {
            const res = await fetch('/api/scan_url', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ url })
            });
            const data = await res.json();
            if (data.error) {
                alert(data.error);
                hideLoader();
            } else {
                showResults(data);
            }
        } catch (err) {
            alert('Error connecting to server.');
            hideLoader();
        }
    });

    scanFileBtn.addEventListener('click', async () => {
        if (!selectedFile) return;

        showLoader();
        const formData = new FormData();
        formData.append('file', selectedFile);

        try {
            const res = await fetch('/api/scan_file', {
                method: 'POST',
                body: formData
            });
            const data = await res.json();
            if (data.error) {
                alert(data.error);
                hideLoader();
            } else {
                showResults(data);
            }
        } catch (err) {
            alert('Error connecting to server.');
            hideLoader();
        }
    });

    newScanBtn.addEventListener('click', () => {
        resultsContainer.classList.add('hidden');
        scannerBox.classList.remove('hidden');
        // Reset file input
        selectedFile = null;
        fileInput.value = '';
        dropZone.classList.remove('hidden');
        fileSelectedArea.classList.add('hidden');
        urlInput.value = '';
    });
});
