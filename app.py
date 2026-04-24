from flask import Flask, request, jsonify, render_template
import joblib
import numpy as np
import os
import math

app = Flask(__name__)
app.config['UPLOAD_FOLDER'] = 'uploads'
os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)

# Load Models
url_model = None
file_model = None

try:
    url_model = joblib.load('models/url_model.pkl')
except:
    print("Warning: url_model.pkl not found. Please run train_models.py first.")

try:
    file_model = joblib.load('models/file_model.pkl')
except:
    print("Warning: file_model.pkl not found. Please run train_models.py first.")


def extract_url_features(url):
    return [
        len(url),
        url.count('.'),
        url.count('-'),
        url.count('@'),
        url.count('?'),
        url.count('='),
        url.count('/'),
        sum(c.isdigit() for c in url)
    ]

def calculate_entropy(data):
    if not data:
        return 0
    entropy = 0
    for x in range(256):
        p_x = float(data.count(x))/len(data)
        if p_x > 0:
            entropy += - p_x*math.log(p_x, 2)
    return entropy

def extract_file_features(filepath):
    # Simulated simple extraction based on what the model expects: Size, Entropy, Executable
    size = os.path.getsize(filepath)
    with open(filepath, 'rb') as f:
        data = f.read()
    entropy = calculate_entropy(data)
    is_exec = 1 if filepath.lower().endswith(('.exe', '.dll', '.bin')) else 0
    return [size, entropy, is_exec]


@app.route('/')
def index():
    return render_template('index.html')


@app.route('/api/scan_url', methods=['POST'])
def scan_url():
    if not url_model:
        return jsonify({'error': 'URL Model not loaded. Please contact admin.'}), 500

    data = request.get_json()
    url = data.get('url', '')

    if not url:
        return jsonify({'error': 'URL cannot be empty.'}), 400

    features = extract_url_features(url)
    # The random forest predict method expects a 2D array
    prediction = url_model.predict([features])[0]
    
    # 1: Malicious, 0: Benign
    status = "Malicious" if prediction == 1 else "Clean"
    
    # Let's generate dummy detection engines like virustotal
    engines_total = 90
    engines_detected = np.random.randint(5, 40) if status == "Malicious" else np.random.randint(0, 3)

    return jsonify({
        'url': url,
        'status': status,
        'engines_detected': engines_detected,
        'engines_total': engines_total,
        'details': {
            'Length': features[0],
            'Special Chars': sum(features[1:6])
        }
    })

@app.route('/api/scan_file', methods=['POST'])
def scan_file():
    if not file_model:
        return jsonify({'error': 'File Model not loaded. Please contact admin.'}), 500

    if 'file' not in request.files:
        return jsonify({'error': 'No file part in the request.'}), 400
        
    file = request.files['file']
    if file.filename == '':
        return jsonify({'error': 'No file selected for uploading.'}), 400

    filepath = os.path.join(app.config['UPLOAD_FOLDER'], file.filename)
    file.save(filepath)

    features = extract_file_features(filepath)
    prediction = file_model.predict([features])[0]

    status = "Malicious" if prediction == 1 else "Clean"
    engines_total = 75
    engines_detected = np.random.randint(20, 60) if status == "Malicious" else np.random.randint(0, 2)

    # Cleanup
    try:
        os.remove(filepath)
    except:
        pass

    return jsonify({
        'filename': file.filename,
        'status': status,
        'engines_detected': engines_detected,
        'engines_total': engines_total,
        'details': {
            'Size (bytes)': features[0],
            'Entropy': round(features[1], 4)
        }
    })

if __name__ == '__main__':
    app.run(debug=True, port=5000)
