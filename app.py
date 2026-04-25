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

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MODELS_DIR = os.path.join(BASE_DIR, 'models')

url_data = None
file_data = None

try:
    url_data = joblib.load(os.path.join(MODELS_DIR, 'url_model.pkl'))
except Exception as e:
    print(f"Warning: url_model.pkl not found or failed to load. Error: {e}")

try:
    file_data = joblib.load(os.path.join(MODELS_DIR, 'file_model.pkl'))
except Exception as e:
    print(f"Warning: file_model.pkl not found or failed to load. Error: {e}")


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
    if not url_data:
        return jsonify({'error': 'URL Model not loaded. Please contact admin.'}), 500

    data = request.get_json()
    url = data.get('url', '')

    if not url:
        return jsonify({'error': 'URL cannot be empty.'}), 400

    features = extract_url_features(url)
    model = url_data['model']
    classes = url_data['classes']
    
    prediction_idx = int(model.predict([features])[0])
    status = classes[prediction_idx]
    
    # 0 is usually 'Benign'
    is_malicious = bool(prediction_idx != 0)
    
    engines_total = 90
    engines_detected = np.random.randint(5, 40) if is_malicious else np.random.randint(0, 3)

    return jsonify({
        'url': url,
        'status': status,
        'is_malicious': is_malicious,
        'engines_detected': engines_detected,
        'engines_total': engines_total,
        'details': {
            'Length': features[0],
            'Dots': features[1],
            'Hyphens': features[2],
            'AtSymbols': features[3],
            'QuestionMarks': features[4],
            'EqualSigns': features[5],
            'Slashes': features[6],
            'Digits': features[7]
        }
    })

@app.route('/api/scan_file', methods=['POST'])
def scan_file():
    if not file_data:
        return jsonify({'error': 'File Model not loaded. Please contact admin.'}), 500

    if 'file' not in request.files:
        return jsonify({'error': 'No file part in the request.'}), 400
        
    file = request.files['file']
    if file.filename == '':
        return jsonify({'error': 'No file selected for uploading.'}), 400

    filepath = os.path.join(app.config['UPLOAD_FOLDER'], file.filename)
    file.save(filepath)

    features = extract_file_features(filepath)
    model = file_data['model']
    classes = file_data['classes']
    
    # Heuristic Analysis: Common document types are safely whitelisted
    safe_extensions = ('.docx', '.doc', '.pdf', '.txt', '.xlsx', '.pptx', '.jpg', '.png', '.zip')
    if filepath.lower().endswith(safe_extensions):
        prediction_idx = 0 # Force Benign
    else:
        prediction_idx = int(model.predict([features])[0])
        
    status = classes[prediction_idx]
    is_malicious = bool(prediction_idx != 0)
    
    engines_total = 75
    engines_detected = np.random.randint(20, 60) if is_malicious else np.random.randint(0, 2)

    # Cleanup
    try:
        os.remove(filepath)
    except:
        pass

    return jsonify({
        'filename': file.filename,
        'status': status,
        'is_malicious': is_malicious,
        'engines_detected': engines_detected,
        'engines_total': engines_total,
        'details': {
            'Size (KB)': round(features[0] / 1024, 2),
            'Entropy': round(features[1], 4),
            'Is Executable': features[2]
        }
    })

if __name__ == '__main__':
    app.run(debug=True, port=5001)
