import os
import time
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score
import joblib
import kagglehub

def extract_url_features(url):
    """Extract basic features from a URL string."""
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

def train_url_model():
    print("Training URL Model...")
    dataset_path = None
    try:
        print("Attempting to download Kaggle dataset for URLs...")
        # A common URL dataset. kagglehub will cache it.
        dataset_path = kagglehub.download("siddharthkumar25/malicious-and-benign-urls")
        print(f"Dataset downloaded to {dataset_path}")
    except Exception as e:
        print(f"Kaggle download failed or skipped: {e}")

    urls = []
    labels = []

    if dataset_path and os.path.exists(dataset_path):
        # Find csv file in dataset path
        csv_files = [f for f in os.listdir(dataset_path) if f.endswith('.csv')]
        if csv_files:
            try:
                df = pd.read_csv(os.path.join(dataset_path, csv_files[0]))
                if 'url' in df.columns:
                    url_col = 'url'
                else:
                    url_col = df.columns[0]
                
                label_col = [col for col in df.columns if 'label' in col.lower() or 'type' in col.lower() or 'result' in col.lower()]
                if label_col:
                    label_col = label_col[0]
                else:
                    label_col = df.columns[-1]

                print(f"Using columns: '{url_col}' for URLs and '{label_col}' for Labels")
                # Sample up to 10000 rows to keep training fast
                df = df.sample(n=min(10000, len(df)), random_state=42)
                
                for _, row in df.iterrows():
                    u = str(row[url_col])
                    l = str(row[label_col]).lower()
                    urls.append(u)
                    # Label 1 for malicious/phishing/defacement/malware, 0 for benign/safe
                    is_malicious = 1 if ('malicious' in l or 'phishing' in l or 'defacement' in l or 'malware' in l or l == '1' or l == 'bad') else 0
                    labels.append(is_malicious)
                print(f"Loaded {len(urls)} samples from Kaggle dataset.")
            except Exception as e:
                print(f"Error reading CSV: {e}")
                urls = []

    if len(urls) < 100:
        print("Using synthetic dataset for URL Model as fallback...")
        # Synthetic data
        benign = [
            "https://www.google.com", "https://github.com", "http://example.com/about",
            "https://en.wikipedia.org/wiki/Machine_learning", "https://stackoverflow.com/questions/123/how-to"
        ] * 100
        malicious = [
            "http://secure-login-update-paypal.com/login.php?id=123", "http://192.168.1.1/malware.exe",
            "http://free-iphone-winner.xyz/claim@now", "http://bit.ly/12345", "http://bank-of-america-verify.net"
        ] * 100
        urls = benign + malicious
        labels = [0]*len(benign) + [1]*len(malicious)

    X = np.array([extract_url_features(u) for u in urls])
    y = np.array(labels)

    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)
    
    model = RandomForestClassifier(n_estimators=100, random_state=42)
    model.fit(X_train, y_train)
    
    preds = model.predict(X_test)
    print(f"URL Model Accuracy: {accuracy_score(y_test, preds):.4f}")
    
    os.makedirs('models', exist_ok=True)
    joblib.dump(model, 'models/url_model.pkl')
    print("URL Model saved to models/url_model.pkl\n")

def train_file_model():
    print("Training File (PE Malware) Model...")
    dataset_path = None
    try:
        dataset_path = kagglehub.download("amauricio/pe-machine-learning-dataset")
        print(f"Dataset downloaded to {dataset_path}")
    except Exception as e:
        print(f"Kaggle download failed or skipped: {e}")

    X = []
    y = []

    if dataset_path and os.path.exists(dataset_path):
        csv_files = [f for f in os.listdir(dataset_path) if f.endswith('.csv')]
        if csv_files:
            try:
                df = pd.read_csv(os.path.join(dataset_path, csv_files[0]))
                # Use typical PE features that are easy to simulate from an uploaded file if we don't do deep PE parsing
                # For simplicity in this demo app, we'll train on ['SizeOfOptionalHeader', 'Characteristics', 'SizeOfCode', 'SizeOfImage']
                features_to_use = ['SizeOfOptionalHeader', 'Characteristics', 'SizeOfCode', 'SizeOfImage']
                available_features = [f for f in features_to_use if f in df.columns]
                
                label_col = 'Malware' if 'Malware' in df.columns else 'legitimate'
                
                if len(available_features) >= 2 and label_col in df.columns:
                    # Sample data
                    df = df.sample(n=min(10000, len(df)), random_state=42)
                    X = df[available_features].fillna(0).values
                    # If the label is 'legitimate', 1 is benign, 0 is malware. We want 1=malware, 0=benign.
                    if label_col == 'legitimate':
                        y = (1 - df[label_col]).values
                    else:
                        y = df[label_col].values
                    print(f"Loaded {len(X)} samples from Kaggle dataset using features: {available_features}")
            except Exception as e:
                print(f"Error reading CSV: {e}")
                X = []

    if len(X) < 100:
        print("Using synthetic dataset for File Model as fallback...")
        # Fallback to synthetic data
        # Features: [FileSize, Entropy, Executable]
        np.random.seed(42)
        # Benign files: larger size, lower entropy
        X_benign = np.column_stack([
            np.random.normal(500000, 100000, 500), # size
            np.random.normal(4.5, 1.0, 500),       # entropy
            np.random.choice([0, 1], size=500, p=[0.7, 0.3]) # executable
        ])
        y_benign = np.zeros(500)
        
        # Malicious files: smaller size, higher entropy (packed)
        X_malware = np.column_stack([
            np.random.normal(150000, 50000, 500), # size
            np.random.normal(7.2, 0.5, 500),      # entropy
            np.random.choice([0, 1], size=500, p=[0.1, 0.9]) # executable
        ])
        y_malware = np.ones(500)
        
        X = np.vstack([X_benign, X_malware])
        y = np.concatenate([y_benign, y_malware])

    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)
    
    model = RandomForestClassifier(n_estimators=100, random_state=42)
    model.fit(X_train, y_train)
    
    preds = model.predict(X_test)
    print(f"File Model Accuracy: {accuracy_score(y_test, preds):.4f}")
    
    os.makedirs('models', exist_ok=True)
    joblib.dump(model, 'models/file_model.pkl')
    print("File Model saved to models/file_model.pkl\n")

if __name__ == "__main__":
    print("=== VirusTotal-like ML Model Training ===")
    train_url_model()
    train_file_model()
    print("Training complete! Models are ready to use in the Flask app.")
