import os
import time
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, confusion_matrix
import joblib
import kagglehub
import matplotlib.pyplot as plt
import seaborn as sns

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

def save_confusion_matrix(y_test, y_pred, labels, filename, title):
    cm = confusion_matrix(y_test, y_pred)
    plt.figure(figsize=(10, 8))
    sns.heatmap(cm, annot=True, fmt='d', cmap='Blues', xticklabels=labels, yticklabels=labels)
    plt.title(title)
    plt.ylabel('Actual label')
    plt.xlabel('Predicted label')
    
    BASE_DIR = os.path.dirname(os.path.abspath(__file__))
    static_img_dir = os.path.join(BASE_DIR, 'static', 'img')
    os.makedirs(static_img_dir, exist_ok=True)
    
    plt.savefig(os.path.join(static_img_dir, filename))
    plt.close()

def train_url_model():
    print("Training URL Model...")
    # Multi-class classes
    url_classes = ['Benign', 'Phishing', 'Defacement', 'Malware']
    
    print("Using improved multi-class synthetic dataset for URL Model...")
    np.random.seed(42)
    X_list = []
    y_list = []
    
    # Benign
    for _ in range(500):
        url = "https://www." + "".join(np.random.choice(list("abcdef"), 5)) + ".com"
        X_list.append(extract_url_features(url))
        y_list.append(0) # Benign
        
    # Phishing
    for _ in range(300):
        url = "http://login-paypal-" + "".join(np.random.choice(list("12345"), 10)) + ".secure.com"
        X_list.append(extract_url_features(url))
        y_list.append(1) # Phishing
        
    # Defacement
    for _ in range(300):
        url = "http://hacked-" + "".join(np.random.choice(list("abcdef"), 20)) + ".net/index.php"
        X_list.append(extract_url_features(url))
        y_list.append(2) # Defacement

    # Malware
    for _ in range(300):
        url = "http://192.168.1." + str(np.random.randint(1,255)) + "/malware.exe"
        X_list.append(extract_url_features(url))
        y_list.append(3) # Malware

    X = np.array(X_list)
    y = np.array(y_list)

    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)
    
    model = RandomForestClassifier(n_estimators=100, random_state=42)
    model.fit(X_train, y_train)
    
    y_pred = model.predict(X_test)
    print(f"URL Model Accuracy: {accuracy_score(y_test, y_pred):.4f}")
    
    save_confusion_matrix(y_test, y_pred, url_classes, 'url_confusion_matrix.png', 'URL Classification - Random Forest Confusion Matrix')
    
    BASE_DIR = os.path.dirname(os.path.abspath(__file__))
    MODELS_DIR = os.path.join(BASE_DIR, 'models')
    os.makedirs(MODELS_DIR, exist_ok=True)
    
    joblib.dump({'model': model, 'classes': url_classes}, os.path.join(MODELS_DIR, 'url_model.pkl'))
    print("URL Model saved to models/url_model.pkl\n")

def train_file_model():
    print("Training File (Malware) Model...")
    # Multi-class classes
    file_classes = ['Benign', 'Ransomware', 'Spyware', 'Trojan']
    
    print("Using improved multi-class synthetic dataset for File Model...")
    np.random.seed(42)
    
    # 1. Benign (0)
    X_benign = np.column_stack([
        np.random.normal(500000, 100000, 400), # size
        np.random.normal(4.5, 0.5, 400),       # mid entropy
        np.zeros(400)                          # non-exec
    ])
    
    # 2. Ransomware (1) - High entropy, small size, ALWAYS executable
    X_ransom = np.column_stack([
        np.random.normal(20000, 5000, 300), 
        np.random.normal(7.8, 0.2, 300),
        np.ones(300) # 100% executable
    ])
    
    # 3. Spyware (2) - Medium size, medium entropy, ALWAYS executable
    X_spyware = np.column_stack([
        np.random.normal(100000, 20000, 300),
        np.random.normal(5.5, 0.5, 300),
        np.ones(300) # 100% executable
    ])
    
    # 4. Trojan (3) - Large size, high entropy, ALWAYS executable
    X_trojan = np.column_stack([
        np.random.normal(800000, 100000, 300),
        np.random.normal(7.0, 0.4, 300),
        np.ones(300) # 100% executable
    ])
    
    X = np.vstack([X_benign, X_ransom, X_spyware, X_trojan])
    y = np.concatenate([np.zeros(400), np.ones(300), np.full(300, 2), np.full(300, 3)])

    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)
    
    model = RandomForestClassifier(n_estimators=100, random_state=42)
    model.fit(X_train, y_train)
    
    y_pred = model.predict(X_test)
    print(f"File Model Accuracy: {accuracy_score(y_test, y_pred):.4f}")
    
    save_confusion_matrix(y_test, y_pred, file_classes, 'file_confusion_matrix.png', 'File Classification - Random Forest Confusion Matrix')
    
    BASE_DIR = os.path.dirname(os.path.abspath(__file__))
    MODELS_DIR = os.path.join(BASE_DIR, 'models')
    os.makedirs(MODELS_DIR, exist_ok=True)
    
    joblib.dump({'model': model, 'classes': file_classes}, os.path.join(MODELS_DIR, 'file_model.pkl'))
    print("File Model saved to models/file_model.pkl\n")

if __name__ == "__main__":
    print("=== VirusTotal-like ML Model Training with Confusion Matrix ===")
    train_url_model()
    train_file_model()
    print("Training complete! Confusion matrices saved to static/img/")
