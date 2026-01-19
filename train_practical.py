"""
PRACTICAL ML IMPROVEMENT - Works with EVTX files
Trains supervised model on attack vs normal Event ID patterns
"""
import os
import pickle
import numpy as np
from collections import Counter
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import StandardScaler
from sklearn.decomposition import PCA
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix
import log_parsers as lp

print("="*60)
print("PRACTICAL ML TRAINING - Attack vs Normal")
print("="*60)

# Load attack samples from EVTX-ATTACK-SAMPLES
print("\n[1/4] Loading attack samples...")
attack_samples = []
attack_dir = os.path.join('..', 'EVTX-ATTACK-SAMPLES')

for root, dirs, files in os.walk(attack_dir):
    for file in files:
        if file.endswith('.evtx') and len(attack_samples) < 150:
            try:
                filepath = os.path.join(root, file)
                events, _ = lp.parse_log_file(filepath, max_events=200)
                event_ids = lp.extract_event_ids(events)
                if event_ids and len(event_ids) >= 10:
                    attack_samples.append(event_ids)
                    if len(attack_samples) % 25 == 0:
                        print(f"  Loaded {len(attack_samples)} attack files...")
            except:
                continue

print(f"Loaded {len(attack_samples)} attack samples")

# Create normal samples (common benign Event IDs)
print("\n[2/4] Creating normal baseline samples...")
normal_samples = []

# Common normal Event IDs from Windows/Sysmon
benign_patterns = [
    # Pattern 1: Standard Windows operations
    [4624, 4672, 4634] * 20,  # Logon/logoff
    [4688, 4689] * 15,  # Process start/stop
    [5156, 5158] * 10,  # Network connections
    [1, 5] * 25,  # Sysmon process/terminate
    # Pattern 2: File operations
    [11] * 30 + [1] * 10,  # File create + process
    [4663] * 40,  # Object access
    # Pattern 3: Registry
    [12, 13, 14] * 15,  # Registry operations
    # Pattern 4: Network
    [3] * 20 + [1] * 10,  # Network + process
    [5156] * 30,  # Firewall
]

# Generate variations
for base_pattern in benign_patterns:
    for _ in range(20):  # 20 variations per pattern
        # Add some randomness
        sample = base_pattern.copy()
        # Shuffle a bit
        np.random.shuffle(sample)
        # Add some noise
        noise = np.random.choice([1, 4, 5, 7], size=10).tolist()
        sample.extend(noise)
        normal_samples.append(sample)

print(f"Created {len(normal_samples)} normal samples")

# Extract features
print("\n[3/4] Extracting features and training...")

def extract_features(event_ids):
    """Extract features from Event ID sequence"""
    counter = Counter(event_ids)
    total = len(event_ids)
    
    # Get all unique event IDs seen in training
    features = {}
    
    # Common Event IDs to track
    tracked_ids = [1, 3, 4, 5, 7, 10, 11, 12, 13, 14, 15, 
                   4624, 4625, 4634, 4672, 4688, 4720, 4732,
                   4663, 5156, 5158, 4104, 4103]
    
    for eid in tracked_ids:
        features[f'eid_{eid}'] = counter.get(eid, 0) / total
    
    # Additional features
    features['diversity'] = len(set(event_ids)) / total
    features['total_events'] = min(total / 100, 10)  # Normalize
    
    # Suspicious indicators
    suspicious = [10, 11, 13, 4688, 4720, 4732, 4104]
    features['suspicious_ratio'] = sum(counter.get(eid, 0) for eid in suspicious) / total
    
    return list(features.values())

# Extract features
X_attack = [extract_features(s) for s in attack_samples]
X_normal = [extract_features(s) for s in normal_samples]

# Labels
y_attack = np.ones(len(X_attack))
y_normal = np.zeros(len(X_normal))

# Combine
X = np.array(X_attack + X_normal)
y = np.concatenate([y_attack, y_normal])

print(f"  Total samples: {len(X)} ({len(y_attack)} attacks, {len(y_normal)} normal)")
print(f"  Features: {X.shape[1]}")

# Split
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42, stratify=y
)

# Scale & PCA
scaler = StandardScaler()
X_train_scaled = scaler.fit_transform(X_train)
X_test_scaled = scaler.transform(X_test)

pca = PCA(n_components=15, random_state=42)
X_train_pca = pca.fit_transform(X_train_scaled)
X_test_pca = pca.transform(X_test_scaled)

# Train Random Forest
model = RandomForestClassifier(
    n_estimators=100,
    max_depth=10,
    min_samples_split=5,
    class_weight='balanced',
    random_state=42,
    n_jobs=-1
)

model.fit(X_train_pca, y_train)

# Evaluate
print("\n[4/4] Evaluating model...")
y_pred = model.predict(X_test_pca)
y_proba = model.predict_proba(X_test_pca)

acc = accuracy_score(y_test, y_pred)
cm = confusion_matrix(y_test, y_pred)
tn, fp, fn, tp = cm.ravel()

print("\n" + "="*60)
print("RESULTS")
print("="*60)
print(f"Accuracy: {acc*100:.1f}%")
print(f"Detection Rate: {(tp/(tp+fn))*100:.1f}%")
print(f"False Positive Rate: {(fp/(fp+tn))*100:.1f}%")
print(f"\nConfusion Matrix:")
print(f"  Normal correctly identified: {tn}")
print(f"  Normal wrongly flagged: {fp}")
print(f"  Attacks missed: {fn}")
print(f"  Attacks detected: {tp}")
print("="*60)

# Save
print("\nSaving improved model...")

# Need to store the tracked Event IDs for inference
model_data = {
    'model': model,
    'scaler': scaler,
    'pca': pca,
    'event_ids': [1, 3, 4, 5, 7, 10, 11, 12, 13, 14, 15, 
                   4624, 4625, 4634, 4672, 4688, 4720, 4732,
                   4663, 5156, 5158, 4104, 4103],
    'model_type': 'RandomForestClassifier',
    'accuracy': acc,
    'version': 'improved_v3',
}

with open('behavior_model.pkl', 'wb') as f:
    pickle.dump(model_data, f)

print("Model saved! Restart Flask app to use it.")
print("\nIMPROVEMENT: Model now trained on attack vs normal patterns!")
print("Expected: Attacks should show higher anomaly scores.")
