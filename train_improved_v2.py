"""
IMPROVED ML MODEL TRAINING
===========================

Problem with current model:
- Trained only on attack samples (Isolation Forest)
- No normal baseline for comparison
- Only uses Event ID frequency (not enough signal)
- Can't distinguish LOLBin attacks from normal admin activity

Solution:
- Use SUPERVISED learning (Random Forest)
- Train on BOTH attacks AND normal samples
- Extract better features (sequences, ratios, diversity)
- Learn what makes attacks DIFFERENT from normal
"""

import os
import sys
import pickle
import numpy as np
import pandas as pd
from collections import Counter
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import StandardScaler
from sklearn.decomposition import PCA
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, confusion_matrix
import log_parsers as lp

print("="*70)
print("IMPROVED ML MODEL TRAINING - Attack vs Normal Classification")
print("="*70)

# ============================================================================
# STEP 1: Load Attack Samples
# ============================================================================
print("\n[1/6] Loading ATTACK samples from EVTX-ATTACK-SAMPLES...")

attack_samples = []
attack_dir = os.path.join('..', 'EVTX-ATTACK-SAMPLES')

if os.path.exists(attack_dir):
    count = 0
    for root, dirs, files in os.walk(attack_dir):
        for file in files:
            if file.endswith('.evtx') and count < 200:  # Limit for speed
                try:
                    filepath = os.path.join(root, file)
                    events, _ = lp.parse_log_file(filepath, max_events=500)
                    event_ids = lp.extract_event_ids(events)
                    
                    if event_ids and len(event_ids) >= 10:
                        attack_samples.append(event_ids)
                        count += 1
                        if count % 20 == 0:
                            print(f"  Loaded {count} attack files...")
                except Exception as e:
                    continue
    
    print(f"✅ Loaded {len(attack_samples)} attack samples")
else:
    print("❌ Attack samples not found!")
    sys.exit(1)

# ============================================================================
# STEP 2: Load Normal Samples from LMD CSV
# ============================================================================
print("\n[2/6] Loading NORMAL samples from LMD-2022 CSV...")

normal_samples = []
lmd_file = 'LMD-2022.csv'

if os.path.exists(lmd_file):
    print("  Loading LMD CSV...")
    df = pd.read_csv(lmd_file, low_memory=False)
    
    # Filter only NORMAL samples (label = 0)
    df_normal = df[df['label'] == 0]
    
    print(f"  Total normal samples in LMD: {len(df_normal)}")
    
    # Sample 200 normal sequences (match attack count)
    df_normal_sample = df_normal.sample(n=min(200, len(df_normal)), random_state=42)
    
    # Extract Event IDs from CSV rows
    event_id_cols = [col for col in df.columns if col.startswith('EventID_')]
    
    for idx, row in df_normal_sample.iterrows():
        event_ids = []
        for col in event_id_cols:
            val = row[col]
            if pd.notna(val) and val > 0:
                event_ids.append(int(val))
        
        if len(event_ids) >= 10:
            normal_samples.append(event_ids)
    
    print(f"✅ Loaded {len(normal_samples)} normal samples from LMD")
else:
    print("⚠️  LMD CSV not found, generating synthetic normal samples...")
    # Generate synthetic normal samples (common admin Event IDs)
    common_normal_ids = [1, 4, 5, 7, 4624, 4672, 4688, 5156, 5158]
    for i in range(200):
        # Generate random normal sequence
        sample = np.random.choice(common_normal_ids, size=np.random.randint(50, 200), replace=True).tolist()
        normal_samples.append(sample)
    
    print(f"✅ Generated {len(normal_samples)} synthetic normal samples")

# ============================================================================
# STEP 3: Enhanced Feature Extraction
# ============================================================================
print("\n[3/6] Extracting enhanced features...")

def extract_features(event_ids):
    """Extract rich features from Event ID sequence"""
    if not event_ids or len(event_ids) == 0:
        return None
    
    features = {}
    counter = Counter(event_ids)
    total = len(event_ids)
    unique = len(set(event_ids))
    
    # 1. Event ID diversity
    features['diversity'] = unique / total if total > 0 else 0
    features['total_events'] = total
    features['unique_events'] = unique
    
    # 2. Suspicious Event IDs (Sysmon, high-value security events)
    suspicious_ids = [10, 11, 12, 13, 7, 8, 4688, 4720, 4732, 4663]
    features['suspicious_ratio'] = sum(counter.get(eid, 0) for eid in suspicious_ids) / total
    
    # 3. PowerShell indicators (Event ID 4104, 4103)
    features['powershell_ratio'] = (counter.get(4104, 0) + counter.get(4103, 0)) / total
    
    # 4. Process creation ratio (Sysmon 1, Security 4688)
    features['process_creation_ratio'] = (counter.get(1, 0) + counter.get(4688, 0)) / total
    
    # 5. Network activity (Sysmon 3)
    features['network_ratio'] = counter.get(3, 0) / total
    
    # 6. Registry activity (Sysmon 12, 13, 14)
    features['registry_ratio'] = (counter.get(12, 0) + counter.get(13, 0) + counter.get(14, 0)) / total
    
    # 7. File activity (Sysmon 11, 23)
    features['file_ratio'] = (counter.get(11, 0) + counter.get(23, 0)) / total
    
    # 8. Top Event ID frequencies (top 20)
    all_event_ids = sorted(set(event_ids))
    for eid in all_event_ids[:20]:
        features[f'eid_{eid}_freq'] = counter.get(eid, 0) / total
    
    return features

# Extract features for all samples
X_attack = []
X_normal = []

print("  Extracting attack features...")
for event_ids in attack_samples:
    feats = extract_features(event_ids)
    if feats:
        X_attack.append(feats)

print("  Extracting normal features...")
for event_ids in normal_samples:
    feats = extract_features(event_ids)
    if feats:
        X_normal.append(feats)

print(f"✅ Extracted features from {len(X_attack)} attacks, {len(X_normal)} normal")

# Convert to DataFrame
df_attack = pd.DataFrame(X_attack)
df_normal = pd.DataFrame(X_normal)

# Align columns
all_cols = sorted(set(df_attack.columns) | set(df_normal.columns))
df_attack = df_attack.reindex(columns=all_cols, fill_value=0)
df_normal = df_normal.reindex(columns=all_cols, fill_value=0)

# Create labels
y_attack = np.ones(len(df_attack))  # 1 = attack
y_normal = np.zeros(len(df_normal))  # 0 = normal

# Combine
X = pd.concat([df_attack, df_normal], ignore_index=True)
y = np.concatenate([y_attack, y_normal])

# Fill NaN values with 0
X = X.fillna(0)

print(f"  Total features: {X.shape[1]}")
print(f"  Total samples: {X.shape[0]} ({len(y_attack)} attacks, {len(y_normal)} normal)")

# ============================================================================
# STEP 4: Train Supervised Model
# ============================================================================
print("\n[4/6] Training Random Forest classifier...")

# Split data
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42, stratify=y
)

# Standardize
scaler = StandardScaler()
X_train_scaled = scaler.fit_transform(X_train)
X_test_scaled = scaler.transform(X_test)

# PCA
pca = PCA(n_components=min(20, X_train_scaled.shape[1]), random_state=42)
X_train_pca = pca.fit_transform(X_train_scaled)
X_test_pca = pca.transform(X_test_scaled)

print(f"  PCA: {X_train_pca.shape[1]} components, {pca.explained_variance_ratio_.sum()*100:.1f}% variance")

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
print("✅ Model trained!")

# ============================================================================
# STEP 5: Evaluate
# ============================================================================
print("\n[5/6] Evaluating model performance...")

y_pred = model.predict(X_test_pca)
y_pred_proba = model.predict_proba(X_test_pca)

acc = accuracy_score(y_test, y_pred)
prec = precision_score(y_test, y_pred)
rec = recall_score(y_test, y_pred)
f1 = f1_score(y_test, y_pred)

cm = confusion_matrix(y_test, y_pred)
tn, fp, fn, tp = cm.ravel()

print(f"\n{'='*70}")
print("MODEL PERFORMANCE")
print(f"{'='*70}")
print(f"  Accuracy:       {acc*100:.2f}%")
print(f"  Precision:      {prec*100:.2f}%")
print(f"  Recall (TPR):   {rec*100:.2f}%")
print(f"  F1-Score:       {f1*100:.2f}%")
print(f"\nConfusion Matrix:")
print(f"  True Negatives:  {tn} (Normal correctly identified)")
print(f"  False Positives: {fp} (Normal flagged as attack)")
print(f"  False Negatives: {fn} (Attacks missed)")
print(f"  True Positives:  {tp} (Attacks detected)")
print(f"\n  Detection Rate:  {(tp/(tp+fn))*100:.1f}%")
print(f"  False Positive Rate: {(fp/(fp+tn))*100:.1f}%")
print(f"{'='*70}")

# ============================================================================
# STEP 6: Save Model
# ============================================================================
print("\n[6/6] Saving improved model...")

model_data = {
    'model': model,
    'scaler': scaler,
    'pca': pca,
    'feature_names': list(X.columns),
    'model_type': 'RandomForestClassifier',
    'training_date': pd.Timestamp.now().isoformat(),
    'n_attack_samples': len(attack_samples),
    'n_normal_samples': len(normal_samples),
    'accuracy': acc,
    'precision': prec,
    'recall': rec,
    'f1_score': f1,
    'threshold': 0.5,  # Probability threshold for classification
}

# Save main model
output_file = 'behavior_model_improved_v2.pkl'
with open(output_file, 'wb') as f:
    pickle.dump(model_data, f)

print(f"✅ Model saved to: {output_file}")

# Backup old model
if os.path.exists('behavior_model.pkl'):
    os.rename('behavior_model.pkl', 'behavior_model_old_v1.pkl')
    print("  Old model backed up as: behavior_model_old_v1.pkl")

# Copy new model as main
with open('behavior_model.pkl', 'wb') as f:
    pickle.dump(model_data, f)

print("✅ New model deployed as: behavior_model.pkl")

print("\n" + "="*70)
print("TRAINING COMPLETE!")
print("="*70)
print("\nNext steps:")
print("1. Restart Flask app (python app.py)")
print("2. Upload test files to see improved detection")
print("3. ML should now distinguish attacks from normal activity!")
print("\nExpected improvements:")
print("- Attacks will show ANOMALY (prob > 50%)")
print("- Normal files will show NORMAL (prob < 50%)")
print("- Better separation between attack/normal patterns")
print("="*70)
