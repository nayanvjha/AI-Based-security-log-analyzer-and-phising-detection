"""
QUICK ML MODEL RETRAINING - Simplified Version
Uses CSV data for faster training
"""
import pickle
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import StandardScaler
from sklearn.decomposition import PCA
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, precision_score, recall_score, confusion_matrix

print("="*60)
print("QUICK ML RETRAINING - Supervised Learning")
print("="*60)

# Load LMD CSV data
print("\n[1/5] Loading LMD-2022 CSV data...")
df = pd.read_csv('LMD-2022.csv', low_memory=False)
print(f"  Total samples: {len(df)}")
print(f"  Attack samples: {(df['label'] == 1).sum()}")
print(f"  Normal samples: {(df['label'] == 0).sum()}")

# Sample data (use 2000 samples for speed)
print("\n[2/5] Sampling balanced dataset...")
df_attack = df[df['label'] == 1].sample(n=min(1000, (df['label'] == 1).sum()), random_state=42)
df_normal = df[df['label'] == 0].sample(n=min(1000, (df['label'] == 0).sum()), random_state=42)
df_sample = pd.concat([df_attack, df_normal], ignore_index=True)

print(f"  Selected {len(df_attack)} attacks + {len(df_normal)} normal = {len(df_sample)} total")

# Extract features (numeric columns only)
print("\n[3/5] Preparing features...")
numeric_cols = df_sample.select_dtypes(include=[np.number]).columns
X = df_sample[numeric_cols].drop(columns=['label'], errors='ignore')
y = df_sample['label']

# Fill NaN
X = X.fillna(0)

# Drop constant columns
X = X.loc[:, X.std() > 0]

print(f"  Features: {X.shape[1]}")
print(f"  Samples: {X.shape[0]}")

# Split
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42, stratify=y
)

# Scale
print("\n[4/5] Training Random Forest...")
scaler = StandardScaler()
X_train_scaled = scaler.fit_transform(X_train)
X_test_scaled = scaler.transform(X_test)

# PCA
pca = PCA(n_components=20, random_state=42)
X_train_pca = pca.fit_transform(X_train_scaled)
X_test_pca = pca.transform(X_test_scaled)

# Train
model = RandomForestClassifier(
    n_estimators=100,
    max_depth=10,
    class_weight='balanced',
    random_state=42,
    n_jobs=-1
)
model.fit(X_train_pca, y_train)

# Evaluate
print("\n[5/5] Evaluating...")
y_pred = model.predict(X_test_pca)
y_proba = model.predict_proba(X_test_pca)

acc = accuracy_score(y_test, y_pred)
prec = precision_score(y_test, y_pred)
rec = recall_score(y_test, y_pred)

cm = confusion_matrix(y_test, y_pred)
tn, fp, fn, tp = cm.ravel()

print("\n" + "="*60)
print("RESULTS")
print("="*60)
print(f"Accuracy:  {acc*100:.1f}%")
print(f"Precision: {prec*100:.1f}%")
print(f"Recall:    {rec*100:.1f}%")
print(f"\nConfusion Matrix:")
print(f"  TN: {tn}  FP: {fp}")
print(f"  FN: {fn}  TP: {tp}")
print(f"\nDetection Rate: {(tp/(tp+fn))*100:.1f}%")
print(f"FP Rate: {(fp/(fp+tn))*100:.1f}%")
print("="*60)

# Save
print("\nSaving model...")
model_data = {
    'model': model,
    'scaler': scaler,
    'pca': pca,
    'feature_names': list(X.columns),
    'model_type': 'RandomForestClassifier',
    'accuracy': acc,
    'precision': prec,
    'recall': rec,
}

with open('behavior_model.pkl', 'wb') as f:
    pickle.dump(model_data, f)

print("Model saved to: behavior_model.pkl")
print("\nDONE! Restart Flask app to use new model.")
