"""
Advanced ML Model Training Pipeline
Trains improved anomaly detection using labeled attack samples from EVTX-ATTACK-SAMPLES
"""

import os
import pickle
import numpy as np
from sklearn.preprocessing import StandardScaler
from sklearn.decomposition import PCA
from sklearn.ensemble import IsolationForest
from sklearn.svm import OneClassSVM
from sklearn.metrics import classification_report, confusion_matrix
from collections import Counter
import glob
from pathlib import Path

# Import our parsers
import log_parsers as lp


class ImprovedModelTrainer:
    """Enhanced ML trainer using labeled attack and normal samples"""
    
    def __init__(self, attack_samples_dir=None, normal_samples_dir=None):
        """
        Initialize trainer
        
        Args:
            attack_samples_dir: Path to EVTX-ATTACK-SAMPLES directory
            normal_samples_dir: Path to normal/baseline EVTX files
        """
        self.attack_samples_dir = attack_samples_dir
        self.normal_samples_dir = normal_samples_dir
        
        self.scaler = StandardScaler()
        self.pca = PCA(n_components=20, random_state=42)
        self.model = None
        self.event_ids = []
        self.event_id_file_counts = {}
        
    def collect_event_ids(self, evtx_files):
        """Collect all unique event IDs from files"""
        all_event_ids = set()
        
        print(f"[+] Scanning {len(evtx_files)} files for event IDs...")
        
        for i, evtx_path in enumerate(evtx_files):
            try:
                events, _ = lp.parse_log_file(evtx_path, max_events=10000)
                event_ids = lp.extract_event_ids(events)
                all_event_ids.update(event_ids)
                
                if (i + 1) % 10 == 0:
                    print(f"  Processed {i + 1}/{len(evtx_files)} files...")
            except Exception as e:
                print(f"  [!] Error processing {evtx_path}: {e}")
                continue
        
        return sorted(list(all_event_ids))
    
    def build_feature_vector(self, evtx_path, event_ids_list):
        """
        Build feature vector from EVTX file
        
        Args:
            evtx_path: Path to EVTX file
            event_ids_list: List of event IDs to track
            
        Returns:
            Feature vector (frequency distribution)
        """
        try:
            events, _ = lp.parse_log_file(evtx_path, max_events=10000)
            event_ids = lp.extract_event_ids(events)
            
            if not event_ids:
                return None
            
            total_events = len(event_ids)
            counter = Counter(event_ids)
            
            # Build frequency vector
            vector = []
            for eid in event_ids_list:
                freq = counter.get(eid, 0) / total_events if total_events > 0 else 0
                vector.append(freq)
            
            return np.array(vector)
            
        except Exception as e:
            print(f"  [!] Error building vector for {evtx_path}: {e}")
            return None
    
    def load_data(self):
        """
        Load and process training data
        
        Returns:
            X_normal, X_attack: Feature matrices for normal and attack samples
        """
        normal_files = []
        attack_files = []
        
        # Collect normal samples
        if self.normal_samples_dir and os.path.exists(self.normal_samples_dir):
            normal_files = glob.glob(os.path.join(self.normal_samples_dir, '**/*.evtx'), recursive=True)
            print(f"[+] Found {len(normal_files)} normal EVTX files")
        else:
            print("[!] No normal samples directory provided")
        
        # Collect attack samples
        if self.attack_samples_dir and os.path.exists(self.attack_samples_dir):
            attack_files = glob.glob(os.path.join(self.attack_samples_dir, '**/*.evtx'), recursive=True)
            print(f"[+] Found {len(attack_files)} attack EVTX files")
        else:
            print("[!] No attack samples directory provided")
        
        if not normal_files and not attack_files:
            raise ValueError("No training data found! Provide normal_samples_dir or attack_samples_dir")
        
        # Collect unique event IDs from all files
        all_files = normal_files + attack_files
        self.event_ids = self.collect_event_ids(all_files[:50])  # Sample first 50 files for speed
        print(f"[+] Tracking {len(self.event_ids)} unique event IDs")
        
        # Build feature vectors for normal samples
        X_normal = []
        if normal_files:
            print(f"\n[+] Processing {len(normal_files)} normal samples...")
            for i, fpath in enumerate(normal_files):
                vec = self.build_feature_vector(fpath, self.event_ids)
                if vec is not None:
                    X_normal.append(vec)
                
                if (i + 1) % 10 == 0:
                    print(f"  Processed {i + 1}/{len(normal_files)} normal files...")
        
        # Build feature vectors for attack samples
        X_attack = []
        if attack_files:
            print(f"\n[+] Processing {len(attack_files)} attack samples...")
            for i, fpath in enumerate(attack_files):
                vec = self.build_feature_vector(fpath, self.event_ids)
                if vec is not None:
                    X_attack.append(vec)
                
                if (i + 1) % 10 == 0:
                    print(f"  Processed {i + 1}/{len(attack_files)} attack files...")
        
        X_normal = np.array(X_normal) if X_normal else np.array([])
        X_attack = np.array(X_attack) if X_attack else np.array([])
        
        print(f"\n[+] Normal samples: {len(X_normal)}")
        print(f"[+] Attack samples: {len(X_attack)}")
        
        return X_normal, X_attack
    
    def train_isolation_forest(self, X_normal, X_attack):
        """
        Train Isolation Forest model (better for anomaly detection)
        
        Args:
            X_normal: Normal sample features
            X_attack: Attack sample features
        """
        print("\n" + "="*60)
        print("TRAINING ISOLATION FOREST MODEL")
        print("="*60)
        
        # Combine data
        if len(X_normal) == 0:
            print("[!] Warning: No normal samples, using attack samples for training")
            X_train = X_attack
        else:
            X_train = X_normal
        
        # Normalize
        print("[+] Normalizing data...")
        X_scaled = self.scaler.fit_transform(X_train)
        
        # Apply PCA
        print("[+] Applying PCA for dimensionality reduction...")
        X_pca = self.pca.fit_transform(X_scaled)
        print(f"  Reduced from {X_scaled.shape[1]} to {X_pca.shape[1]} dimensions")
        print(f"  Explained variance: {sum(self.pca.explained_variance_ratio_):.2%}")
        
        # Train Isolation Forest
        print("[+] Training Isolation Forest...")
        self.model = IsolationForest(
            n_estimators=200,
            max_samples=256,
            contamination=0.1,  # Expect 10% anomalies
            random_state=42,
            n_jobs=-1
        )
        self.model.fit(X_pca)
        
        print("✅ Model trained successfully!")
        
        # Evaluate if we have both normal and attack samples
        if len(X_normal) > 0 and len(X_attack) > 0:
            self.evaluate_model(X_normal, X_attack)
    
    def evaluate_model(self, X_normal, X_attack):
        """Evaluate model performance"""
        print("\n" + "="*60)
        print("MODEL EVALUATION")
        print("="*60)
        
        # Transform data
        X_normal_scaled = self.scaler.transform(X_normal)
        X_normal_pca = self.pca.transform(X_normal_scaled)
        
        X_attack_scaled = self.scaler.transform(X_attack)
        X_attack_pca = self.pca.transform(X_attack_scaled)
        
        # Predict
        pred_normal = self.model.predict(X_normal_pca)
        pred_attack = self.model.predict(X_attack_pca)
        
        # Isolation Forest: -1 = anomaly, 1 = normal
        # Convert to binary: 0 = normal, 1 = anomaly
        pred_normal_binary = (pred_normal == -1).astype(int)
        pred_attack_binary = (pred_attack == -1).astype(int)
        
        # True labels
        y_true = np.concatenate([
            np.zeros(len(X_normal)),  # Normal = 0
            np.ones(len(X_attack))     # Attack = 1
        ])
        y_pred = np.concatenate([pred_normal_binary, pred_attack_binary])
        
        # Calculate metrics
        print("\n📊 Classification Report:")
        print(classification_report(y_true, y_pred, 
                                   target_names=['Normal', 'Attack'],
                                   zero_division=0))
        
        print("\n📊 Confusion Matrix:")
        cm = confusion_matrix(y_true, y_pred)
        print(f"                Predicted")
        print(f"              Normal  Attack")
        print(f"Actual Normal  {cm[0][0]:5d}   {cm[0][1]:5d}")
        print(f"       Attack  {cm[1][0]:5d}   {cm[1][1]:5d}")
        
        # Calculate rates
        tn, fp, fn, tp = cm.ravel()
        tpr = tp / (tp + fn) if (tp + fn) > 0 else 0  # True Positive Rate (Detection Rate)
        fpr = fp / (fp + tn) if (fp + tn) > 0 else 0  # False Positive Rate
        
        print(f"\n📈 Performance Metrics:")
        print(f"  Detection Rate (TPR): {tpr:.1%} ({tp}/{tp+fn} attacks detected)")
        print(f"  False Positive Rate:  {fpr:.1%} ({fp}/{fp+tn} normal flagged as attack)")
        print(f"  Accuracy:             {(tp+tn)/(tp+tn+fp+fn):.1%}")
    
    def save_model(self, output_path="behavior_model_improved.pkl"):
        """Save trained model"""
        print(f"\n[+] Saving model to {output_path}...")
        
        model_data = {
            'model': self.model,
            'scaler': self.scaler,
            'pca': self.pca,
            'event_ids': self.event_ids,
            'event_id_file_counts': self.event_id_file_counts,
            'model_type': 'IsolationForest',
            'n_components': self.pca.n_components_,
            'explained_variance': float(sum(self.pca.explained_variance_ratio_))
        }
        
        with open(output_path, 'wb') as f:
            pickle.dump(model_data, f)
        
        print(f"✅ Model saved successfully!")
        print(f"  Event IDs tracked: {len(self.event_ids)}")
        print(f"  PCA components: {self.pca.n_components_}")
        print(f"  Explained variance: {sum(self.pca.explained_variance_ratio_):.2%}")


def main():
    """Main training function"""
    print("="*60)
    print("IMPROVED ML MODEL TRAINING PIPELINE")
    print("="*60)
    print()
    
    # Paths - look in parent directory
    attack_samples_dir = "../EVTX-ATTACK-SAMPLES"  # Clone from GitHub
    normal_samples_dir = None  # Optional: add your normal baseline logs
    
    # Check if attack samples exist
    if not os.path.exists(attack_samples_dir):
        print(f"[!] Attack samples directory not found: {attack_samples_dir}")
        print("\n📥 To download EVTX-ATTACK-SAMPLES:")
        print("    git clone https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES.git")
        print("\nOr provide path to your own attack samples.")
        return
    
    # Initialize trainer
    trainer = ImprovedModelTrainer(
        attack_samples_dir=attack_samples_dir,
        normal_samples_dir=normal_samples_dir
    )
    
    # Load data
    try:
        X_normal, X_attack = trainer.load_data()
    except Exception as e:
        print(f"[!] Error loading data: {e}")
        return
    
    # Train model
    try:
        trainer.train_isolation_forest(X_normal, X_attack)
    except Exception as e:
        print(f"[!] Error training model: {e}")
        import traceback
        traceback.print_exc()
        return
    
    # Save model
    try:
        trainer.save_model("behavior_model_improved.pkl")
    except Exception as e:
        print(f"[!] Error saving model: {e}")
        return
    
    print("\n" + "="*60)
    print("✅ TRAINING COMPLETE!")
    print("="*60)
    print("\n📝 Next Steps:")
    print("1. Backup old model: mv behavior_model.pkl behavior_model_old.pkl")
    print("2. Use new model: mv behavior_model_improved.pkl behavior_model.pkl")
    print("3. Restart Flask app: python app.py")
    print("4. Test with attack samples to see improved detection!")
    print()


if __name__ == "__main__":
    main()
