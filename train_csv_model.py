"""
Optimized ML Training with LMD-2022 CSV Dataset
Fast training using pre-labeled CSV data
"""

import pandas as pd
import numpy as np
import pickle
from sklearn.preprocessing import StandardScaler, LabelEncoder
from sklearn.decomposition import PCA
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, confusion_matrix, accuracy_score
import warnings
warnings.filterwarnings('ignore')


class CSVModelTrainer:
    """ML trainer using labeled CSV data from LMD-2022"""
    
    def __init__(self, csv_path):
        """
        Initialize trainer with CSV dataset
        
        Args:
            csv_path: Path to labeled CSV file
        """
        self.csv_path = csv_path
        self.scaler = StandardScaler()
        self.pca = PCA(n_components=20, random_state=42)
        self.model = None
        self.feature_columns = []
        
    def load_and_preprocess_data(self, sample_size=None):
        """
        Load CSV and preprocess for training
        
        Args:
            sample_size: Number of rows to sample (None = all)
            
        Returns:
            X: Feature matrix
            y: Labels (0 = normal, 1/2 = attack)
        """
        print(f"[+] Loading CSV data from {self.csv_path}...")
        
        # Load CSV with sampling
        if sample_size:
            print(f"  Sampling {sample_size:,} rows for faster training...")
            df = pd.read_csv(self.csv_path, nrows=sample_size, low_memory=False)
        else:
            print(f"  Loading full dataset (this may take a while)...")
            df = pd.read_csv(self.csv_path, low_memory=False)
        
        print(f"[+] Loaded {len(df):,} rows with {len(df.columns)} columns")
        
        # Check for label column
        if 'Label' not in df.columns:
            raise ValueError("CSV must have a 'Label' column!")
        
        # Print label distribution
        label_counts = df['Label'].value_counts().sort_index()
        print(f"\n[+] Label Distribution:")
        for label, count in label_counts.items():
            label_name = "Normal" if label == 0 else f"Attack-{label}"
            print(f"  {label_name}: {count:,} ({count/len(df)*100:.1f}%)")
        
        # Separate features and labels
        y = df['Label'].values
        
        # Convert labels to binary: 0 = normal, 1 = any attack
        y_binary = (y > 0).astype(int)
        
        # Select numeric columns only (exclude Label and text columns)
        numeric_cols = df.select_dtypes(include=[np.number]).columns.tolist()
        if 'Label' in numeric_cols:
            numeric_cols.remove('Label')
        
        self.feature_columns = numeric_cols
        
        print(f"\n[+] Using {len(numeric_cols)} numeric features")
        
        # Extract features
        X = df[numeric_cols].values
        
        # Handle missing values
        X = np.nan_to_num(X, nan=0.0, posinf=0.0, neginf=0.0)
        
        print(f"[+] Feature matrix shape: {X.shape}")
        print(f"[+] Normal samples: {(y_binary == 0).sum():,}")
        print(f"[+] Attack samples: {(y_binary == 1).sum():,}")
        
        return X, y_binary
    
    def train_isolation_forest(self, X, y, test_size=0.2):
        """
        Train Isolation Forest (unsupervised anomaly detection)
        
        Args:
            X: Feature matrix
            y: Labels
            test_size: Fraction for testing
        """
        print("\n" + "="*60)
        print("TRAINING ISOLATION FOREST (UNSUPERVISED)")
        print("="*60)
        
        # Split data
        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=test_size, random_state=42, stratify=y
        )
        
        print(f"[+] Train set: {len(X_train):,} samples")
        print(f"[+] Test set: {len(X_test):,} samples")
        
        # Normalize
        print("[+] Normalizing data...")
        X_train_scaled = self.scaler.fit_transform(X_train)
        X_test_scaled = self.scaler.transform(X_test)
        
        # Apply PCA
        print("[+] Applying PCA for dimensionality reduction...")
        X_train_pca = self.pca.fit_transform(X_train_scaled)
        X_test_pca = self.pca.transform(X_test_scaled)
        
        print(f"  Reduced from {X_train_scaled.shape[1]} to {X_train_pca.shape[1]} dimensions")
        print(f"  Explained variance: {sum(self.pca.explained_variance_ratio_):.2%}")
        
        # Train Isolation Forest on NORMAL data only
        X_train_normal = X_train_pca[y_train == 0]
        print(f"\n[+] Training on {len(X_train_normal):,} normal samples...")
        
        self.model = IsolationForest(
            n_estimators=200,
            max_samples=min(256, len(X_train_normal)),
            contamination=0.1,
            random_state=42,
            n_jobs=-1
        )
        self.model.fit(X_train_normal)
        
        print("✅ Model trained successfully!")
        
        # Evaluate
        self.evaluate_model(X_test_pca, y_test)
        
        return X_test_pca, y_test
    
    def train_random_forest(self, X, y, test_size=0.2):
        """
        Train Random Forest (supervised classifier)
        
        Args:
            X: Feature matrix
            y: Labels
            test_size: Fraction for testing
        """
        print("\n" + "="*60)
        print("TRAINING RANDOM FOREST (SUPERVISED)")
        print("="*60)
        
        # Split data
        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=test_size, random_state=42, stratify=y
        )
        
        print(f"[+] Train set: {len(X_train):,} samples")
        print(f"[+] Test set: {len(X_test):,} samples")
        
        # Normalize
        print("[+] Normalizing data...")
        X_train_scaled = self.scaler.fit_transform(X_train)
        X_test_scaled = self.scaler.transform(X_test)
        
        # Apply PCA
        print("[+] Applying PCA...")
        X_train_pca = self.pca.fit_transform(X_train_scaled)
        X_test_pca = self.pca.transform(X_test_scaled)
        
        print(f"  Reduced from {X_train_scaled.shape[1]} to {X_train_pca.shape[1]} dimensions")
        print(f"  Explained variance: {sum(self.pca.explained_variance_ratio_):.2%}")
        
        # Train Random Forest
        print(f"\n[+] Training Random Forest classifier...")
        self.model = RandomForestClassifier(
            n_estimators=100,
            max_depth=20,
            random_state=42,
            n_jobs=-1,
            class_weight='balanced'
        )
        self.model.fit(X_train_pca, y_train)
        
        print("✅ Model trained successfully!")
        
        # Evaluate
        y_pred = self.model.predict(X_test_pca)
        
        print("\n" + "="*60)
        print("MODEL EVALUATION")
        print("="*60)
        
        print("\n📊 Classification Report:")
        print(classification_report(y_test, y_pred, 
                                   target_names=['Normal', 'Attack'],
                                   zero_division=0))
        
        print("\n📊 Confusion Matrix:")
        cm = confusion_matrix(y_test, y_pred)
        print(f"                Predicted")
        print(f"              Normal  Attack")
        print(f"Actual Normal  {cm[0][0]:6d}  {cm[0][1]:6d}")
        print(f"       Attack  {cm[1][0]:6d}  {cm[1][1]:6d}")
        
        # Calculate rates
        tn, fp, fn, tp = cm.ravel()
        tpr = tp / (tp + fn) if (tp + fn) > 0 else 0
        fpr = fp / (fp + tn) if (fp + tn) > 0 else 0
        
        print(f"\n📈 Performance Metrics:")
        print(f"  Detection Rate (TPR): {tpr:.1%} ({tp}/{tp+fn} attacks detected)")
        print(f"  False Positive Rate:  {fpr:.1%} ({fp}/{fp+tn} normal flagged as attack)")
        print(f"  Accuracy:             {accuracy_score(y_test, y_pred):.1%}")
        
        return X_test_pca, y_test
    
    def evaluate_model(self, X_test_pca, y_test):
        """Evaluate Isolation Forest model"""
        print("\n" + "="*60)
        print("MODEL EVALUATION")
        print("="*60)
        
        # Predict (-1 = anomaly, 1 = normal)
        y_pred = self.model.predict(X_test_pca)
        y_pred_binary = (y_pred == -1).astype(int)  # Convert to 0/1
        
        print("\n📊 Classification Report:")
        print(classification_report(y_test, y_pred_binary,
                                   target_names=['Normal', 'Attack'],
                                   zero_division=0))
        
        print("\n📊 Confusion Matrix:")
        cm = confusion_matrix(y_test, y_pred_binary)
        print(f"                Predicted")
        print(f"              Normal  Attack")
        print(f"Actual Normal  {cm[0][0]:6d}  {cm[0][1]:6d}")
        print(f"       Attack  {cm[1][0]:6d}  {cm[1][1]:6d}")
        
        # Calculate rates
        tn, fp, fn, tp = cm.ravel()
        tpr = tp / (tp + fn) if (tp + fn) > 0 else 0
        fpr = fp / (fp + tn) if (fp + tn) > 0 else 0
        
        print(f"\n📈 Performance Metrics:")
        print(f"  Detection Rate (TPR): {tpr:.1%} ({tp}/{tp+fn} attacks detected)")
        print(f"  False Positive Rate:  {fpr:.1%} ({fp}/{fp+tn} normal flagged as attack)")
        print(f"  Accuracy:             {accuracy_score(y_test, y_pred_binary):.1%}")
    
    def save_model(self, output_path="behavior_model_csv.pkl"):
        """Save trained model"""
        print(f"\n[+] Saving model to {output_path}...")
        
        model_data = {
            'model': self.model,
            'scaler': self.scaler,
            'pca': self.pca,
            'feature_columns': self.feature_columns,
            'model_type': type(self.model).__name__,
            'n_components': self.pca.n_components_,
            'explained_variance': float(sum(self.pca.explained_variance_ratio_))
        }
        
        with open(output_path, 'wb') as f:
            pickle.dump(model_data, f)
        
        print(f"✅ Model saved successfully!")
        print(f"  Features: {len(self.feature_columns)}")
        print(f"  PCA components: {self.pca.n_components_}")
        print(f"  Explained variance: {sum(self.pca.explained_variance_ratio_):.2%}")


def main():
    """Main training function"""
    print("="*60)
    print("LMD-2022 CSV TRAINING PIPELINE")
    print("="*60)
    print()
    
    # Path to full labeled dataset
    csv_path = r"D:\D_downloads\DSCI_hackathon-main\LMD-2022 [870K Elements]\Labelled LMD-2022\LMD-2022 [870K Elements][Labelled].csv"
    
    # Initialize trainer
    trainer = CSVModelTrainer(csv_path)
    
    # Load and preprocess
    # Use sample_size=50000 for fast training, None for full dataset
    try:
        X, y = trainer.load_and_preprocess_data(sample_size=100000)  # 100K for speed
    except Exception as e:
        print(f"[!] Error loading data: {e}")
        return
    
    # Choose training method
    print("\n" + "="*60)
    print("SELECT TRAINING METHOD:")
    print("="*60)
    print("1. Isolation Forest (Unsupervised) - Like current model")
    print("2. Random Forest (Supervised) - Better accuracy with labels")
    print()
    
    # Default to Random Forest for labeled data
    method = "2"  # Change to "1" for Isolation Forest
    
    try:
        if method == "1":
            trainer.train_isolation_forest(X, y, test_size=0.2)
            output_file = "behavior_model_lmd_unsupervised.pkl"
        else:
            trainer.train_random_forest(X, y, test_size=0.2)
            output_file = "behavior_model_lmd_supervised.pkl"
        
        # Save model
        trainer.save_model(output_file)
        
    except Exception as e:
        print(f"[!] Error during training: {e}")
        import traceback
        traceback.print_exc()
        return
    
    print("\n" + "="*60)
    print("✅ TRAINING COMPLETE!")
    print("="*60)
    print("\n📝 Next Steps:")
    print(f"1. Backup old model: mv behavior_model.pkl behavior_model_evtx.pkl")
    print(f"2. Use new model: mv {output_file} behavior_model.pkl")
    print("3. Restart Flask app (watchdog auto-reloads)")
    print("4. Test with your Atomic Red Team file!")
    print()


if __name__ == "__main__":
    main()
