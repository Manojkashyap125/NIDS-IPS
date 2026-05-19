"""
Model Training Script for NIDS/IPS Platform
Trains a Random Forest classifier on network traffic data.
"""

import os
import sys
import pandas as pd
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder, StandardScaler
from sklearn.metrics import classification_report, confusion_matrix
import joblib

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(SCRIPT_DIR)
DATA_DIR = os.path.join(PROJECT_ROOT, "data")

# Features used for training (subset of CICIDS2017 columns)
SELECTED_FEATURES = [
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Fwd Packet Length Mean",
    "Bwd Packet Length Mean",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Flow IAT Mean",
    "Flow IAT Std",
    "Fwd IAT Mean",
    "Bwd IAT Mean",
    "SYN Flag Count",
    "FIN Flag Count",
    "RST Flag Count",
    "PSH Flag Count",
    "ACK Flag Count",
    "Packet Length Mean",
    "Packet Length Std",
    "Packet Length Variance",
    "Down/Up Ratio",
    "Init_Win_bytes_forward",
    "Init_Win_bytes_backward",
    "act_data_pkt_fwd",
    "min_seg_size_forward",
]


def load_and_prepare_data(data_path=None):
    """Load and preprocess dataset."""
    if data_path is None:
        data_path = os.path.join(DATA_DIR, "sample_cicids.csv")

    if not os.path.exists(data_path):
        print(f"[!] Dataset not found at {data_path}")
        print("[*] Generating sample dataset...")
        sys.path.insert(0, DATA_DIR)
        from prepare_data import generate_sample_cicids
        generate_sample_cicids(n_samples=500, output_path=data_path)

    print(f"[*] Loading dataset from {data_path}")
    df = pd.read_csv(data_path)

    # Clean data
    df = df.replace([np.inf, -np.inf], np.nan)
    df = df.dropna()
    df = df.drop_duplicates()

    print(f"[*] Dataset shape after cleaning: {df.shape}")
    print(f"[*] Label distribution:")
    print(df["Label"].value_counts().to_string())
    print()

    return df


def train_model(df, model_dir=None):
    """Train Random Forest model and save artifacts."""
    if model_dir is None:
        model_dir = SCRIPT_DIR

    # Select features
    available_features = [f for f in SELECTED_FEATURES if f in df.columns]
    print(f"[*] Using {len(available_features)} features for training")

    X = df[available_features].copy()
    y = df["Label"].copy()

    # Encode labels
    label_encoder = LabelEncoder()
    y_encoded = label_encoder.fit_transform(y)
    print(f"[*] Classes: {list(label_encoder.classes_)}")

    # Scale features
    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X)

    # Split data
    X_train, X_test, y_train, y_test = train_test_split(
        X_scaled, y_encoded, test_size=0.3, random_state=42, stratify=y_encoded
    )
    print(f"[*] Training set: {X_train.shape[0]} samples")
    print(f"[*] Test set: {X_test.shape[0]} samples")

    # Train Random Forest
    print("\n[*] Training Random Forest classifier...")
    model = RandomForestClassifier(
        n_estimators=100,
        max_depth=20,
        min_samples_split=5,
        min_samples_leaf=2,
        random_state=42,
        n_jobs=-1,
        class_weight="balanced",
    )
    model.fit(X_train, y_train)

    # Evaluate
    y_pred = model.predict(X_test)
    print("\n" + "=" * 60)
    print("CLASSIFICATION REPORT")
    print("=" * 60)
    print(classification_report(
        y_test, y_pred,
        target_names=label_encoder.classes_,
        zero_division=0
    ))

    print("CONFUSION MATRIX")
    print("=" * 60)
    cm = confusion_matrix(y_test, y_pred)
    print(pd.DataFrame(
        cm,
        index=label_encoder.classes_,
        columns=label_encoder.classes_
    ).to_string())

    # Feature importance
    importance = model.feature_importances_
    feat_imp = sorted(zip(available_features, importance), key=lambda x: x[1], reverse=True)
    print("\n" + "=" * 60)
    print("TOP FEATURE IMPORTANCES")
    print("=" * 60)
    for feat, imp in feat_imp[:10]:
        print(f"  {feat:40s} {imp:.4f}")

    # Save artifacts
    model_path = os.path.join(model_dir, "trained_model.joblib")
    scaler_path = os.path.join(model_dir, "scaler.joblib")
    encoder_path = os.path.join(model_dir, "label_encoder.joblib")
    features_path = os.path.join(model_dir, "feature_names.joblib")

    joblib.dump(model, model_path)
    joblib.dump(scaler, scaler_path)
    joblib.dump(label_encoder, encoder_path)
    joblib.dump(available_features, features_path)

    print(f"\n[+] Model saved to {model_path}")
    print(f"[+] Scaler saved to {scaler_path}")
    print(f"[+] Label encoder saved to {encoder_path}")
    print(f"[+] Feature names saved to {features_path}")

    accuracy = (y_pred == y_test).mean()
    print(f"\n[+] Overall accuracy: {accuracy:.4f}")

    return model, scaler, label_encoder, available_features


if __name__ == "__main__":
    print("=" * 60)
    print("NIDS/IPS Platform - Model Training")
    print("=" * 60)
    print()

    df = load_and_prepare_data()
    model, scaler, label_encoder, features = train_model(df)

    print()
    print("=" * 60)
    print("[+] Training complete!")
    print("=" * 60)
