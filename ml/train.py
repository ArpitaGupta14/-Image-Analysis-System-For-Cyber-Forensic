"""
=============================================================================
ML MODEL TRAINING SCRIPT
AI-Assisted Digital Forensic Image Analysis System
=============================================================================

DATASET INSTRUCTIONS:
======================
Download the CASIA v2.0 dataset (most widely used in research):

Option 1 - CASIA v2.0 (RECOMMENDED):
  URL: https://github.com/namtpham/casia2groundtruth
  OR:  Search "CASIA 2.0 image tampering dataset" on Kaggle
  Folder structure expected:
    datasets/
      CASIA2/
        Au/          <- authentic images (7,492 images)
        Tp/          <- tampered images (5,123 images)

Option 2 - Columbia Uncompressed (smaller, easier):
  URL: https://www.ee.columbia.edu/ln/dvmm/downloads/authsplcuncmp/
  Folder structure expected:
    datasets/
      Columbia/
        authentic/
        spliced/

Option 3 - COVERAGE dataset:
  URL: https://github.com/wenbihan/coverage
  Folder structure expected:
    datasets/
      COVERAGE/
        image/     <- original
        forged/    <- tampered

After downloading, run:
  python ml/train.py --dataset casia2 --data_dir datasets/CASIA2

=============================================================================
"""
import os
import sys
import argparse
import numpy as np
import pandas as pd
from pathlib import Path
import joblib
import warnings
warnings.filterwarnings('ignore')

# Add parent directory to path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from PIL import Image
from tqdm import tqdm
from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier
from sklearn.svm import SVC
from sklearn.preprocessing import StandardScaler
from sklearn.model_selection import train_test_split, cross_val_score, StratifiedKFold
from sklearn.metrics import (classification_report, confusion_matrix,
                              roc_auc_score, accuracy_score, f1_score)
from sklearn.utils.class_weight import compute_class_weight
import matplotlib.pyplot as plt
import seaborn as sns

from utils.ela import perform_ela, compute_ela_features, compute_noise_features, detect_copy_move
from utils.metadata_extractor import extract_metadata, compute_metadata_features
from ml.predictor import FEATURE_NAMES

# ─── PATHS ────────────────────────────────────────────────────────────────────
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MODEL_DIR = os.path.join(BASE_DIR, 'ml', 'models')
TEMP_ELA_DIR = os.path.join(BASE_DIR, 'ml', 'temp_ela')
RESULTS_DIR = os.path.join(BASE_DIR, 'ml', 'training_results')

os.makedirs(MODEL_DIR, exist_ok=True)
os.makedirs(TEMP_ELA_DIR, exist_ok=True)
os.makedirs(RESULTS_DIR, exist_ok=True)


# ─── FEATURE EXTRACTION ───────────────────────────────────────────────────────

def extract_features_from_image(image_path):
    """
    Extract all forensic features from a single image.
    Returns feature dict matching FEATURE_NAMES.
    """
    features = {name: 0.0 for name in FEATURE_NAMES}

    try:
        # ELA
        ela_results = perform_ela(image_path, TEMP_ELA_DIR, quality=90)
        ela_features = compute_ela_features(ela_results)
        features.update(ela_features)

        # Metadata
        metadata = extract_metadata(image_path)
        meta_features = compute_metadata_features(metadata)
        features.update(meta_features)

        # Noise
        noise = compute_noise_features(image_path)
        features['noise_inconsistency'] = noise.get('noise_inconsistency', 0)

        # Copy-move (computationally expensive, skip for large datasets)
        # copy_move = detect_copy_move(image_path)
        # features['copy_move_score'] = copy_move.get('copy_move_score', 0)

    except Exception as e:
        pass  # Return zeros for failed images

    return features


def load_dataset(data_dir, dataset_type='casia2', max_samples=None):
    """
    Load images from a forensic dataset directory.
    
    Returns:
        X: feature matrix (n_samples, n_features)
        y: labels (0=authentic, 1=forged)
        filenames: list of processed files
    """
    authentic_dirs = []
    forged_dirs = []

    if dataset_type == 'casia2':
        authentic_dirs = [os.path.join(data_dir, 'Au')]
        forged_dirs = [os.path.join(data_dir, 'Tp')]

    elif dataset_type == 'columbia':
        authentic_dirs = [os.path.join(data_dir, 'authentic')]
        forged_dirs = [os.path.join(data_dir, 'spliced')]

    elif dataset_type == 'coverage':
        authentic_dirs = [os.path.join(data_dir, 'image')]
        forged_dirs = [os.path.join(data_dir, 'forged')]

    elif dataset_type == 'custom':
        # Custom dataset structure: data_dir/authentic/ and data_dir/forged/
        authentic_dirs = [os.path.join(data_dir, 'authentic')]
        forged_dirs = [os.path.join(data_dir, 'forged')]

    # Collect image paths
    img_extensions = {'.jpg', '.jpeg', '.png', '.bmp', '.tiff', '.tif'}

    authentic_images = []
    for d in authentic_dirs:
        if os.path.exists(d):
            for f in Path(d).rglob('*'):
                if f.suffix.lower() in img_extensions:
                    authentic_images.append(str(f))

    forged_images = []
    for d in forged_dirs:
        if os.path.exists(d):
            for f in Path(d).rglob('*'):
                if f.suffix.lower() in img_extensions:
                    forged_images.append(str(f))

    print(f"\n Found {len(authentic_images)} authentic images")
    print(f" Found {len(forged_images)} forged images")

    if not authentic_images and not forged_images:
        print(f"\n ERROR: No images found in {data_dir}")
        print(f" Expected directories: {authentic_dirs + forged_dirs}")
        sys.exit(1)

    # Limit samples if requested
    if max_samples:
        half = max_samples // 2
        authentic_images = authentic_images[:half]
        forged_images = forged_images[:half]

    # Balance classes
    min_count = min(len(authentic_images), len(forged_images))
    authentic_images = authentic_images[:min_count]
    forged_images = forged_images[:min_count]
    print(f"\n Using {min_count} authentic + {min_count} forged = {min_count*2} total images")

    all_images = authentic_images + forged_images
    labels = [0] * len(authentic_images) + [1] * len(forged_images)

    # Extract features
    print(f"\n Extracting features from {len(all_images)} images...")
    X = []
    y = []
    filenames = []
    failed = 0

    for img_path, label in tqdm(zip(all_images, labels), total=len(all_images)):
        features = extract_features_from_image(img_path)
        feature_vec = [features.get(name, 0) for name in FEATURE_NAMES]

        # Skip if all features are zero (failed extraction)
        if sum(abs(v) for v in feature_vec) == 0:
            failed += 1
            continue

        X.append(feature_vec)
        y.append(label)
        filenames.append(img_path)

    print(f" Failed extractions: {failed}")
    print(f" Successful: {len(X)}")

    return np.array(X), np.array(y), filenames


# ─── MODEL TRAINING ───────────────────────────────────────────────────────────

def train_model(X, y, model_type='random_forest'):
    """
    Train forgery detection classifier.
    
    Args:
        X: Feature matrix
        y: Labels (0=authentic, 1=forged)
        model_type: 'random_forest', 'gradient_boost', or 'svm'
    
    Returns:
        trained model, scaler, evaluation metrics
    """
    print(f"\n Training {model_type} classifier...")

    # Split data
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    # Scale features
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)

    # Compute class weights for imbalanced data
    class_weights = compute_class_weight('balanced', classes=np.unique(y_train), y=y_train)
    class_weight_dict = {0: class_weights[0], 1: class_weights[1]}

    # Select and train model
    if model_type == 'random_forest':
        model = RandomForestClassifier(
            n_estimators=200,
            max_depth=12,
            min_samples_split=5,
            min_samples_leaf=2,
            class_weight=class_weight_dict,
            random_state=42,
            n_jobs=-1
        )
    elif model_type == 'gradient_boost':
        model = GradientBoostingClassifier(
            n_estimators=200,
            max_depth=5,
            learning_rate=0.05,
            subsample=0.8,
            random_state=42
        )
    elif model_type == 'svm':
        model = SVC(
            kernel='rbf',
            C=10,
            gamma='scale',
            probability=True,
            class_weight=class_weight_dict,
            random_state=42
        )
    else:
        raise ValueError(f"Unknown model type: {model_type}")

    model.fit(X_train_scaled, y_train)

    # Evaluate
    y_pred = model.predict(X_test_scaled)
    y_proba = model.predict_proba(X_test_scaled)[:, 1]

    accuracy = accuracy_score(y_test, y_pred)
    f1 = f1_score(y_test, y_pred)
    auc = roc_auc_score(y_test, y_proba)

    print(f"\n ─── Evaluation Results ───────────────────────────────────")
    print(f" Accuracy:  {accuracy*100:.2f}%")
    print(f" F1 Score:  {f1:.4f}")
    print(f" ROC-AUC:   {auc:.4f}")
    print(f"\n{classification_report(y_test, y_pred, target_names=['Authentic', 'Forged'])}")

    # Cross-validation
    print(" Running 5-fold cross-validation...")
    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    cv_scores = cross_val_score(model, X_train_scaled, y_train, cv=cv, scoring='accuracy', n_jobs=-1)
    print(f" CV Accuracy: {cv_scores.mean()*100:.2f}% (+/- {cv_scores.std()*100:.2f}%)")

    metrics = {
        'accuracy': accuracy,
        'f1_score': f1,
        'roc_auc': auc,
        'cv_mean': cv_scores.mean(),
        'cv_std': cv_scores.std(),
        'y_test': y_test,
        'y_pred': y_pred,
        'y_proba': y_proba,
        'X_test': X_test_scaled
    }

    return model, scaler, metrics


def save_plots(model, metrics, feature_names=FEATURE_NAMES):
    """Save training evaluation plots."""
    fig, axes = plt.subplots(1, 2, figsize=(14, 5))

    # Confusion Matrix
    cm = confusion_matrix(metrics['y_test'], metrics['y_pred'])
    sns.heatmap(cm, annot=True, fmt='d', cmap='Blues',
                xticklabels=['Authentic', 'Forged'],
                yticklabels=['Authentic', 'Forged'],
                ax=axes[0])
    axes[0].set_title('Confusion Matrix', fontsize=14)
    axes[0].set_ylabel('Actual')
    axes[0].set_xlabel('Predicted')

    # Feature Importance
    if hasattr(model, 'feature_importances_'):
        importances = model.feature_importances_
        sorted_idx = np.argsort(importances)[-10:]
        axes[1].barh([feature_names[i] for i in sorted_idx],
                     importances[sorted_idx], color='steelblue')
        axes[1].set_title('Top Feature Importances', fontsize=14)
        axes[1].set_xlabel('Importance')

    plt.tight_layout()
    plot_path = os.path.join(RESULTS_DIR, 'training_plots.png')
    plt.savefig(plot_path, dpi=150, bbox_inches='tight')
    print(f"\n Plots saved to {plot_path}")
    plt.close()


# ─── MAIN ─────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description='Train Forensic Image Forgery Classifier')
    parser.add_argument('--dataset', type=str, default='casia2',
                        choices=['casia2', 'columbia', 'coverage', 'custom'],
                        help='Dataset type (default: casia2)')
    parser.add_argument('--data_dir', type=str, default='datasets/CASIA2',
                        help='Path to dataset directory')
    parser.add_argument('--model', type=str, default='random_forest',
                        choices=['random_forest', 'gradient_boost', 'svm'],
                        help='Model type (default: random_forest)')
    parser.add_argument('--max_samples', type=int, default=None,
                        help='Max images per class (for quick testing)')
    parser.add_argument('--save_csv', action='store_true',
                        help='Save extracted features to CSV for inspection')
    args = parser.parse_args()

    print("=" * 60)
    print("  Forensic Image Analysis — Model Training")
    print("=" * 60)
    print(f"  Dataset:    {args.dataset}")
    print(f"  Data Dir:   {args.data_dir}")
    print(f"  Model:      {args.model}")
    print(f"  Max/class:  {args.max_samples or 'all'}")
    print("=" * 60)

    # Load dataset and extract features
    X, y, filenames = load_dataset(args.data_dir, args.dataset, args.max_samples)

    if args.save_csv:
        df = pd.DataFrame(X, columns=FEATURE_NAMES)
        df['label'] = y
        df['filename'] = filenames
        csv_path = os.path.join(RESULTS_DIR, 'features.csv')
        df.to_csv(csv_path, index=False)
        print(f"\n Features saved to {csv_path}")

    # Train model
    model, scaler, metrics = train_model(X, y, args.model)

    # Save model and scaler
    model_path = os.path.join(MODEL_DIR, 'forgery_classifier.joblib')
    scaler_path = os.path.join(MODEL_DIR, 'scaler.joblib')
    joblib.dump(model, model_path)
    joblib.dump(scaler, scaler_path)
    print(f"\n Model saved to  {model_path}")
    print(f" Scaler saved to {scaler_path}")

    # Save evaluation plots
    save_plots(model, metrics)

    print("\n" + "=" * 60)
    print("  Training complete!")
    print(f"  Final Accuracy: {metrics['accuracy']*100:.2f}%")
    print(f"  ROC-AUC:        {metrics['roc_auc']:.4f}")
    print("=" * 60)
    print("\n Run the Flask app and test your model:")
    print("  python run.py")


if __name__ == '__main__':
    main()
