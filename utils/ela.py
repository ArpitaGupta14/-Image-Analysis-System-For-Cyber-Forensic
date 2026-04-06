"""
Error Level Analysis (ELA) Module
ELA detects image tampering by re-saving at a known quality level
and computing the difference between original and re-saved versions.
Tampered areas show higher error levels.
"""
import os
import numpy as np
from PIL import Image, ImageChops, ImageEnhance
import cv2


def perform_ela(image_path, output_dir, quality=90, scale=10):
    """
    Perform Error Level Analysis on an image.
    
    Args:
        image_path: Path to the original image
        output_dir: Directory to save ELA output image
        quality: JPEG quality to re-save at (default 90)
        scale: Amplification factor for visualization (default 10)
    
    Returns:
        dict with ELA metrics and output image path
    """
    os.makedirs(output_dir, exist_ok=True)

    try:
        original = Image.open(image_path).convert('RGB')
    except Exception as e:
        return {'error': str(e), 'mean_ela': 0, 'max_ela': 0, 'ela_image_path': None}

    # Save at reduced quality and reload
    temp_path = os.path.join(output_dir, '_temp_ela.jpg')
    original.save(temp_path, 'JPEG', quality=quality)
    resaved = Image.open(temp_path)

    # Compute pixel difference
    diff = ImageChops.difference(original, resaved)

    # Scale up differences for visibility
    diff_array = np.array(diff, dtype=np.float32)
    ela_array = diff_array * scale
    ela_array = np.clip(ela_array, 0, 255).astype(np.uint8)

    # Convert to PIL and enhance for better visualization
    ela_image = Image.fromarray(ela_array)
    enhancer = ImageEnhance.Contrast(ela_image)
    ela_enhanced = enhancer.enhance(2.0)

    # Save ELA output
    base_name = os.path.splitext(os.path.basename(image_path))[0]
    ela_output_path = os.path.join(output_dir, f"ela_{base_name}.jpg")
    ela_enhanced.save(ela_output_path, 'JPEG', quality=95)

    # Calculate ELA metrics
    gray_ela = np.mean(diff_array, axis=2)
    mean_ela = float(np.mean(gray_ela))
    max_ela = float(np.max(gray_ela))
    std_ela = float(np.std(gray_ela))

    # Detect high-ELA regions (potential tampering hotspots)
    threshold = mean_ela + 2 * std_ela
    high_ela_mask = gray_ela > threshold
    high_ela_percentage = float(np.sum(high_ela_mask) / gray_ela.size * 100)

    # Analyze ELA distribution by region (divide into 3x3 grid)
    h, w = gray_ela.shape
    region_scores = []
    for i in range(3):
        for j in range(3):
            region = gray_ela[i*h//3:(i+1)*h//3, j*w//3:(j+1)*w//3]
            region_scores.append(float(np.mean(region)))

    region_variance = float(np.var(region_scores))

    # Clean up temp file
    if os.path.exists(temp_path):
        os.remove(temp_path)

    return {
        'mean_ela': round(mean_ela, 4),
        'max_ela': round(max_ela, 4),
        'std_ela': round(std_ela, 4),
        'high_ela_percentage': round(high_ela_percentage, 4),
        'region_variance': round(region_variance, 4),
        'region_scores': [round(s, 4) for s in region_scores],
        'quality_used': quality,
        'scale_used': scale,
        'ela_image_path': ela_output_path
    }


def compute_ela_features(ela_results):
    """
    Convert ELA results into ML feature vector.
    Returns a dict of numeric features.
    """
    return {
        'ela_mean': ela_results.get('mean_ela', 0),
        'ela_max': ela_results.get('max_ela', 0),
        'ela_std': ela_results.get('std_ela', 0),
        'ela_high_pct': ela_results.get('high_ela_percentage', 0),
        'ela_region_variance': ela_results.get('region_variance', 0),
    }


def compute_noise_features(image_path):
    """
    Analyze noise inconsistencies in the image.
    Tampered regions often have different noise patterns.
    """
    try:
        img = cv2.imread(image_path)
        if img is None:
            return {'noise_mean': 0, 'noise_std': 0, 'noise_inconsistency': 0}

        gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)

        # Estimate noise using Laplacian
        laplacian = cv2.Laplacian(gray, cv2.CV_64F)
        noise_map = np.abs(laplacian)

        h, w = noise_map.shape
        region_noises = []
        for i in range(4):
            for j in range(4):
                region = noise_map[i*h//4:(i+1)*h//4, j*w//4:(j+1)*w//4]
                region_noises.append(np.mean(region))

        return {
            'noise_mean': float(np.mean(noise_map)),
            'noise_std': float(np.std(noise_map)),
            'noise_inconsistency': float(np.std(region_noises))
        }
    except Exception:
        return {'noise_mean': 0, 'noise_std': 0, 'noise_inconsistency': 0}


def detect_copy_move(image_path):
    """
    Basic copy-move forgery detection using feature matching.
    Copy-move: part of the image is copy-pasted within the same image.
    """
    try:
        img = cv2.imread(image_path)
        if img is None:
            return {'copy_move_score': 0, 'suspicious_matches': 0}

        gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)

        # Use ORB feature detector
        orb = cv2.ORB_create(nfeatures=500)
        keypoints, descriptors = orb.detectAndCompute(gray, None)

        if descriptors is None or len(descriptors) < 10:
            return {'copy_move_score': 0, 'suspicious_matches': 0}

        # Match features within the same image
        bf = cv2.BFMatcher(cv2.NORM_HAMMING, crossCheck=True)
        matches = bf.match(descriptors, descriptors)

        # Count matches that are spatially different (suspicious)
        suspicious = 0
        for m in matches:
            if m.queryIdx != m.trainIdx:
                pt1 = keypoints[m.queryIdx].pt
                pt2 = keypoints[m.trainIdx].pt
                dist = ((pt1[0]-pt2[0])**2 + (pt1[1]-pt2[1])**2) ** 0.5
                if dist > 20:  # Points far apart but similar
                    suspicious += 1

        copy_move_score = min(suspicious / max(len(matches), 1), 1.0)

        return {
            'copy_move_score': round(float(copy_move_score), 4),
            'suspicious_matches': suspicious
        }
    except Exception:
        return {'copy_move_score': 0, 'suspicious_matches': 0}
