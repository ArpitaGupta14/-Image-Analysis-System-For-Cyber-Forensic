"""
=============================================================================
DATASET SETUP HELPER
=============================================================================
Run this script to understand and prepare datasets for training.
It can also generate a small synthetic dataset for quick testing.

RECOMMENDED DATASETS (in order of preference):
───────────────────────────────────────────────

1. CASIA v2.0 (BEST — most widely cited)
   ├── 7,492 authentic + 5,123 tampered = 12,615 total images
   ├── Types: copy-move and splicing forgeries
   └── Download:
       Option A: https://github.com/namtpham/casia2groundtruth
       Option B: Search "CASIA 2.0 Image Tampering Dataset" on Kaggle
       Option C: https://casiaimagedb.github.io/ (official)
       
   After download, create this structure:
       datasets/CASIA2/
           Au/   ← all authentic images
           Tp/   ← all tampered images

2. Columbia Uncompressed (EASIEST to download)
   ├── 363 authentic + 363 spliced = 726 images
   ├── Good for quick testing/prototyping
   └── Download: https://www.ee.columbia.edu/ln/dvmm/downloads/authsplcuncmp/
   
   After download, create this structure:
       datasets/Columbia/
           authentic/
           spliced/

3. COVERAGE dataset (copy-move focused)
   ├── 100 authentic + 100 forged pairs
   └── Download: https://github.com/wenbihan/coverage

4. NIST Nimble 2016 (advanced, requires registration)
   └── https://www.nist.gov/itl/iad/mig/nimble-challenge-2017-evaluation

USAGE:
──────
Quick test (generates synthetic data):
    python ml/dataset_setup.py --mode synthetic --samples 200

Prepare CASIA dataset:
    python ml/dataset_setup.py --mode verify --dataset casia2 --data_dir datasets/CASIA2

Train with CASIA:
    python ml/train.py --dataset casia2 --data_dir datasets/CASIA2

Train with quick synthetic data (for testing pipeline):
    python ml/train.py --dataset custom --data_dir datasets/synthetic --max_samples 200
=============================================================================
"""

import os
import sys
import argparse
import shutil
import numpy as np
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def generate_synthetic_dataset(output_dir, n_per_class=100):
    """
    Generate a synthetic dataset for pipeline testing.
    Creates simple authentic (uniform) and forged (non-uniform) JPEG images.
    
    NOTE: This is ONLY for testing the pipeline, not for real training.
    Use CASIA v2.0 for actual model training.
    """
    from PIL import Image, ImageDraw, ImageFilter
    import random

    auth_dir = os.path.join(output_dir, 'authentic')
    forg_dir = os.path.join(output_dir, 'forged')
    os.makedirs(auth_dir, exist_ok=True)
    os.makedirs(forg_dir, exist_ok=True)

    print(f"\n Generating {n_per_class} synthetic authentic images...")
    for i in range(n_per_class):
        # Authentic: natural-looking gradient image
        w, h = random.randint(200, 400), random.randint(200, 400)
        img = Image.new('RGB', (w, h))
        pixels = img.load()
        base_r = random.randint(50, 200)
        base_g = random.randint(50, 200)
        base_b = random.randint(50, 200)
        for x in range(w):
            for y in range(h):
                noise = random.randint(-15, 15)
                pixels[x, y] = (
                    max(0, min(255, base_r + int(x/w*50) + noise)),
                    max(0, min(255, base_g + int(y/h*50) + noise)),
                    max(0, min(255, base_b + noise))
                )
        img = img.filter(ImageFilter.GaussianBlur(radius=0.5))
        img.save(os.path.join(auth_dir, f'auth_{i:04d}.jpg'), 'JPEG', quality=92)

    print(f" Generating {n_per_class} synthetic forged images...")
    for i in range(n_per_class):
        # Forged: image with a pasted region (different compression)
        w, h = random.randint(200, 400), random.randint(200, 400)
        img = Image.new('RGB', (w, h))
        pixels = img.load()
        base_r = random.randint(50, 200)
        base_g = random.randint(50, 200)
        base_b = random.randint(50, 200)
        for x in range(w):
            for y in range(h):
                noise = random.randint(-10, 10)
                pixels[x, y] = (max(0, min(255, base_r + noise)),
                                 max(0, min(255, base_g + noise)),
                                 max(0, min(255, base_b + noise)))

        # Paste a region with different characteristics (simulating edit)
        region_w = w // 3
        region_h = h // 3
        region = Image.new('RGB', (region_w, region_h))
        draw = ImageDraw.Draw(region)
        draw.rectangle([0, 0, region_w, region_h],
                       fill=(random.randint(100, 255), random.randint(100, 255), random.randint(100, 255)))
        paste_x = random.randint(0, w - region_w)
        paste_y = random.randint(0, h - region_h)
        img.paste(region, (paste_x, paste_y))

        # Save at a different quality to create ELA artifact
        import io
        buffer = io.BytesIO()
        img.save(buffer, 'JPEG', quality=75)
        buffer.seek(0)
        img2 = Image.open(buffer)
        img2.save(os.path.join(forg_dir, f'forg_{i:04d}.jpg'), 'JPEG', quality=92)

    print(f"\n Synthetic dataset created at: {output_dir}")
    print(f"   Authentic: {n_per_class} images")
    print(f"   Forged:    {n_per_class} images")
    print(f"\n Train with:")
    print(f"   python ml/train.py --dataset custom --data_dir {output_dir}")
    print(f"\n NOTE: Use CASIA v2.0 for real training — synthetic data only tests the pipeline.")


def verify_dataset(data_dir, dataset_type):
    """Verify dataset structure and report statistics."""
    print(f"\n Verifying {dataset_type} dataset at: {data_dir}")

    if not os.path.exists(data_dir):
        print(f" ERROR: Directory not found: {data_dir}")
        return False

    img_extensions = {'.jpg', '.jpeg', '.png', '.bmp', '.tiff', '.tif'}

    if dataset_type == 'casia2':
        dirs = {'Authentic': os.path.join(data_dir, 'Au'),
                'Tampered':  os.path.join(data_dir, 'Tp')}
    elif dataset_type == 'columbia':
        dirs = {'Authentic': os.path.join(data_dir, 'authentic'),
                'Spliced':   os.path.join(data_dir, 'spliced')}
    elif dataset_type == 'coverage':
        dirs = {'Original': os.path.join(data_dir, 'image'),
                'Forged':   os.path.join(data_dir, 'forged')}
    else:
        dirs = {'Authentic': os.path.join(data_dir, 'authentic'),
                'Forged':    os.path.join(data_dir, 'forged')}

    all_good = True
    for name, path in dirs.items():
        if os.path.exists(path):
            count = sum(1 for f in Path(path).rglob('*') if f.suffix.lower() in img_extensions)
            print(f"   ✓ {name}: {count} images found at {path}")
        else:
            print(f"   ✗ {name}: Directory NOT FOUND — {path}")
            all_good = False

    return all_good


def main():
    parser = argparse.ArgumentParser(description='Dataset Setup Helper')
    parser.add_argument('--mode', choices=['synthetic', 'verify', 'info'],
                        default='info', help='Mode to run')
    parser.add_argument('--dataset', default='casia2',
                        choices=['casia2', 'columbia', 'coverage', 'custom'])
    parser.add_argument('--data_dir', default='datasets/synthetic')
    parser.add_argument('--samples', type=int, default=100,
                        help='Images per class for synthetic mode')
    args = parser.parse_args()

    if args.mode == 'info':
        print(__doc__)

    elif args.mode == 'synthetic':
        generate_synthetic_dataset(args.data_dir, args.samples)

    elif args.mode == 'verify':
        ok = verify_dataset(args.data_dir, args.dataset)
        if ok:
            print(f"\n Dataset verified! Ready to train:")
            print(f"   python ml/train.py --dataset {args.dataset} --data_dir {args.data_dir}")
        else:
            print(f"\n Dataset verification failed. Check paths above.")


if __name__ == '__main__':
    main()
