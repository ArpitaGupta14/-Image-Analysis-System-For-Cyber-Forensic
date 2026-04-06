"""
File Handler Utilities - Image saving, hashing, validation
"""
import os
import hashlib
import uuid
from PIL import Image
from werkzeug.utils import secure_filename


def save_uploaded_image(file_obj, upload_folder):
    """
    Save uploaded image with a unique filename.
    Returns (filename, full_path)
    """
    ext = file_obj.filename.rsplit('.', 1)[1].lower()
    unique_name = f"{uuid.uuid4().hex}.{ext}"
    filepath = os.path.join(upload_folder, unique_name)
    file_obj.save(filepath)
    return unique_name, filepath


def compute_hashes(filepath):
    """
    Compute MD5, SHA-1, and SHA-256 hashes of a file.
    Returns dict with hash values.
    """
    md5 = hashlib.md5()
    sha1 = hashlib.sha1()
    sha256 = hashlib.sha256()

    with open(filepath, 'rb') as f:
        while chunk := f.read(8192):
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)

    return {
        'md5': md5.hexdigest(),
        'sha1': sha1.hexdigest(),
        'sha256': sha256.hexdigest()
    }


def get_image_info(filepath):
    """
    Get basic image information using Pillow.
    Returns dict with width, height, format, mode.
    """
    try:
        with Image.open(filepath) as img:
            return {
                'width': img.width,
                'height': img.height,
                'format': img.format or 'UNKNOWN',
                'mode': img.mode,
                'size_bytes': os.path.getsize(filepath)
            }
    except Exception as e:
        return {
            'width': 0, 'height': 0,
            'format': 'UNKNOWN', 'mode': 'UNKNOWN',
            'size_bytes': os.path.getsize(filepath),
            'error': str(e)
        }


def verify_hash(filepath, expected_hash, hash_type='sha256'):
    """
    Verify file integrity by comparing hashes.
    Returns True if hash matches.
    """
    hashes = compute_hashes(filepath)
    return hashes.get(hash_type, '') == expected_hash


def format_file_size(size_bytes):
    """Format file size in human-readable format."""
    if size_bytes < 1024:
        return f"{size_bytes} B"
    elif size_bytes < 1024 ** 2:
        return f"{size_bytes / 1024:.1f} KB"
    elif size_bytes < 1024 ** 3:
        return f"{size_bytes / (1024**2):.1f} MB"
    else:
        return f"{size_bytes / (1024**3):.1f} GB"
