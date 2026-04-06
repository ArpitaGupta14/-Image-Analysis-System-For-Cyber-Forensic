"""
EXIF Metadata Extraction Module
Extracts and analyzes image metadata for forensic anomalies.
"""
import os
from PIL import Image
import piexif
from datetime import datetime


# Known editing software signatures
EDITING_SOFTWARE = [
    'photoshop', 'gimp', 'lightroom', 'affinity', 'paint.net',
    'paintshop', 'pixlr', 'canva', 'snapseed', 'vsco',
    'facetune', 'meitu', 'beautycam', 'adobe', 'corel',
    'capture one', 'darktable', 'rawtherapee'
]

# Known camera manufacturers
CAMERA_BRANDS = [
    'canon', 'nikon', 'sony', 'fujifilm', 'olympus', 'panasonic',
    'leica', 'hasselblad', 'pentax', 'samsung', 'apple', 'google',
    'huawei', 'xiaomi', 'oneplus', 'motorola', 'lg'
]


def extract_metadata(image_path):
    """
    Extract comprehensive EXIF metadata from image.
    Returns dict with all metadata fields and forensic flags.
    """
    results = {
        'exif_present': False,
        'gps_present': False,
        'thumbnail_present': False,
        'thumbnail_mismatch': False,
        'editing_software_detected': False,
        'editing_software_name': None,
        'camera_make': None,
        'camera_model': None,
        'datetime_original': None,
        'datetime_modified': None,
        'datetime_inconsistency': False,
        'gps_latitude': None,
        'gps_longitude': None,
        'image_software': None,
        'flash_used': None,
        'focal_length': None,
        'iso': None,
        'exposure_time': None,
        'f_number': None,
        'orientation': None,
        'color_space': None,
        'pixel_x_dimension': None,
        'pixel_y_dimension': None,
        'metadata_completeness_score': 0,
        'anomalies': []
    }

    try:
        img = Image.open(image_path)
        exif_data = img._getexif()

        if not exif_data:
            results['anomalies'].append('No EXIF data found — may indicate stripped or generated image')
            return results

        results['exif_present'] = True

        # Tag ID to name mapping
        tag_map = {
            271: 'Make', 272: 'Model', 306: 'DateTime',
            36867: 'DateTimeOriginal', 36868: 'DateTimeDigitized',
            305: 'Software', 37386: 'FocalLength', 34855: 'ISOSpeedRatings',
            33434: 'ExposureTime', 33437: 'FNumber', 274: 'Orientation',
            40961: 'ColorSpace', 40962: 'PixelXDimension', 40963: 'PixelYDimension',
            37383: 'MeteringMode', 41493: 'Flash', 37500: 'MakerNote'
        }

        raw_tags = {}
        for tag_id, value in exif_data.items():
            tag_name = tag_map.get(tag_id, str(tag_id))
            raw_tags[tag_name] = str(value)[:200] if value else None

        # Extract key fields
        results['camera_make'] = raw_tags.get('Make', '').strip() if raw_tags.get('Make') else None
        results['camera_model'] = raw_tags.get('Model', '').strip() if raw_tags.get('Model') else None
        results['image_software'] = raw_tags.get('Software', '').strip() if raw_tags.get('Software') else None
        results['datetime_original'] = raw_tags.get('DateTimeOriginal')
        results['datetime_modified'] = raw_tags.get('DateTime')
        results['orientation'] = raw_tags.get('Orientation')
        results['color_space'] = raw_tags.get('ColorSpace')
        results['pixel_x_dimension'] = raw_tags.get('PixelXDimension')
        results['pixel_y_dimension'] = raw_tags.get('PixelYDimension')
        results['flash_used'] = raw_tags.get('Flash')
        results['focal_length'] = raw_tags.get('FocalLength')

        # ISO
        iso_val = raw_tags.get('ISOSpeedRatings')
        results['iso'] = str(iso_val) if iso_val else None

        # Exposure time
        exp = raw_tags.get('ExposureTime')
        results['exposure_time'] = str(exp) if exp else None

        # F-number
        fn = raw_tags.get('FNumber')
        results['f_number'] = str(fn) if fn else None

        # Check for editing software
        software_str = (results['image_software'] or '').lower()
        for sw in EDITING_SOFTWARE:
            if sw in software_str:
                results['editing_software_detected'] = True
                results['editing_software_name'] = results['image_software']
                results['anomalies'].append(f'Editing software detected: {results["image_software"]}')
                break

        # Check datetime inconsistency
        if results['datetime_original'] and results['datetime_modified']:
            try:
                fmt = '%Y:%m:%d %H:%M:%S'
                dt_orig = datetime.strptime(results['datetime_original'], fmt)
                dt_mod = datetime.strptime(results['datetime_modified'], fmt)
                if dt_mod < dt_orig:
                    results['datetime_inconsistency'] = True
                    results['anomalies'].append('Modification timestamp is earlier than original capture time')
            except Exception:
                pass

        # GPS extraction
        gps_info = exif_data.get(34853)
        if gps_info:
            results['gps_present'] = True
            try:
                lat = _convert_gps(gps_info.get(2), gps_info.get(1, 'N'))
                lon = _convert_gps(gps_info.get(4), gps_info.get(3, 'E'))
                if lat is not None and lon is not None:
                    results['gps_latitude'] = round(lat, 6)
                    results['gps_longitude'] = round(lon, 6)
            except Exception:
                pass

        # Thumbnail check
        try:
            piexif_data = piexif.load(image_path)
            if piexif_data.get('thumbnail'):
                results['thumbnail_present'] = True
                # Compare thumbnail dimensions to actual image
                import io
                thumb = Image.open(io.BytesIO(piexif_data['thumbnail']))
                thumb_aspect = thumb.width / max(thumb.height, 1)
                actual_aspect = img.width / max(img.height, 1)
                if abs(thumb_aspect - actual_aspect) > 0.1:
                    results['thumbnail_mismatch'] = True
                    results['anomalies'].append('Thumbnail aspect ratio does not match image — possible edit')
        except Exception:
            pass

        # Calculate metadata completeness score (0-100)
        important_fields = ['camera_make', 'camera_model', 'datetime_original',
                           'image_software', 'focal_length', 'iso', 'exposure_time']
        filled = sum(1 for f in important_fields if results.get(f))
        results['metadata_completeness_score'] = round(filled / len(important_fields) * 100, 1)

        if results['metadata_completeness_score'] < 30:
            results['anomalies'].append('Very low metadata completeness — metadata may have been stripped')

        results['raw_tags'] = raw_tags

    except Exception as e:
        results['anomalies'].append(f'Metadata extraction error: {str(e)}')

    return results


def _convert_gps(coord, direction):
    """Convert EXIF GPS tuple to decimal degrees."""
    if not coord:
        return None
    try:
        d = coord[0][0] / coord[0][1]
        m = coord[1][0] / coord[1][1]
        s = coord[2][0] / coord[2][1]
        decimal = d + m/60 + s/3600
        if direction in ['S', 'W']:
            decimal = -decimal
        return decimal
    except Exception:
        return None


def compute_metadata_features(metadata):
    """
    Convert metadata results to ML features.
    Returns dict of numeric features.
    """
    return {
        'exif_present': int(metadata.get('exif_present', 0)),
        'editing_software': int(metadata.get('editing_software_detected', 0)),
        'thumbnail_mismatch': int(metadata.get('thumbnail_mismatch', 0)),
        'datetime_inconsistency': int(metadata.get('datetime_inconsistency', 0)),
        'metadata_completeness': metadata.get('metadata_completeness_score', 0) / 100.0,
        'gps_present': int(metadata.get('gps_present', 0)),
        'anomaly_count': len(metadata.get('anomalies', []))
    }
