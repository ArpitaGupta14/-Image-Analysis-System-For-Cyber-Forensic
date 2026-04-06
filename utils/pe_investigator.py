"""
PhotoExaminer Investigative Analyzer
======================================
Takes raw PE tab data (JPEG, JFIF, File) and produces
forensic investigative insights — what each field means
for an investigation.
"""

def analyze_pe_data(tab_jpeg, tab_jfif, tab_file):
    """
    Analyze PhotoExaminer data and return investigative findings.
    Returns a list of findings, each with:
        - category: 'critical' | 'warning' | 'info' | 'clean'
        - title: short finding title
        - detail: what this means for investigation
        - field: the PE field that triggered this
        - value: the value found
    """
    findings = []
    summary = {
        'risk_level': 'Low',
        'risk_score': 0,
        'total_findings': 0,
        'critical_count': 0,
        'warning_count': 0,
        'info_count': 0,
    }

    def add(category, title, detail, field, value):
        findings.append({
            'category': category,
            'title': title,
            'detail': detail,
            'field': field,
            'value': str(value),
        })
        if category == 'critical':
            summary['risk_score'] += 30
            summary['critical_count'] += 1
        elif category == 'warning':
            summary['risk_score'] += 15
            summary['warning_count'] += 1
        else:
            summary['info_count'] += 1

    # ══════════════════════════════════════════════════════════════════
    # JPEG TAB ANALYSIS
    # ══════════════════════════════════════════════════════════════════

    compression = tab_jpeg.get('Compression Type', '')
    if compression:
        if 'Progressive' in compression:
            add('warning',
                'Progressive JPEG encoding detected',
                'Progressive JPEGs are typically created by image editing software (Photoshop, GIMP, online editors). '
                'Authentic camera photos are almost always Baseline/Sequential. '
                'This suggests the image may have been re-encoded or processed after capture.',
                'Compression Type', compression)
        elif 'Baseline' in compression or 'Sequential' in compression:
            add('info',
                'Baseline JPEG — consistent with camera capture',
                'Baseline Sequential encoding is standard output from digital cameras and smartphones. '
                'This is consistent with an original unedited photograph.',
                'Compression Type', compression)
        elif 'Lossless' in compression:
            add('info',
                'Lossless JPEG — rare encoding',
                'Lossless JPEG is uncommon and typically used by medical or scientific imaging software, '
                'not consumer cameras. Worth investigating the source.',
                'Compression Type', compression)

    precision = tab_jpeg.get('Data Precision', '')
    if precision:
        bits = ''.join(filter(str.isdigit, precision))
        if bits == '8':
            add('info',
                '8-bit color depth — standard',
                'Standard 8-bit per channel color depth used by all consumer cameras and smartphones. '
                'Normal finding.',
                'Data Precision', precision)
        elif bits in ('12', '14', '16'):
            add('warning',
                f'Non-standard {bits}-bit color depth',
                f'{bits}-bit images are produced by RAW converters or professional editing tools, '
                'not standard JPEG cameras. This image has likely been processed from a RAW file.',
                'Data Precision', precision)

    height = tab_jpeg.get('Image Height', '')
    width  = tab_jpeg.get('Image Width', '')
    if height and width:
        h = int(''.join(filter(str.isdigit, height)) or 0)
        w = int(''.join(filter(str.isdigit, width)) or 0)
        mp = round((h * w) / 1_000_000, 2)

        if h > 0 and w > 0:
            if mp < 0.1:
                add('warning',
                    f'Very small image — {w}×{h} px ({mp} MP)',
                    'This image is extremely small. Original camera photos are typically 2MP+. '
                    'Small images are often thumbnails, screenshots, or heavily cropped/resized images. '
                    'Investigate whether this is the original file.',
                    'Image Dimensions', f'{w}×{h} pixels')
            elif mp < 1:
                add('warning',
                    f'Low resolution image — {w}×{h} px ({mp} MP)',
                    'Resolution is below 1 megapixel. This is significantly lower than any modern camera. '
                    'The image may be a copy, screenshot, or downloaded from the internet.',
                    'Image Dimensions', f'{w}×{h} pixels')
            elif mp < 4:
                add('info',
                    f'Moderate resolution — {w}×{h} px ({mp} MP)',
                    f'Resolution of {mp} MP is typical for older smartphones (2010-2015) or WhatsApp-compressed images. '
                    'WhatsApp and messaging apps automatically compress photos.',
                    'Image Dimensions', f'{w}×{h} pixels')
            else:
                add('info',
                    f'High resolution image — {w}×{h} px ({mp} MP)',
                    f'{mp} MP is consistent with a modern smartphone or digital camera capture. '
                    'No concerns regarding resolution.',
                    'Image Dimensions', f'{w}×{h} pixels')

            # Aspect ratio check
            if h > 0 and w > 0:
                ratio = w / h
                if abs(ratio - (16/9)) < 0.05:
                    add('info', 'Aspect ratio: 16:9 — screenshot likely',
                        '16:9 is a screen aspect ratio, not a camera sensor ratio. '
                        'This may be a screenshot rather than a photograph.',
                        'Aspect Ratio', f'{w}:{h}')
                elif abs(ratio - (4/3)) < 0.05:
                    add('info', 'Aspect ratio: 4:3 — camera standard',
                        '4:3 is the standard camera sensor ratio used in most smartphones and digital cameras.',
                        'Aspect Ratio', f'{w}:{h}')
                elif abs(ratio - 1.0) < 0.05:
                    add('info', 'Square image — social media crop',
                        'Square (1:1) images are typical of Instagram or social media uploads '
                        'where images are cropped for display.',
                        'Aspect Ratio', f'{w}:{h}')

    components = tab_jpeg.get('Number of Components', '')
    if components:
        n = int(''.join(filter(str.isdigit, components)) or 0)
        if n == 1:
            add('info', 'Grayscale image (1 component)',
                'Single-channel grayscale. Color information is absent. '
                'Could indicate conversion from color to grayscale — verify if original was color.',
                'Number of Components', components)
        elif n == 3:
            add('info', 'Standard color image (YCbCr, 3 components)',
                'Standard color JPEG with Y (luminance), Cb and Cr (chrominance) channels. '
                'Normal for all color photographs.',
                'Number of Components', components)
        elif n == 4:
            add('warning', 'CMYK image (4 components)',
                'CMYK color space is used in print production software (Adobe InDesign, Illustrator). '
                'Consumer cameras never produce CMYK JPEGs. This image was processed in print software.',
                'Number of Components', components)

    # Sampling factors — detect chroma subsampling manipulation
    comp1 = tab_jpeg.get('Component 1', '')
    comp2 = tab_jpeg.get('Component 2', '')
    if comp1 and comp2:
        if '2 horiz/2 vert' in comp1 and '1 horiz/1 vert' in comp2:
            add('info',
                'Chroma subsampling: 4:2:0 — standard WhatsApp/mobile',
                '4:2:0 subsampling is used by smartphones and WhatsApp compression. '
                'Consistent with a mobile phone photograph.',
                'Sampling Factors', '4:2:0')
        elif '2 horiz/1 vert' in comp1:
            add('info',
                'Chroma subsampling: 4:2:2 — higher quality encoding',
                '4:2:2 subsampling retains more color detail than 4:2:0. '
                'Typical of DSLRs or high-quality JPEG settings.',
                'Sampling Factors', '4:2:2')
        elif '1 horiz/1 vert' in comp1:
            add('warning',
                'Chroma subsampling: 4:4:4 — no subsampling',
                '4:4:4 means no chroma subsampling — full color at every pixel. '
                'This is common in images re-exported from editing software like Photoshop '
                'at maximum quality settings. Rarely produced directly by cameras.',
                'Sampling Factors', '4:4:4')

    # ══════════════════════════════════════════════════════════════════
    # JFIF TAB ANALYSIS
    # ══════════════════════════════════════════════════════════════════

    version = tab_jfif.get('Version', '')
    if version:
        if version.strip() == '1.1':
            add('info',
                'JFIF version 1.1 — standard',
                'JFIF 1.1 is the most common version used by smartphones and digital cameras. '
                'Normal finding.',
                'JFIF Version', version)
        elif version.strip() == '1.2':
            add('info',
                'JFIF version 1.2 — newer standard',
                'JFIF 1.2 adds thumbnail support. Used by some newer cameras and software.',
                'JFIF Version', version)
        elif version.strip() == '1.0':
            add('warning',
                'JFIF version 1.0 — very old format',
                'JFIF 1.0 is an early version rarely used by modern devices. '
                'May indicate an old image or one processed by older software.',
                'JFIF Version', version)

    res_units = tab_jfif.get('Resolution Units', '')
    x_res = tab_jfif.get('X Resolution', '')
    y_res = tab_jfif.get('Y Resolution', '')

    if res_units:
        if res_units.strip().lower() == 'none' or res_units.strip() == '0':
            if x_res and '1' in x_res and y_res and '1' in y_res:
                add('warning',
                    'No DPI metadata — WhatsApp/social media compression signature',
                    'Resolution set to "none" with 1x1 dot values is the exact signature of '
                    'WhatsApp and other messaging apps when they recompress images. '
                    'This means the image was NOT sent as original — it was compressed by the app. '
                    'The original image and its metadata may have been altered.',
                    'Resolution Units', f'{res_units} ({x_res} × {y_res})')
            else:
                add('warning',
                    'No resolution metadata',
                    'Missing DPI information. Original camera photos always embed resolution. '
                    'This suggests the image was processed or stripped of metadata.',
                    'Resolution Units', res_units)
        elif 'inch' in res_units.lower() or res_units.strip() == '1':
            x_val = int(''.join(filter(str.isdigit, x_res)) or 0)
            if x_val == 72:
                add('info',
                    '72 DPI — screen/web resolution',
                    '72 DPI is screen resolution, used for web and social media images. '
                    'Not a print-quality image.',
                    'X Resolution', x_res)
            elif x_val == 96:
                add('info',
                    '96 DPI — Windows screen resolution',
                    '96 DPI is the default Windows display resolution. '
                    'May be a screenshot or screen capture.',
                    'X Resolution', x_res)
            elif x_val in (300, 600):
                add('info',
                    f'{x_val} DPI — print resolution',
                    f'{x_val} DPI is standard print resolution. '
                    'This image may have been prepared for print production.',
                    'X Resolution', x_res)

    thumb_w = tab_jfif.get('Thumbnail Width Pixels', '')
    thumb_h = tab_jfif.get('Thumbnail Height Pixels', '')
    if thumb_w and thumb_h:
        tw = int(''.join(filter(str.isdigit, thumb_w)) or 0)
        th = int(''.join(filter(str.isdigit, thumb_h)) or 0)
        if tw == 0 and th == 0:
            add('info',
                'No embedded thumbnail',
                'No JFIF thumbnail is embedded. WhatsApp-compressed images typically have no thumbnail. '
                'Original camera images sometimes include a small thumbnail for quick preview.',
                'Thumbnail', '0×0 (none)')
        elif tw > 0 and th > 0:
            add('warning',
                f'Embedded thumbnail present ({tw}×{th} px)',
                f'A {tw}×{th} thumbnail is embedded. In forensics, the thumbnail may show '
                'a DIFFERENT image than the main content — this is a known manipulation technique. '
                'Compare the thumbnail to the full image carefully.',
                'Thumbnail', f'{tw}×{th} pixels')

    # ══════════════════════════════════════════════════════════════════
    # FILE TAB ANALYSIS
    # ══════════════════════════════════════════════════════════════════

    filename = tab_file.get('File Name', '')
    if filename:
        if 'WhatsApp Image' in filename or 'whatsapp' in filename.lower():
            add('warning',
                'WhatsApp-received image',
                'The filename pattern "WhatsApp Image YYYY-MM-DD" confirms this image was '
                'received via WhatsApp. WhatsApp automatically compresses all images, '
                'strips most EXIF metadata (GPS, camera model, original timestamp), '
                'and re-encodes the JPEG. The file date reflects when it was RECEIVED, '
                'not when the photo was originally taken.',
                'File Name', filename)
        elif 'IMG_' in filename or 'DSC_' in filename or 'DCIM' in filename:
            add('info',
                'Camera-generated filename pattern',
                'IMG_XXXX and DSC_XXXX are standard camera/smartphone naming patterns. '
                'This suggests the image may be closer to the original capture.',
                'File Name', filename)
        elif 'screenshot' in filename.lower() or 'Screen Shot' in filename:
            add('critical',
                'Screenshot filename detected',
                'The filename indicates this is a screenshot, not a photograph. '
                'Screenshots can capture anything displayed on screen and have no '
                'photographic authentication value.',
                'File Name', filename)
        elif filename.lower().endswith(('.png',)):
            add('warning',
                'PNG file — not a camera JPEG',
                'PNG format is not produced by cameras. This may be a screenshot, '
                'graphic, or converted image.',
                'File Name', filename)

    file_size = tab_file.get('File Size', '')
    if file_size:
        size_match = __import__('re').search(r'(\d+)', file_size)
        if size_match:
            size_bytes = int(size_match.group(1))
            if size_bytes < 50_000:
                add('warning',
                    f'Very small file size — {size_bytes:,} bytes',
                    f'At {size_bytes:,} bytes this is an extremely small image file. '
                    'Heavily compressed images lose detail and are harder to authenticate. '
                    'Request the original uncompressed file if possible.',
                    'File Size', file_size)
            elif size_bytes < 500_000:
                add('warning',
                    f'Small file — {size_bytes:,} bytes (likely compressed)',
                    f'{size_bytes:,} bytes suggests significant compression has been applied. '
                    'WhatsApp and social media typically compress images to under 200KB.',
                    'File Size', file_size)
            elif size_bytes > 5_000_000:
                add('info',
                    f'Large file — {size_bytes:,} bytes (minimal compression)',
                    f'At {round(size_bytes/1_000_000,1)} MB this is a large, high-quality image '
                    'with minimal compression applied. Consistent with original camera output.',
                    'File Size', file_size)
            else:
                add('info',
                    f'Normal file size — {size_bytes:,} bytes',
                    f'{round(size_bytes/1024,1)} KB is a typical file size for a compressed JPEG.',
                    'File Size', file_size)

    modified_date = tab_file.get('File Modified Date', '')
    if modified_date:
        add('info',
            'File modification timestamp',
            'File Modified Date reflects when the file was last written to disk — '
            'this is the timestamp of when it was SAVED or RECEIVED, NOT when the photo was taken. '
            'On WhatsApp images, this is the receive time. '
            'This timestamp can be easily changed by anyone and has limited forensic value alone.',
            'File Modified Date', modified_date)

    # ══════════════════════════════════════════════════════════════════
    # OVERALL RISK SCORING
    # ══════════════════════════════════════════════════════════════════
    score = summary['risk_score']
    if score >= 60:
        summary['risk_level'] = 'High'
    elif score >= 30:
        summary['risk_level'] = 'Medium'
    else:
        summary['risk_level'] = 'Low'

    summary['total_findings'] = len(findings)
    return findings, summary
