"""
Main Flask Routes — All 4 Features
"""
import os
import uuid
import json
import numpy as np
from flask import Blueprint, render_template, request, redirect, url_for, flash, send_file, current_app
from werkzeug.utils import secure_filename
from app import db
from app.models import ForensicCase, ForensicImage
from utils.file_handler import save_uploaded_image, compute_hashes, get_image_info
from utils.ela import perform_ela, compute_ela_features, compute_noise_features, detect_copy_move
from utils.metadata_extractor import extract_metadata, compute_metadata_features
from utils.analyzer import ForensicAnalyzer
from utils.pe_report_reader import read_latest_report, parse_pe_report_html
from utils.pe_investigator import analyze_pe_data
from reports.report_generator import generate_pdf_report
from datetime import datetime

main = Blueprint('main', __name__)


def allowed_file(filename):
    allowed = current_app.config['ALLOWED_EXTENSIONS']
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in allowed


def generate_case_id():
    timestamp = datetime.now().strftime('%Y%m%d')
    unique = str(uuid.uuid4())[:6].upper()
    return f"CASE-{timestamp}-{unique}"


def _run_full_analysis(filepath, img_record):
    analyzer = ForensicAnalyzer(current_app.config)
    results = analyzer.analyze(filepath, img_record.id)
    img_record.image_metadata    = results.get('image_metadata', {})
    img_record.ela_results       = results.get('ela', {})
    img_record.ela_image_path    = results.get('ela_image_path', '')
    img_record.forgery_score     = results.get('forgery_score', 0.0)
    img_record.verdict           = results.get('verdict', 'UNKNOWN')
    img_record.confidence        = results.get('confidence', 0.0)
    img_record.feature_importance= results.get('feature_importance', {})
    pe = results.get('photoexaminer_results', {})
    img_record.photoexaminer_output = results.get('photoexaminer_output', '')
    img_record.pe_tab_file  = pe.get('tab_file', {})
    img_record.pe_tab_jpeg  = pe.get('tab_jpeg', {})
    img_record.pe_tab_jfif  = pe.get('tab_jfif', {})
    img_record.pe_silent_ran = pe.get('pe_silent_ran', False)
    img_record.pe_gui_opened = pe.get('pe_gui_opened', False)
    img_record.analysis_complete = True
    return results


def _build_our_dict(img_record):
    meta = img_record.image_metadata or {}
    ela  = img_record.ela_results or {}
    return {
        'File Name':         img_record.original_filename,
        'File Size':         f"{img_record.file_size} bytes" if img_record.file_size else '—',
        'Dimensions':        f"{img_record.image_width}x{img_record.image_height}",
        'Format':            img_record.file_format or '—',
        'Camera Make':       meta.get('camera_make') or '—',
        'Camera Model':      meta.get('camera_model') or '—',
        'Software':          meta.get('image_software') or '—',
        'Date Original':     meta.get('datetime_original') or '—',
        'GPS Present':       'Yes' if meta.get('gps_present') else 'No',
        'Color Space':       str(meta.get('color_space') or '—'),
        'ISO':               str(meta.get('iso') or '—'),
        'Focal Length':      str(meta.get('focal_length') or '—'),
        'Flash':             str(meta.get('flash_used') or '—'),
        'ELA Mean':          f"{ela.get('mean_ela',0):.2f}",
        'ELA Max':           f"{ela.get('max_ela',0):.2f}",
        'ELA Std Dev':       f"{ela.get('std_ela',0):.2f}",
        'Forgery Score':     f"{img_record.forgery_score:.1f}%",
        'Verdict':           img_record.verdict or '—',
        'Editing Software':  meta.get('editing_software_name') or ('Detected' if meta.get('editing_software_detected') else 'Not detected'),
        'Thumbnail Mismatch':'Yes' if meta.get('thumbnail_mismatch') else 'No',
        'EXIF Anomalies':    ', '.join(meta.get('anomalies', [])) or 'None',
    }


def _build_pe_dict(tab_jpeg, tab_jfif, tab_file):
    d = {}
    for k in ('File Name','File Size','File Modified Date'):
        if tab_file.get(k): d[k] = tab_file[k]
    for k in ('Compression Type','Data Precision','Image Height','Image Width',
              'Number of Components','Component 1','Component 2','Component 3'):
        if tab_jpeg.get(k): d[k] = tab_jpeg[k]
    for k in ('Version','Resolution Units','X Resolution','Y Resolution',
              'Thumbnail Width Pixels','Thumbnail Height Pixels'):
        if tab_jfif.get(k): d[k] = tab_jfif[k]
    return d


def _compare(ours, pe):
    import re as _re
    diff_table, matched, mismatched, only_ours, only_pe = [], 0, 0, 0, 0
    matched_fields, mismatched_fields = set(), set()

    def _norm_num(v):
        m = _re.search(r"[\d]+", str(v).replace(",",""))
        return m.group() if m else str(v).strip().lower()

    # Fields comparable between both tools
    SHARED = [
        ("File Name",  "File Name",  "text"),
        ("File Size",  "File Size",  "numeric"),
        ("Dimensions", "Image Width","dimension"),
    ]

    for ok, pk, ctype in SHARED:
        ov = ours.get(ok, "")
        pv = pe.get(pk, "")
        if not ov or ov == "—" or not pv or pv == "—":
            stat = "partial"
        elif ctype == "numeric":
            on, pn = _norm_num(ov), _norm_num(pv)
            if on == pn:               stat="exact";   matched+=1; matched_fields.add(ok)
            elif on in pn or pn in on: stat="partial"; matched+=1; matched_fields.add(ok)
            else:                      stat="differ";  mismatched+=1; mismatched_fields.add(ok)
        elif ctype == "dimension":
            our_w = _re.search(r"(\d+)x", ov)
            pe_w  = _re.search(r"(\d+)", pv)
            if our_w and pe_w and our_w.group(1) == pe_w.group(1):
                stat="exact"; matched+=1; matched_fields.add(ok)
            else:
                stat="differ"; mismatched+=1; mismatched_fields.add(ok)
        else:
            ol, pl = ov.lower(), pv.lower()
            if ol == pl:               stat="exact";   matched+=1; matched_fields.add(ok)
            elif ol in pl or pl in ol: stat="partial"; matched+=1; matched_fields.add(ok)
            else:                      stat="differ";  mismatched+=1; mismatched_fields.add(ok)
        diff_table.append({"field": ok, "ours": ov, "pe": pv, "match": stat})

    our_only = [
        "ELA Mean","ELA Max","ELA Std Dev","Forgery Score","Verdict",
        "Editing Software","Thumbnail Mismatch","EXIF Anomalies",
        "Camera Make","Camera Model","Software","Date Original",
        "GPS Present","ISO","Focal Length","Flash",
    ]
    for k in our_only:
        if k in ours:
            diff_table.append({"field":k,"ours":ours[k],"pe":"—","match":"only_ours"})
            only_ours += 1

    pe_only = [
        "Compression Type","Data Precision","Image Height","Image Width",
        "Number of Components","Component 1","Component 2","Component 3",
        "Version","Resolution Units","X Resolution","Y Resolution",
        "Thumbnail Width Pixels","Thumbnail Height Pixels","File Modified Date",
    ]
    for k in pe_only:
        if k in pe:
            diff_table.append({"field":k,"ours":"—","pe":pe[k],"match":"only_pe"})
            only_pe += 1

    total = matched + mismatched
    accuracy = None if not pe else (round(matched / total * 100) if total else 0)
    return {
        'accuracy': accuracy, 'matched': matched, 'mismatched': mismatched,
        'only_ours': only_ours, 'only_pe': only_pe,
        'matched_fields': matched_fields, 'mismatched_fields': mismatched_fields,
        'diff_table': diff_table,
        'our_data': ours, 'pe_data': pe,
        'unique_to_ours': [
            'Error Level Analysis (ELA) — detects tampered pixel regions',
            'Copy-Move detection — identifies cloned/pasted content',
            'ML Forgery Score — AI authenticity prediction',
            'Noise inconsistency analysis across image regions',
            'EXIF anomaly detection — editing software, datetime conflicts',
            'GPS coordinate extraction and verification',
            'Hash chain of custody (MD5, SHA-1, SHA-256)',
            'Automated PDF forensic report with case management',
            'Investigative conclusions in plain English',
        ],
        'unique_to_pe': [
            'JPEG compression type (Progressive vs Baseline)',
            'Data precision (bits per channel)',
            'Chroma subsampling factors (4:2:0, 4:2:2, 4:4:4)',
            'JFIF version and resolution unit metadata',
            'Color component structure (Y, Cb, Cr breakdown)',
            'C-DAC certified tool — court-admissible in India',
        ],
    }


def _build_conclusions(img, meta, ela):
    conclusions = []
    score = img.forgery_score or 0

    if score <= 35:
        conclusions.append({'level':'clean','icon':'✅','title':'Image appears authentic',
            'detail':f'Forgery score {score:.0f}% is below the 35% threshold. ELA and metadata '
                     'show no strong tampering indicators. Likely an original capture.'})
    elif score <= 65:
        conclusions.append({'level':'warning','icon':'⚠️','title':'Suspicious — further investigation recommended',
            'detail':f'Forgery score {score:.0f}% is in the suspicious range (35–65%). '
                     'One or more signals suggest possible editing. Cannot confirm as authentic without more investigation.'})
    else:
        conclusions.append({'level':'critical','icon':'🚨','title':'High probability of forgery',
            'detail':f'Forgery score {score:.0f}% exceeds the 65% threshold. Multiple signals indicate '
                     'digital manipulation. Do not accept as evidence without further verification.'})

    ela_mean = ela.get('mean_ela', 0)
    if ela_mean > 10:
        conclusions.append({'level':'critical','icon':'⚡','title':f'Strong ELA anomaly (mean={ela_mean:.1f})',
            'detail':'High ELA values indicate regions where compression artifacts differ significantly — '
                     'a hallmark of pasted content. Review the ELA image to see affected regions.'})
    elif ela_mean > 5:
        conclusions.append({'level':'warning','icon':'⚡','title':f'Elevated ELA (mean={ela_mean:.1f})',
            'detail':'Moderately elevated ELA suggests the image may have been re-saved or lightly edited.'})

    if meta.get('editing_software_detected'):
        sw = meta.get('editing_software_name','unknown software')
        conclusions.append({'level':'critical','icon':'🖥️','title':f'Editing software in metadata: {sw}',
            'detail':f'EXIF shows the image passed through {sw} after capture. '
                     'Does not automatically mean forged, but confirms post-processing occurred.'})

    if meta.get('thumbnail_mismatch'):
        conclusions.append({'level':'critical','icon':'🖼️','title':'Thumbnail–image mismatch',
            'detail':'The embedded EXIF thumbnail does not match the main image. '
                     'This is one of the strongest tampering indicators — '
                     'the original thumbnail was preserved while the main image was edited.'})

    if meta.get('datetime_inconsistency'):
        conclusions.append({'level':'warning','icon':'🕐','title':'Timestamp inconsistency',
            'detail':'DateTimeOriginal and DateTimeDigitized differ, or modification date is before capture. '
                     'Metadata may have been manually edited.'})

    if not meta.get('exif_present'):
        conclusions.append({'level':'warning','icon':'📋','title':'No EXIF metadata',
            'detail':'EXIF data completely stripped — common in WhatsApp/social media images. '
                     'Original capture device, time, and location cannot be verified.'})

    if meta.get('gps_present'):
        lat, lon = meta.get('gps_latitude'), meta.get('gps_longitude')
        conclusions.append({'level':'info','icon':'📍','title':'GPS coordinates embedded',
            'detail':(f'Location: {lat:.6f}°N, {lon:.6f}°E. Verify coordinates match claimed location.'
                      if lat and lon else 'GPS data present but coordinates could not be parsed.')})

    return conclusions


# ─────────────────────────────────────────────
# ROUTES
# ─────────────────────────────────────────────

@main.route('/')
def index():
    recent_images = ForensicImage.query.order_by(ForensicImage.analyzed_at.desc()).limit(6).all()
    total_images  = ForensicImage.query.count()
    forged_count  = ForensicImage.query.filter_by(verdict='FORGED').count()
    return render_template('dashboard.html',
                           recent_images=recent_images,
                           total_images=total_images,
                           forged_count=forged_count)


# ── Feature 1 ──────────────────────────────────────────────────────

@main.route('/feature/analyze', methods=['GET','POST'])
def feature_analyze():
    if request.method == 'POST':
        if 'image' not in request.files or request.files['image'].filename == '':
            flash('No image selected.', 'error'); return redirect(request.url)
        file = request.files['image']
        if not allowed_file(file.filename):
            flash('Invalid file type.', 'error'); return redirect(request.url)

        case = ForensicCase(case_id=generate_case_id(), investigator_name='Feature-1')
        db.session.add(case); db.session.flush()
        filename, filepath = save_uploaded_image(file, current_app.config['UPLOAD_FOLDER'])
        hashes = compute_hashes(filepath); info = get_image_info(filepath)
        img = ForensicImage(
            case_id=case.id, original_filename=secure_filename(file.filename),
            stored_filename=filename, file_size=os.path.getsize(filepath),
            file_format=info.get('format','UNKNOWN'),
            image_width=info.get('width',0), image_height=info.get('height',0),
            md5_hash=hashes['md5'], sha256_hash=hashes['sha256'], sha1_hash=hashes['sha1'],
        )
        db.session.add(img); db.session.flush()
        _run_full_analysis(filepath, img)
        db.session.commit()
        return redirect(url_for('main.feature_analyze_result', image_id=img.id))
    return render_template('feature_analyze.html')


@main.route('/feature/analyze/result/<int:image_id>')
def feature_analyze_result(image_id):
    img  = ForensicImage.query.get_or_404(image_id)
    meta = img.image_metadata or {}
    ela  = img.ela_results or {}
    conclusions = _build_conclusions(img, meta, ela)
    return render_template('feature_analyze_result.html',
                           image=img, meta=meta, ela=ela, conclusions=conclusions)


# ── Feature 2 ──────────────────────────────────────────────────────

@main.route('/feature/pe_report', methods=['GET','POST'])
def feature_pe_report():
    if request.method == 'POST':
        parsed = None
        if 'pe_report' in request.files and request.files['pe_report'].filename:
            f = request.files['pe_report']
            content = f.read().decode('utf-8', errors='ignore')
            parsed = parse_pe_report_html(content, f.filename)
            if not parsed:
                flash('Could not parse file. Ensure it is a PhotoExaminer HTML report.', 'error')
                return redirect(request.url)
        elif request.form.get('auto_read'):
            parsed = read_latest_report()
            if not parsed:
                flash('No PE report found at default path. Upload manually.', 'warning')
                return redirect(request.url)
        if not parsed:
            flash('Upload a PE report file or enable auto-read.', 'error')
            return redirect(request.url)
        tab_jpeg = parsed.get('tab_jpeg', {})
        tab_jfif = parsed.get('tab_jfif', {})
        tab_file = parsed.get('tab_file', {})
        findings, summary = analyze_pe_data(tab_jpeg, tab_jfif, tab_file)
        return render_template('feature_pe_report.html', result=True,
                               findings=findings, summary=summary,
                               tab_jpeg=tab_jpeg, tab_jfif=tab_jfif, tab_file=tab_file)
    return render_template('feature_pe_report.html', result=False)


# ── Feature 3 ──────────────────────────────────────────────────────

@main.route('/feature/compare', methods=['GET','POST'])
def feature_compare():
    if request.method == 'POST':
        if 'image' not in request.files or request.files['image'].filename == '':
            flash('Please upload an image.', 'error'); return redirect(request.url)
        img_file = request.files['image']
        if not allowed_file(img_file.filename):
            flash('Invalid image type.', 'error'); return redirect(request.url)

        case = ForensicCase(case_id=generate_case_id(), investigator_name='Feature-3')
        db.session.add(case); db.session.flush()
        filename, filepath = save_uploaded_image(img_file, current_app.config['UPLOAD_FOLDER'])
        hashes = compute_hashes(filepath); info = get_image_info(filepath)
        img = ForensicImage(
            case_id=case.id, original_filename=secure_filename(img_file.filename),
            stored_filename=filename, file_size=os.path.getsize(filepath),
            file_format=info.get('format','UNKNOWN'),
            image_width=info.get('width',0), image_height=info.get('height',0),
            md5_hash=hashes['md5'], sha256_hash=hashes['sha256'], sha1_hash=hashes['sha1'],
        )
        db.session.add(img); db.session.flush()
        _run_full_analysis(filepath, img)
        db.session.commit()

        tab_jpeg, tab_jfif, tab_file = {}, {}, {}
        if 'pe_report' in request.files and request.files['pe_report'].filename:
            pe_f = request.files['pe_report']
            raw = pe_f.read()
            if pe_f.filename.lower().endswith('.pdf'):
                import pdfplumber, io
                from utils.pe_report_reader import parse_pe_report_pdf
                text = ''
                with pdfplumber.open(io.BytesIO(raw)) as pdf:
                    for page in pdf.pages:
                        text += (page.extract_text() or '') + '\n'
                pp = parse_pe_report_pdf(text, pe_f.filename)
            else:
                content = raw.decode('utf-8', errors='ignore')
                pp = parse_pe_report_html(content, pe_f.filename)
            if pp:
                tab_jpeg = pp.get('tab_jpeg', {}); tab_jfif = pp.get('tab_jfif', {})
                tab_file = pp.get('tab_file', {})
        elif request.form.get('auto_pe'):
            pp = read_latest_report()
            if pp:
                tab_jpeg = pp.get('tab_jpeg', {}); tab_jfif = pp.get('tab_jfif', {})
                tab_file = pp.get('tab_file', {})

        pe_available = bool(tab_jpeg or tab_jfif or tab_file)
        if not pe_available:
            flash('No PE report data — showing our tool results only.', 'warning')

        ours_dict  = _build_our_dict(img)
        pe_dict    = _build_pe_dict(tab_jpeg, tab_jfif, tab_file)
        comparison = _compare(ours_dict, pe_dict)
        return render_template('feature_compare.html',
                               comparison=comparison, image=img,
                               tab_jpeg=tab_jpeg, tab_jfif=tab_jfif, tab_file=tab_file,
                               pe_available=pe_available)
    return render_template('feature_compare.html', comparison=None)


# ── Feature 4 ──────────────────────────────────────────────────────

@main.route('/feature/tamper', methods=['GET','POST'])
def feature_tamper():
    if request.method == 'POST':
        orig_f = request.files.get('original')
        tamp_f = request.files.get('tampered')
        if not orig_f or not tamp_f or orig_f.filename == '' or tamp_f.filename == '':
            flash('Upload both original and tampered images.', 'error')
            return redirect(request.url)
        upload_folder = current_app.config['UPLOAD_FOLDER']
        ela_folder    = os.path.join(upload_folder, 'ela')
        os.makedirs(ela_folder, exist_ok=True)
        _, orig_path = save_uploaded_image(orig_f, upload_folder)
        _, tamp_path = save_uploaded_image(tamp_f, upload_folder)
        result = _analyze_tamper(orig_path, tamp_path, ela_folder)
        result['orig_name'] = secure_filename(orig_f.filename)
        result['tamp_name'] = secure_filename(tamp_f.filename)
        result['orig_stored'] = os.path.basename(orig_path)
        result['tamp_stored'] = os.path.basename(tamp_path)
        return render_template('feature_tamper.html', result=result)
    return render_template('feature_tamper.html', result=None)


def _analyze_tamper(orig_path, tamp_path, ela_folder):
    from PIL import Image, ImageChops
    result = {'findings':[], 'edit_types':[], 'diff_image_stored': None,
              'orig_ela_stored': None, 'tamp_ela_stored': None}
    try:
        orig_img = Image.open(orig_path).convert('RGB')
        tamp_img = Image.open(tamp_path).convert('RGB')
        orig_w, orig_h = orig_img.size
        tamp_w, tamp_h = tamp_img.size
        result['orig_dims'] = f"{orig_w}×{orig_h}"
        result['tamp_dims'] = f"{tamp_w}×{tamp_h}"

        if (orig_w, orig_h) != (tamp_w, tamp_h):
            result['findings'].append({'level':'warning','icon':'📐',
                'title':'Dimensions changed',
                'detail':f'Original: {orig_w}×{orig_h} → Tampered: {tamp_w}×{tamp_h}. Image was cropped, scaled, or content added at edges.'})
            result['edit_types'].append('Resize / Crop')
            tamp_img = tamp_img.resize((orig_w, orig_h), Image.LANCZOS)

        orig_arr = np.array(orig_img, dtype=np.float32)
        tamp_arr = np.array(tamp_img, dtype=np.float32)
        diff_arr = np.abs(orig_arr - tamp_arr)
        gray_diff = np.mean(diff_arr, axis=2)

        diff_score   = float(np.mean(gray_diff))
        max_diff     = float(np.max(gray_diff))
        changed_pct  = float(np.sum(gray_diff > 10)) / gray_diff.size * 100
        result['diff_score']         = round(diff_score, 2)
        result['max_pixel_diff']     = round(max_diff, 1)
        result['changed_pixels_pct'] = round(changed_pct, 1)

        # Save diff image
        diff_vis = np.clip(diff_arr * 5, 0, 255).astype(np.uint8)
        diff_stored = f"diff_{os.path.basename(tamp_path)}"
        diff_path   = os.path.join(ela_folder, diff_stored)
        Image.fromarray(diff_vis).save(diff_path, 'JPEG', quality=90)
        result['diff_image_stored'] = diff_stored

        # ELA both
        ela_orig = perform_ela(orig_path, ela_folder, quality=90, scale=10)
        ela_tamp = perform_ela(tamp_path, ela_folder, quality=90, scale=10)
        result['orig_ela_mean'] = round(ela_orig.get('mean_ela', 0), 2)
        result['tamp_ela_mean'] = round(ela_tamp.get('mean_ela', 0), 2)
        ela_delta = result['tamp_ela_mean'] - result['orig_ela_mean']
        result['ela_delta'] = round(ela_delta, 2)
        result['orig_ela_stored'] = os.path.basename(ela_orig.get('ela_image_path','')) if ela_orig.get('ela_image_path') else None
        result['tamp_ela_stored'] = os.path.basename(ela_tamp.get('ela_image_path','')) if ela_tamp.get('ela_image_path') else None

        if ela_delta > 3:
            result['findings'].append({'level':'critical','icon':'⚡',
                'title':f'ELA increased by {ela_delta:.1f} in tampered image',
                'detail':f'Original ELA mean: {result["orig_ela_mean"]}, Tampered: {result["tamp_ela_mean"]}. '
                         'Content was inserted or modified at different compression quality, creating visible artifact differences.'})
            result['edit_types'].append('Content Insertion / Modification')

        # Brightness & contrast
        ob = float(np.mean(orig_arr)); tb = float(np.mean(tamp_arr))
        os_ = float(np.std(orig_arr)); ts = float(np.std(tamp_arr))
        result['brightness_diff'] = round(abs(tb - ob), 1)
        result['contrast_diff']   = round(abs(ts - os_), 1)
        if abs(tb - ob) > 8:
            result['findings'].append({'level':'warning','icon':'☀️',
                'title':f'Brightness adjusted ({tb-ob:+.1f})',
                'detail':f'Mean brightness: {ob:.0f} → {tb:.0f}. Global brightness change applied — '
                         'common when trying to hide or expose detail.'})
            result['edit_types'].append('Brightness Adjustment')
        if abs(ts - os_) > 8:
            result['findings'].append({'level':'warning','icon':'🎨',
                'title':f'Contrast changed ({ts-os_:+.1f})',
                'detail':f'Standard deviation: {os_:.0f} → {ts:.0f}. Contrast adjustment detected — '
                         'often applied to obscure editing artifacts.'})
            result['edit_types'].append('Contrast Enhancement')

        # Copy-move
        cm_orig = detect_copy_move(orig_path)
        cm_tamp = detect_copy_move(tamp_path)
        cm_delta = cm_tamp.get('copy_move_score',0) - cm_orig.get('copy_move_score',0)
        result['copy_move_delta'] = round(cm_delta, 3)
        if cm_delta > 0.1:
            result['findings'].append({'level':'critical','icon':'🔄',
                'title':'Copy-move forgery detected',
                'detail':f'Copy-move score increased by {cm_delta:.3f}. A region was duplicated and pasted '
                         'to cover or replace existing content.'})
            result['edit_types'].append('Copy-Move Forgery')

        # Metadata diff
        meta_orig = extract_metadata(orig_path)
        meta_tamp = extract_metadata(tamp_path)
        sw_orig = meta_orig.get('editing_software_name')
        sw_tamp = meta_tamp.get('editing_software_name')
        if not sw_orig and sw_tamp:
            result['findings'].append({'level':'critical','icon':'🖥️',
                'title':f'Editing software added: {sw_tamp}',
                'detail':f'Original has no editing software in metadata but tampered version shows {sw_tamp}. '
                         'Direct evidence of post-processing.'})
            result['edit_types'].append(f'Edited with {sw_tamp}')
        dt_orig = meta_orig.get('datetime_original')
        dt_tamp = meta_tamp.get('datetime_original')
        if dt_orig != dt_tamp and dt_orig and dt_tamp:
            result['findings'].append({'level':'warning','icon':'🕐',
                'title':'Capture timestamp changed',
                'detail':f'Original: {dt_orig} → Tampered: {dt_tamp}. EXIF datetime was modified.'})
            result['edit_types'].append('Timestamp Manipulation')

        # Changed pixels summary
        if changed_pct > 20:
            result['findings'].append({'level':'critical','icon':'🔴',
                'title':f'{changed_pct:.0f}% of pixels changed',
                'detail':f'{changed_pct:.1f}% of all pixels differ. Max single-pixel difference: {max_diff:.0f}. '
                         'Extensive editing — large region replacement or compositing.'})
        elif changed_pct > 5:
            result['findings'].append({'level':'warning','icon':'🟡',
                'title':f'{changed_pct:.0f}% of pixels changed',
                'detail':f'Localized changes affecting {changed_pct:.1f}% of pixels. '
                         'Specific objects, faces or text may have been altered.'})
        else:
            result['findings'].append({'level':'info','icon':'🟢',
                'title':f'Minor changes — {changed_pct:.1f}% pixels affected',
                'detail':'Very few pixels differ. Could be subtle retouching, watermark addition, or metadata-only changes.'})

        if not result['edit_types']:
            result['edit_types'].append('No significant editing detected')
            result['summary'] = 'Images are nearly identical. No clear editing operations found.'
        else:
            result['summary'] = f"Detected: {', '.join(result['edit_types'])}. {changed_pct:.0f}% pixels changed. ELA delta: {ela_delta:+.1f}."

    except Exception as e:
        result['findings'].append({'level':'critical','icon':'❌','title':'Analysis error','detail':str(e)})
        result['summary'] = f'Error: {e}'
    return result


# ── Image serving ───────────────────────────────────────────────────

@main.route('/img/original/<int:image_id>')
def serve_original(image_id):
    img  = ForensicImage.query.get_or_404(image_id)
    path = os.path.join(current_app.config['UPLOAD_FOLDER'], img.stored_filename)
    return send_file(path) if os.path.exists(path) else ('Not found', 404)

@main.route('/img/ela/<int:image_id>')
def serve_ela(image_id):
    img = ForensicImage.query.get_or_404(image_id)
    if img.ela_image_path and os.path.exists(img.ela_image_path):
        return send_file(img.ela_image_path)
    return 'ELA not found', 404

@main.route('/img/upload/<path:filename>')
def serve_upload(filename):
    path = os.path.join(current_app.config['UPLOAD_FOLDER'], filename)
    return send_file(path) if os.path.exists(path) else ('Not found', 404)

@main.route('/img/ela_file/<path:filename>')
def serve_ela_file(filename):
    path = os.path.join(current_app.config['UPLOAD_FOLDER'], 'ela', filename)
    return send_file(path) if os.path.exists(path) else ('Not found', 404)


# ── Legacy ──────────────────────────────────────────────────────────

@main.route('/cases')
def cases():
    all_cases = ForensicCase.query.order_by(ForensicCase.created_at.desc()).all()
    return render_template('cases.html', cases=all_cases)

@main.route('/report/<int:image_id>')
def download_report(image_id):
    img = ForensicImage.query.get_or_404(image_id)
    upload_folder = current_app.config['UPLOAD_FOLDER']
    report_folder = current_app.config['REPORT_FOLDER']
    image_path    = os.path.join(upload_folder, img.stored_filename)
    report_path   = generate_pdf_report(img, img.case, image_path, report_folder)
    img.report_path = report_path
    db.session.commit()
    return send_file(report_path, as_attachment=True,
                     download_name=f"Forensic_Report_{img.case.case_id}.pdf")
