"""
PhotoExaminer Report Reader
============================
Reads reports saved by PhotoExaminer v1.5 (C-DAC Trivandrum).

CONFIRMED report location:
    C:/Program Files/C-DAC/PhotoExaminer/Reports/1.html
    C:/Program Files/C-DAC/PhotoExaminer/Reports/2.html  (etc. for each image)

CONFIRMED HTML structure (from real PE v1.5 output):

    Section header row:  <tr><td colspan="2">JPEG</td></tr>
    Data rows:           <tr><td>Compression Type</td><td>Progressive, Huffman</td></tr>

    JPEG fields:
        Compression Type, Data Precision, Image Height, Image Width,
        Number of Components, Component 1, Component 2, Component 3

    JFIF fields:
        Version, Resolution Units, X Resolution, Y Resolution,
        Thumbnail Width Pixels, Thumbnail Height Pixels

    File fields:
        File Name, File Size, File Modified Date
"""

import os
import re
import glob
import time
from datetime import datetime

# ── Known locations ───────────────────────────────────────────────────────────
PE_REPORTS_DIR = r'C:\Program Files\C-DAC\PhotoExaminer\Reports'
PE_REPORTS_DIR_X86 = r'C:\Program Files (x86)\C-DAC\PhotoExaminer\Reports'

PE_REPORT_PATHS = [
    # Numbered reports in the Reports folder (1.html, 2.html, ...)
    os.path.join(PE_REPORTS_DIR, '1.html'),
    os.path.join(PE_REPORTS_DIR, '2.html'),
    os.path.join(PE_REPORTS_DIR, '3.html'),
    # MasterReport fallback
    r'C:\Program Files\C-DAC\PhotoExaminer\MasterReport.html',
    r'C:\Program Files\C-DAC\PhotoExaminer\Report.html',
    os.path.join(PE_REPORTS_DIR_X86, '1.html'),
    os.path.join(PE_REPORTS_DIR_X86, '2.html'),
    os.path.expanduser('~/Desktop/MasterReport.html'),
    os.path.expanduser('~/Documents/MasterReport.html'),
    os.path.expanduser('~/Downloads/MasterReport.html'),
]


def find_all_pe_reports():
    """
    Find ALL .html files in the PhotoExaminer Reports folder,
    sorted by modification time (newest first).
    """
    found = []
    for reports_dir in [PE_REPORTS_DIR, PE_REPORTS_DIR_X86]:
        if os.path.isdir(reports_dir):
            for f in glob.glob(os.path.join(reports_dir, '*.html')):
                found.append((os.path.getmtime(f), f))
    found.sort(reverse=True)  # newest first
    return [f for _, f in found]


def read_latest_report(specific_path=None):
    """
    Read the most recently modified PhotoExaminer report and return parsed data.
    If specific_path is given, reads that file directly.
    """
    paths_to_try = []

    if specific_path:
        paths_to_try.append(specific_path)

    # Add all reports from Reports folder (newest first)
    paths_to_try.extend(find_all_pe_reports())

    # Add fallback paths
    paths_to_try.extend(PE_REPORT_PATHS)

    for path in paths_to_try:
        if os.path.exists(path):
            try:
                with open(path, 'r', encoding='utf-8', errors='ignore') as f:
                    content = f.read()
                print(f"[PE Reader] Reading: {path}")
                result = parse_pe_report_html(content, path)
                if result:
                    print(f"[PE Reader] JPEG fields: {len(result['tab_jpeg'])}, "
                          f"JFIF fields: {len(result['tab_jfif'])}, "
                          f"File fields: {len(result['tab_file'])}")
                    return result
            except Exception as e:
                print(f"[PE Reader] Error reading {path}: {e}")

    print("[PE Reader] No valid PE report found.")
    return None


def parse_pe_report_pdf(text, filepath=''):
    """
    Parse plain text from a PhotoExaminer PDF report.
    This PDF format has lines like: 'Compression Type Baseline'
    where key and value are space-separated on one line.
    We match by known field prefixes (longest first) within sections.
    """
    import re
    from datetime import datetime

    tab_jpeg, tab_jfif, tab_file = {}, {}, {}
    current_section = None

    # Ordered longest-first so 'Number of Components' matched before 'Component 1' etc.
    JPEG_FIELDS = [
        'Number of Components',
        'Compression Type',
        'Data Precision',
        'Image Height',
        'Image Width',
        'Component 1',
        'Component 2',
        'Component 3',
    ]
    JFIF_FIELDS = [
        'Thumbnail Width Pixels',
        'Thumbnail Height Pixels',
        'Resolution Units',
        'X Resolution',
        'Y Resolution',
        'Version',
    ]
    FILE_FIELDS = [
        'File Modified Date',
        'File Name',
        'File Size',
    ]

    ALL_FIELDS = (
        [(k, 'jpeg') for k in JPEG_FIELDS] +
        [(k, 'jfif') for k in JFIF_FIELDS] +
        [(k, 'file') for k in FILE_FIELDS]
    )

    # Lines to skip (PDF page headers/footers)
    SKIP_RE = re.compile(
        r'(^page \d+ of \d+$|^file:///|^\d{2}-\d{2}-\d{4}|^1\.\s+metadata)',
        re.IGNORECASE
    )

    # Section names that stop collection (we only want JPEG/JFIF/File)
    STOP_SECTIONS = {
        'exif ifd0', 'exif subifd', 'olympus makernote',
        'olympus camera settings', 'olympus equipment',
        'olympus image processing', 'olympus focus info',
        'olympus raw development', 'interoperability',
        'printim', 'xmp', 'photoshop', 'iptc',
        'exif thumbnail',
    }

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or SKIP_RE.search(line):
            continue

        ll = line.lower()

        # Section header detection
        if ll == 'jpeg':
            current_section = 'jpeg'; continue
        elif ll == 'jfif':
            current_section = 'jfif'; continue
        elif ll == 'file':
            current_section = 'file'; continue
        elif ll in STOP_SECTIONS:
            current_section = None; continue

        # Try prefix-match against all known fields
        for field, section in ALL_FIELDS:
            fl = field.lower()
            if ll.startswith(fl):
                value = line[len(field):].strip()
                if not value:
                    break
                # Only collect if we are in the right section OR section unknown but field matches
                if section == 'jpeg' and (current_section == 'jpeg' or current_section is None):
                    tab_jpeg[field] = value
                elif section == 'jfif' and (current_section == 'jfif' or current_section is None):
                    tab_jfif[field] = value
                elif section == 'file':
                    # File section fields collected anywhere after File header
                    tab_file[field] = value
                break

    if not (tab_jpeg or tab_jfif or tab_file):
        return None

    return {
        'tab_jpeg':    tab_jpeg,
        'tab_jfif':    tab_jfif,
        'tab_file':    tab_file,
        'report_path': filepath,
        'report_name': os.path.basename(filepath),
        'imported_at': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
        'source':      'PhotoExaminer PDF Report',
    }
def parse_pe_report_html(html_content, filepath=''):
    """
    Parse a PhotoExaminer report HTML file.

    The confirmed format uses a simple table:
    - Section headers are <td colspan="2"> rows: JPEG, JFIF, File
    - Data rows have exactly 2 <td> cells: property name | value
    """
    if not html_content:
        return None

    result = {
        'report_path':  filepath,
        'report_name':  os.path.basename(filepath),
        'imported_at':  datetime.now().strftime('%d-%m-%Y %H:%M:%S'),
        'source':       'PhotoExaminer v1.5',
        'case_details': {},
        'file_records': [],
        'tab_jpeg':     {},
        'tab_jfif':     {},
        'tab_file':     {},
        'raw_fields':   {},
    }

    def strip_html(s):
        return re.sub(r'<[^>]+>', '', s or '').strip()

    # ── Parse all <tr> rows ───────────────────────────────────────────────
    rows = re.findall(r'<tr[^>]*>(.*?)</tr>', html_content, re.DOTALL | re.IGNORECASE)

    current_section = None  # tracks which tab we're currently reading

    SECTION_MAP = {
        'jpeg': 'jpeg',
        'jfif': 'jfif',
        'file': 'file',
    }

    for row in rows:
        cells = re.findall(r'<t[dh][^>]*>(.*?)</t[dh]>', row, re.DOTALL | re.IGNORECASE)
        cells = [strip_html(c) for c in cells]
        cells = [c for c in cells if c]  # remove empty

        if not cells:
            continue

        # ── Section header row (e.g. "JPEG", "JFIF", "File") ─────────────
        if len(cells) == 1:
            sec = cells[0].strip().lower()
            if sec in SECTION_MAP:
                current_section = SECTION_MAP[sec]
            continue

        # ── Data row with 2 cells: property | value ───────────────────────
        if len(cells) == 2:
            key, val = cells[0].strip(), cells[1].strip()
            if not key:
                continue

            result['raw_fields'][key] = val

            if current_section == 'jpeg':
                result['tab_jpeg'][key] = val
            elif current_section == 'jfif':
                result['tab_jfif'][key] = val
            elif current_section == 'file':
                result['tab_file'][key] = val
            else:
                # Could be case details at top of report
                result['case_details'][key] = val

        # ── SHA256 file record row (6+ cells) ─────────────────────────────
        elif len(cells) >= 4:
            sha256 = ''
            filename = ''
            for c in cells:
                if re.match(r'^[A-Fa-f0-9]{64}$', c.strip()):
                    sha256 = c.strip().upper()
                if re.search(r'\.(jpe?g|png|bmp|tiff?|gif)', c, re.IGNORECASE):
                    filename = c.strip()

            if sha256 or filename:
                dates = re.findall(r'\d{2}[/-]\d{2}[/-]\d{4}(?:\s+\d{2}:\d{2}(?::\d{2})?)?', row)
                size_m = re.search(r'(\d[\d,]*)\s*(bytes|KB|MB)', row, re.IGNORECASE)
                serial = next((c for c in cells if c.strip().isdigit()), str(len(result['file_records'])+1))

                result['file_records'].append({
                    'serial':            serial,
                    'filename':          filename or f"File {serial}",
                    'creation_date':     dates[0] if len(dates) > 0 else '—',
                    'modification_date': dates[1] if len(dates) > 1 else '—',
                    'file_size':         size_m.group(0) if size_m else '—',
                    'sha256':            sha256 or '—',
                })

    # ── Validation ────────────────────────────────────────────────────────
    if not result['tab_jpeg'] and not result['tab_jfif'] and not result['tab_file']:
        print(f"[PE Reader] Could not parse PE data from: {filepath}")
        return None

    return result


def get_reports_list():
    """
    Returns list of all PE reports with metadata, for display in UI.
    Format: [{'path': ..., 'name': ..., 'modified': ..., 'age_minutes': ...}]
    """
    reports = []
    all_paths = find_all_pe_reports()
    for path in all_paths:
        mtime = os.path.getmtime(path)
        age = (time.time() - mtime) / 60
        reports.append({
            'path':         path,
            'name':         os.path.basename(path),
            'modified':     datetime.fromtimestamp(mtime).strftime('%d-%m-%Y %H:%M:%S'),
            'age_minutes':  round(age, 1),
        })
    return reports


def report_exists():
    """Check if any PE report exists."""
    all_reports = find_all_pe_reports()
    if all_reports:
        return True, all_reports[0]
    for p in PE_REPORT_PATHS:
        if os.path.exists(p):
            return True, p
    return False, None


# Alias for backward compatibility
read_master_report = read_latest_report
parse_master_report = parse_pe_report_html
