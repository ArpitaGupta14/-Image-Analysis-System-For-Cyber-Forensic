# AI-Assisted Digital Forensic Image Analysis System
### Final Year Project — Complete Implementation

---

## 🚀 Quick Start (First Time Setup)

### Step 1 — Clone & Open in VSCode
```
Open VSCode → File → Open Folder → select this folder
```

### Step 2 — Create Virtual Environment
```bash
python -m venv venv

# Windows:
venv\Scripts\activate

# Mac/Linux:
source venv/bin/activate
```

### Step 3 — Install Dependencies
```bash
pip install -r requirements.txt
```

### Step 4 — Configure Environment
```bash
# Copy the example env file
copy .env.example .env       # Windows
cp .env.example .env         # Mac/Linux

# Edit .env and set your PhotoExaminer path (if installed)
```

### Step 5 — Run the Application
```bash
python run.py
```

Open your browser: **http://localhost:5000**

---

## 📁 Project Structure

```
forensic_project/
│
├── run.py                          ← Start the Flask app here
├── config.py                       ← Configuration settings
├── requirements.txt                ← All Python packages
├── .env.example                    ← Copy to .env and configure
│
├── app/                            ← Flask application
│   ├── __init__.py                 ← App factory
│   ├── routes.py                   ← Web routes (upload, analyze, report)
│   ├── api.py                      ← REST API endpoints
│   ├── models.py                   ← Database models (Cases, Images)
│   └── templates/                  ← HTML templates
│       ├── base.html               ← Dark forensic UI base
│       ├── index.html              ← Dashboard
│       ├── analyze.html            ← Upload & analyze
│       ├── result.html             ← Analysis results
│       ├── cases.html              ← Case list
│       ├── case_detail.html        ← Single case view
│       └── batch.html              ← Batch upload
│
├── utils/                          ← Core analysis modules
│   ├── file_handler.py             ← Upload, hashing (MD5/SHA256/SHA1)
│   ├── ela.py                      ← Error Level Analysis + noise + copy-move
│   ├── metadata_extractor.py       ← EXIF metadata extraction + anomaly detection
│   ├── photoexaminer.py            ← PhotoExaminer v1.5 subprocess integration
│   └── analyzer.py                 ← Orchestrates all modules + scoring
│
├── ml/                             ← Machine Learning modules
│   ├── train.py                    ← Full training script
│   ├── predictor.py                ← Inference / prediction
│   ├── dataset_setup.py            ← Dataset download guide + synthetic generator
│   └── models/                     ← Saved model files (created after training)
│       ├── forgery_classifier.joblib
│       └── scaler.joblib
│
├── reports/                        ← PDF generation
│   └── report_generator.py         ← Full ReportLab PDF report
│
├── uploads/                        ← Uploaded images (auto-created)
│   └── ela/                        ← ELA output images
│
├── database/                       ← SQLite database (auto-created)
│   └── forensic.db
│
└── datasets/                       ← Place your training data here
    └── CASIA2/
        ├── Au/                     ← Authentic images
        └── Tp/                     ← Tampered images
```

---

## 🤖 Training the ML Model

### Option A: Quick Test with Synthetic Data
```bash
# Generate synthetic dataset for pipeline testing
python ml/dataset_setup.py --mode synthetic --samples 200

# Train on synthetic data
python ml/train.py --dataset custom --data_dir datasets/synthetic
```

### Option B: Real Training with CASIA v2.0 (Recommended)

**Download CASIA v2.0:**
1. Go to: https://github.com/namtpham/casia2groundtruth
   OR search "CASIA 2.0 image tampering" on Kaggle
2. Download and extract
3. Place in: `datasets/CASIA2/Au/` (authentic) and `datasets/CASIA2/Tp/` (tampered)

**Verify dataset:**
```bash
python ml/dataset_setup.py --mode verify --dataset casia2 --data_dir datasets/CASIA2
```

**Train:**
```bash
python ml/train.py --dataset casia2 --data_dir datasets/CASIA2
```

**Quick training (first 500 per class):**
```bash
python ml/train.py --dataset casia2 --data_dir datasets/CASIA2 --max_samples 1000
```

After training, the model is saved to `ml/models/` and automatically used by the app.

---

## 🔍 PhotoExaminer v1.5 Integration

1. Install PhotoExaminer v1.5 from C-DAC
2. Find the executable path (e.g., `C:\PhotoExaminer\PhotoExaminer.exe`)
3. Add to your `.env` file:
   ```
   PHOTO_EXAMINER_PATH=C:\PhotoExaminer\PhotoExaminer.exe
   ```
4. Restart the Flask app

**If PhotoExaminer is not installed:** The system automatically uses the Python-based forensic modules (ELA, metadata, noise analysis). All core features work without PhotoExaminer.

---

## 📊 Dataset Sources

| Dataset | Images | Download |
|---------|--------|----------|
| CASIA v2.0 | 12,615 | Kaggle / GitHub |
| Columbia Uncompressed | 726 | ee.columbia.edu |
| COVERAGE | 200 | GitHub |
| NIST 2016 | 564 | nist.gov (registration required) |

---

## 🧪 Testing the System

After starting the app (`python run.py`):

1. Open http://localhost:5000
2. Click "Analyze" and upload any image
3. View results with ELA visualization and forgery score
4. Download the PDF forensic report
5. View case management at /cases

**Test images to try:**
- Download an authentic JPEG from your phone camera
- Open it in Paint and add text, save — then upload the edited version
- Compare the forgery scores!

---

## 🌐 API Endpoints

```
GET  /api/cases              — List all cases (JSON)
GET  /api/case/<id>          — Case details with images
GET  /api/image/<id>         — Image analysis results
GET  /api/stats              — System statistics
DELETE /api/case/<id>        — Delete a case
```

---

## 📋 Key Dependencies

- **Flask** — Web framework
- **SQLAlchemy** — Database ORM
- **OpenCV** — Image processing
- **Pillow** — Image I/O
- **Scikit-learn** — ML classifier
- **ReportLab** — PDF generation
- **piexif** — EXIF metadata
- **SHAP** — ML explainability (optional)

---

## 🎓 For Your Viva

Be ready to explain:
1. **What is ELA?** — Re-saves at known quality, tampered areas show higher pixel differences
2. **Why Random Forest?** — Handles mixed feature types, gives feature importance, interpretable
3. **What features does your ML model use?** — ELA metrics, metadata completeness, editing software flag, thumbnail mismatch, noise inconsistency, copy-move score (14 total features)
4. **What is SHAP?** — SHapley Additive exPlanations — shows how each feature contributed to the score
5. **What dataset did you use?** — CASIA v2.0 with X authentic and Y tampered images
6. **What is chain of custody?** — Computing SHA-256 hash immediately on upload before any analysis, proving the image was not modified during investigation
