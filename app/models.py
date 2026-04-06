"""
Database Models for Forensic Case Management
"""
from datetime import datetime
from app import db
import json


class ForensicCase(db.Model):
    """Represents a forensic investigation case"""
    __tablename__ = 'forensic_cases'

    id = db.Column(db.Integer, primary_key=True)
    case_id = db.Column(db.String(20), unique=True, nullable=False)
    investigator_name = db.Column(db.String(100), default='Unknown')
    notes = db.Column(db.Text, default='')
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    images = db.relationship('ForensicImage', backref='case', lazy=True, cascade='all, delete-orphan')

    def to_dict(self):
        return {
            'id': self.id,
            'case_id': self.case_id,
            'investigator_name': self.investigator_name,
            'notes': self.notes,
            'created_at': self.created_at.isoformat(),
            'image_count': len(self.images)
        }


class ForensicImage(db.Model):
    """Stores analysis results for each image"""
    __tablename__ = 'forensic_images'

    id = db.Column(db.Integer, primary_key=True)
    case_id = db.Column(db.Integer, db.ForeignKey('forensic_cases.id'), nullable=False)
    original_filename = db.Column(db.String(255), nullable=False)
    stored_filename = db.Column(db.String(255), nullable=False)
    file_size = db.Column(db.Integer)
    file_format = db.Column(db.String(20))
    image_width = db.Column(db.Integer)
    image_height = db.Column(db.Integer)

    md5_hash = db.Column(db.String(32))
    sha256_hash = db.Column(db.String(64))
    sha1_hash = db.Column(db.String(40))

    exif_json = db.Column(db.Text, default='{}')
    ela_results_json = db.Column(db.Text, default='{}')
    forgery_score = db.Column(db.Float, default=0.0)
    verdict = db.Column(db.String(20), default='PENDING')
    confidence = db.Column(db.Float, default=0.0)
    feature_importance_json = db.Column(db.Text, default='{}')

    ela_image_path = db.Column(db.String(255))
    report_path = db.Column(db.String(255))
    photoexaminer_output = db.Column(db.Text, default='')
    pe_tab_file_json = db.Column(db.Text, default='{}')
    pe_tab_jpeg_json = db.Column(db.Text, default='{}')
    pe_tab_jfif_json = db.Column(db.Text, default='{}')
    pe_silent_ran = db.Column(db.Boolean, default=False)
    pe_gui_opened = db.Column(db.Boolean, default=False)

    analyzed_at = db.Column(db.DateTime, default=datetime.utcnow)
    analysis_complete = db.Column(db.Boolean, default=False)

    @property
    def image_metadata(self):
        return json.loads(self.exif_json or '{}')

    @image_metadata.setter
    def image_metadata(self, value):
        self.exif_json = json.dumps(value)

    @property
    def ela_results(self):
        return json.loads(self.ela_results_json or '{}')

    @ela_results.setter
    def ela_results(self, value):
        self.ela_results_json = json.dumps(value)

    @property
    def feature_importance(self):
        return json.loads(self.feature_importance_json or '{}')

    @feature_importance.setter
    def feature_importance(self, value):
        self.feature_importance_json = json.dumps(value)

    @property
    def pe_tab_file(self):
        return json.loads(self.pe_tab_file_json or '{}')

    @pe_tab_file.setter
    def pe_tab_file(self, value):
        self.pe_tab_file_json = json.dumps(value)

    @property
    def pe_tab_jpeg(self):
        return json.loads(self.pe_tab_jpeg_json or '{}')

    @pe_tab_jpeg.setter
    def pe_tab_jpeg(self, value):
        self.pe_tab_jpeg_json = json.dumps(value)

    @property
    def pe_tab_jfif(self):
        return json.loads(self.pe_tab_jfif_json or '{}')

    @pe_tab_jfif.setter
    def pe_tab_jfif(self, value):
        self.pe_tab_jfif_json = json.dumps(value)

    def to_dict(self):
        return {
            'id': self.id,
            'original_filename': self.original_filename,
            'file_size': self.file_size,
            'file_format': self.file_format,
            'dimensions': f"{self.image_width}x{self.image_height}",
            'md5_hash': self.md5_hash,
            'sha256_hash': self.sha256_hash,
            'forgery_score': self.forgery_score,
            'verdict': self.verdict,
            'confidence': self.confidence,
            'analyzed_at': self.analyzed_at.isoformat(),
            'analysis_complete': self.analysis_complete
        }
