"""
Configuration settings for the Forensic Analysis System
"""
import os
from dotenv import load_dotenv

load_dotenv()

BASE_DIR = os.path.abspath(os.path.dirname(__file__))

class Config:
    SECRET_KEY = os.environ.get('SECRET_KEY') or 'forensic-secret-key-change-in-production'
    SQLALCHEMY_DATABASE_URI = os.environ.get('DATABASE_URL') or \
        f"sqlite:///{os.path.join(BASE_DIR, 'database', 'forensic.db')}"
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    UPLOAD_FOLDER = os.path.join(BASE_DIR, 'uploads')
    REPORT_FOLDER = os.path.join(BASE_DIR, 'reports')
    MODEL_PATH = os.path.join(BASE_DIR, 'ml', 'models', 'forgery_classifier.joblib')
    SCALER_PATH = os.path.join(BASE_DIR, 'ml', 'models', 'scaler.joblib')

    MAX_CONTENT_LENGTH = 50 * 1024 * 1024  # 50MB max upload
    ALLOWED_EXTENSIONS = {'jpg', 'jpeg', 'png', 'bmp', 'tiff', 'tif'}

    # PhotoExaminer path - update this to your actual path
    PHOTO_EXAMINER_PATH = os.environ.get('PHOTO_EXAMINER_PATH') or r'C:\PhotoExaminer\PhotoExaminer.exe'

    # ELA Settings
    ELA_QUALITY = 90
    ELA_SCALE = 10

    # Forgery Score Thresholds
    AUTHENTIC_THRESHOLD = 35
    SUSPICIOUS_THRESHOLD = 65
