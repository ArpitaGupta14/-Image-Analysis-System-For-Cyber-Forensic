"""
Main Forensic Analyzer
"""
import os
import numpy as np
from utils.ela import perform_ela, compute_ela_features, compute_noise_features, detect_copy_move
from utils.metadata_extractor import extract_metadata, compute_metadata_features
from utils.photoexaminer import run_photoexaminer
from ml.predictor import ForgeryPredictor


class ForensicAnalyzer:
    def __init__(self, config):
        self.config = config

        # Use [] instead of .get() for Flask config object
        try:
            self.upload_folder = config['UPLOAD_FOLDER']
            self.ela_quality   = config.get('ELA_QUALITY', 90)
            self.ela_scale     = config.get('ELA_SCALE', 10)
            self.authentic_threshold  = config.get('AUTHENTIC_THRESHOLD', 35)
            self.suspicious_threshold = config.get('SUSPICIOUS_THRESHOLD', 65)
            self.pe_path       = config['PHOTO_EXAMINER_PATH']
            model_path  = config['MODEL_PATH']
            scaler_path = config['SCALER_PATH']
        except TypeError:
            # Fallback if plain dict passed
            self.upload_folder = config.get('UPLOAD_FOLDER', 'uploads')
            self.ela_quality   = config.get('ELA_QUALITY', 90)
            self.ela_scale     = config.get('ELA_SCALE', 10)
            self.authentic_threshold  = config.get('AUTHENTIC_THRESHOLD', 35)
            self.suspicious_threshold = config.get('SUSPICIOUS_THRESHOLD', 65)
            self.pe_path       = config.get('PHOTO_EXAMINER_PATH', '')
            model_path  = config.get('MODEL_PATH', '')
            scaler_path = config.get('SCALER_PATH', '')

        print(f"[Analyzer] PhotoExaminer path: {self.pe_path}")
        print(f"[Analyzer] PE exists: {os.path.exists(self.pe_path) if self.pe_path else False}")

        self.predictor = ForgeryPredictor(model_path, scaler_path)

    def analyze(self, image_path, image_id):
        results = {'image_path': image_path, 'image_id': image_id}

        # Step 1: ELA
        ela_output_dir = os.path.join(self.upload_folder, 'ela')
        os.makedirs(ela_output_dir, exist_ok=True)
        ela_results = perform_ela(image_path, ela_output_dir,
                                  quality=self.ela_quality, scale=self.ela_scale)
        results['ela'] = ela_results
        results['ela_image_path'] = ela_results.get('ela_image_path', '')

        # Step 2: Metadata
        metadata = extract_metadata(image_path)
        results['image_metadata'] = metadata

        # Step 3: Noise
        noise = compute_noise_features(image_path)
        results['noise'] = noise

        # Step 4: Copy-Move
        copy_move = detect_copy_move(image_path)
        results['copy_move'] = copy_move

        # Step 5: PhotoExaminer v1.5
        print(f"[Analyzer] Calling PhotoExaminer with path: {self.pe_path}")
        pe_results = run_photoexaminer(image_path, self.pe_path)
        results['photoexaminer_output'] = pe_results.get('raw_output', '')
        results['photoexaminer_available'] = pe_results.get('available', False)
        results['photoexaminer_results'] = pe_results
        print(f"[Analyzer] PhotoExaminer available: {pe_results.get('available', False)}")

        # Step 6: Feature vector
        ela_features  = compute_ela_features(ela_results)
        meta_features = compute_metadata_features(metadata)
        features = {**ela_features, **meta_features,
                    'noise_inconsistency': noise.get('noise_inconsistency', 0),
                    'copy_move_score': copy_move.get('copy_move_score', 0)}

        # Step 7: Scoring
        if self.predictor.is_loaded():
            ml_result = self.predictor.predict(features)
            forgery_score = ml_result['forgery_probability'] * 100
            confidence    = ml_result['confidence'] * 100
            feature_importance = ml_result.get('feature_importance', {})
        else:
            forgery_score, confidence, feature_importance = self._rule_based_score(
                ela_results, metadata, noise, copy_move
            )

        results['forgery_score']       = round(forgery_score, 2)
        results['confidence']          = round(confidence, 2)
        results['feature_importance']  = feature_importance
        results['features_used']       = features

        # Step 8: Verdict
        if forgery_score <= self.authentic_threshold:
            verdict = 'AUTHENTIC'
        elif forgery_score <= self.suspicious_threshold:
            verdict = 'SUSPICIOUS'
        else:
            verdict = 'FORGED'

        results['verdict'] = verdict
        return results

    def _rule_based_score(self, ela, metadata, noise, copy_move):
        """Improved rule-based scoring."""
        # ELA Scoring (40%)
        ela_mean       = ela.get('mean_ela', 0)
        ela_high_pct   = ela.get('high_ela_percentage', 0)
        ela_region_var = ela.get('region_variance', 0)

        if ela_mean < 2:
            ela_score = ela_mean * 5
        elif ela_mean < 5:
            ela_score = 10 + (ela_mean - 2) * 15
        elif ela_mean < 10:
            ela_score = 55 + (ela_mean - 5) * 7
        else:
            ela_score = 90 + min(ela_mean - 10, 10)

        ela_score += ela_high_pct * 1.5
        ela_score += min(ela_region_var * 0.1, 15)
        ela_score  = min(ela_score, 100)

        # Metadata Scoring (35%)
        meta_score = 0
        if metadata.get('editing_software_detected'): meta_score += 50
        if metadata.get('thumbnail_mismatch'):        meta_score += 30
        if metadata.get('datetime_inconsistency'):    meta_score += 25
        if not metadata.get('exif_present'):          meta_score += 20
        if metadata.get('anomaly_count', 0) > 2:      meta_score += 15
        completeness = metadata.get('metadata_completeness_score', 100)
        if completeness < 20:   meta_score += 15
        elif completeness < 50: meta_score += 8
        meta_score = min(meta_score, 100)

        # Copy-Move (15%)
        copy_move_score = copy_move.get('copy_move_score', 0) * 100

        # Noise (10%)
        noise_val   = noise.get('noise_inconsistency', 0)
        noise_score = min(noise_val / 30.0 * 100, 100)

        # Weighted final
        final_score = (ela_score       * 0.40 +
                       meta_score      * 0.35 +
                       copy_move_score * 0.15 +
                       noise_score     * 0.10)

        # Boost if multiple signals agree
        signals = sum([ela_score > 50, meta_score > 30,
                       copy_move_score > 20, noise_score > 30])
        if signals >= 3:   final_score = min(final_score * 1.2, 100)
        elif signals >= 2: final_score = min(final_score * 1.1, 100)

        scores    = [ela_score, meta_score, copy_move_score, noise_score]
        score_std = float(np.std(scores))
        confidence = max(50.0, 100.0 - score_std * 0.5)

        feature_importance = {
            'ELA Analysis':        round(ela_score       * 0.40, 1),
            'Metadata Signals':    round(meta_score      * 0.35, 1),
            'Copy-Move Detection': round(copy_move_score * 0.15, 1),
            'Noise Inconsistency': round(noise_score     * 0.10, 1)
        }

        return round(final_score, 2), round(confidence, 2), feature_importance
