"""
REST API Routes for AJAX / programmatic access
"""
from flask import Blueprint, jsonify, request
from app.models import ForensicCase, ForensicImage
from app import db

api = Blueprint('api', __name__)


@api.route('/cases', methods=['GET'])
def get_cases():
    cases = ForensicCase.query.order_by(ForensicCase.created_at.desc()).all()
    return jsonify([c.to_dict() for c in cases])


@api.route('/case/<int:case_id>', methods=['GET'])
def get_case(case_id):
    case = ForensicCase.query.get_or_404(case_id)
    data = case.to_dict()
    data['images'] = [img.to_dict() for img in case.images]
    return jsonify(data)


@api.route('/image/<int:image_id>', methods=['GET'])
def get_image_result(image_id):
    img = ForensicImage.query.get_or_404(image_id)
    data = img.to_dict()
    data['metadata'] = img.image_metadata
    data['ela_results'] = img.ela_results
    data['feature_importance'] = img.feature_importance
    return jsonify(data)


@api.route('/stats', methods=['GET'])
def get_stats():
    total = ForensicImage.query.count()
    authentic = ForensicImage.query.filter_by(verdict='AUTHENTIC').count()
    suspicious = ForensicImage.query.filter_by(verdict='SUSPICIOUS').count()
    forged = ForensicImage.query.filter_by(verdict='FORGED').count()
    return jsonify({
        'total_images': total,
        'authentic': authentic,
        'suspicious': suspicious,
        'forged': forged,
        'forgery_rate': round((forged / total * 100) if total > 0 else 0, 1)
    })


@api.route('/case/<int:case_id>', methods=['DELETE'])
def delete_case(case_id):
    case = ForensicCase.query.get_or_404(case_id)
    db.session.delete(case)
    db.session.commit()
    return jsonify({'message': 'Case deleted successfully'})
