from flask import Flask, render_template, request, jsonify
import tempfile
import os
import numpy as np
from collections import Counter

# Import new multi-format modules
import log_parsers as lp
import attack_detection as ad

# Gemini API Key (stored securely in backend)
GEMINI_API_KEY = "AIzaSyD3nUKIMqVdIOFvnunN-iqxiOtec2WBVTE"

app = Flask(__name__)


def build_timeline_from_events(events, max_items=10000):
    """Build timeline visualization data from normalized events"""
    items = []
    
    for i, event in enumerate(events[:max_items]):
        if event.timestamp:
            # Determine severity color
            severity_colors = {
                'critical': '#dc3545',
                'high': '#fd7e14',
                'medium': '#ffc107',
                'low': '#0dcaf0',
                'info': '#6c757d'
            }
            
            # Check if this is a suspicious event
            event_id_str = str(event.event_id) if event.event_id else ''
            color = severity_colors.get('info')
            
            items.append({
                'id': i,
                'start': event.timestamp,
                'content': f"Event {event.event_id}" if event.event_id else "Event",
                'event_id': event.event_id,
                'className': f'event-{event.level.lower() if event.level else "info"}',
                'title': event.message[:200] if event.message else ''
            })
    
    return items


@app.route('/')
def index():
    return render_template('index.html')


@app.route('/upload', methods=['POST'])
def upload():
    """Enhanced upload endpoint with multi-format support"""
    if 'logfile' not in request.files:
        return jsonify({'error': 'no file part'}), 400

    f = request.files['logfile']
    if f.filename == '':
        return jsonify({'error': 'no selected file'}), 400

    # Determine file extension
    file_ext = os.path.splitext(f.filename)[1].lower()
    
    # Save to temp file with appropriate extension
    tmp = tempfile.NamedTemporaryFile(delete=False, suffix=file_ext)
    
    try:
        f.save(tmp.name)
        tmp.flush()
        tmp.close()

        # STEP 1: Parse log file (multi-format)
        try:
            events, log_format = lp.parse_log_file(tmp.name, max_events=50000)
            print(f"[+] Parsed {len(events)} events from {log_format} format")
        except Exception as e:
            return jsonify({'error': f'failed to parse log file: {e}'}), 500

        if not events:
            return jsonify({'error': 'no events found in log file'}), 400

        # STEP 2: Build behavior vector for ML anomaly detection (if model available)
        distance = None
        threshold = None
        is_anomaly = None
        ml_available = False
        
        # Try to load and use the new ML model
        try:
            import pickle
            with open('behavior_model.pkl', 'rb') as f:
                model_data = pickle.load(f)
            
            model = model_data.get('model')
            scaler = model_data.get('scaler')
            pca = model_data.get('pca')
            trained_event_ids = model_data.get('event_ids', [])  # Get the event IDs model was trained on
            model_type = model_data.get('model_type', 'Unknown')
            
            print(f"[+] ML Model loaded: {model_type}")
            print(f"[+] Expected features: {len(trained_event_ids)}")
            
            if model and scaler and pca and trained_event_ids:
                # Extract event IDs from uploaded file
                event_ids = lp.extract_event_ids(events)
                if event_ids and len(event_ids) >= 10:  # Need at least 10 events for ML
                    # Build frequency vector using TRAINED event IDs
                    total_events = len(event_ids)
                    counter = Counter(event_ids)
                    
                    # Build feature vector matching training data
                    vector = []
                    for eid in trained_event_ids:  # Use model's event IDs!
                        vector.append(counter.get(eid, 0) / total_events)
                    
                    # NEW: Add metadata features used in v3 training
                    diversity = len(set(event_ids)) / total_events
                    total_norm = min(total_events / 100, 10)
                    
                    # Suspicious indicators matching train_practical.py
                    suspicious_ids = [10, 11, 13, 4688, 4720, 4732, 4104]
                    susp_count = sum(counter.get(eid, 0) for eid in suspicious_ids)
                    susp_ratio = susp_count / total_events
                    
                    vector.extend([diversity, total_norm, susp_ratio])
                    
                    X = np.array(vector).reshape(1, -1)
                    print(f"[+] Feature vector shape: {X.shape}")
                    
                    # Transform
                    X_scaled = scaler.transform(X)
                    X_pca = pca.transform(X_scaled)
                    
                    # Predict
                    if hasattr(model, 'predict_proba'):
                        # Random Forest /Classifier
                        y_pred = model.predict(X_pca)
                        y_pred_proba = model.predict_proba(X_pca)
                        
                        # Get attack probability
                        attack_prob = y_pred_proba[0][1] if y_pred_proba.shape[1] > 1 else 0.0
                        is_anomaly = bool(y_pred[0] == 1)
                        distance = float(attack_prob * 10)  # Scale to 0-10 for display
                        threshold = 5.0  # 50% threshold
                        ml_available = True
                        print(f"[+] ML Prediction: {'ANOMALY' if is_anomaly else 'NORMAL'} (prob={attack_prob:.3f})")
                    elif hasattr(model, 'decision_function'):
                        # Isolation Forest
                        y_pred = model.predict(X_pca)
                        decision = model.decision_function(X_pca)
                        
                        is_anomaly = bool(y_pred[0] == -1)
                        # Convert decision function to distance-like metric
                        distance = float(-decision[0])
                        threshold = 0.0
                        ml_available = True
                        print(f"[+] ML Prediction: {'ANOMALY' if is_anomaly else 'NORMAL'} (distance={distance:.3f})")
                    else:
                        print(f"[!] Unknown model type: {model_type}")
                else:
                    print(f"[!] Insufficient events for ML: {len(event_ids) if event_ids else 0} (need 10+)")
                        
        except FileNotFoundError:
            print(f"[!] Model file not found: behavior_model.pkl")
        except Exception as e:
            print(f"[!] ML model loading error: {e}")
            import traceback
            traceback.print_exc()

        # STEP 3: Perform attack detection analysis with ML context
        try:
            analysis = ad.analyze_events(events, is_anomaly, distance, threshold)
        except Exception as e:
            print(f"[!] Attack analysis error: {e}")
            analysis = {
                'detected_techniques': [],
                'iocs': {},
                'threat_score': {'score': 0, 'severity': 'info'},
                'lateral_movement': [],
                'persistence': [],
                'credential_access': [],
                'attack_scenarios': []
            }

        # STEP 4: Build timeline
        timeline = build_timeline_from_events(events, max_items=10000)

        # STEP 5: Top event counts
        event_ids = lp.extract_event_ids(events)
        cnt = Counter(event_ids)
        top_events = [{'event_id': k, 'count': v} for k, v in cnt.most_common(20)]

        # STEP 6: Compile response
        resp = {
            # Original fields
            'distance': distance,
            'threshold': threshold,
            'is_anomaly': is_anomaly,
            'ml_available': ml_available,
            'top_events': top_events,
            'timeline': timeline,
            
            # New enhanced fields
            'log_format': log_format,
            'total_events': len(events),
            'detected_techniques': analysis['detected_techniques'],
            'iocs': analysis['iocs'],
            'threat_score': analysis['threat_score'],
            'lateral_movement': analysis['lateral_movement'],
            'persistence': analysis['persistence'],
            'credential_access': analysis['credential_access'],
            'attack_scenarios': analysis['attack_scenarios']
        }
        
        # Store analysis data globally for report generation
        global last_analysis_data
        last_analysis_data = resp

        return jsonify(resp)

    except Exception as e:
        import traceback
        traceback.print_exc()
        return jsonify({'error': f'unexpected error: {str(e)}'}), 500
    
    finally:
        try:
            if os.path.exists(tmp.name):
                os.unlink(tmp.name)
        except Exception:
            pass


# Global variable to store last analysis for report generation
last_analysis_data = {}


@app.route('/generate-report', methods=['POST'])
def generate_report():
    """Generate forensic report using Gemini AI"""
    try:
        data = request.get_json() if request.get_json() else {}
        
        # Use backend API key (secure)
        api_key = GEMINI_API_KEY
        
        # Get analysis data (either from request or last stored analysis)
        analysis_data = data.get('analysis_data')
        if not analysis_data:
            if not last_analysis_data:
                return jsonify({'error': 'No analysis data available. Please run an analysis first.'}), 400
            analysis_data = last_analysis_data
        
        # Import and generate report
        from gemini_report_generator import generate_forensic_report
        
        report = generate_forensic_report(analysis_data, api_key)
        
        # Store report for PDF generation
        global last_generated_report
        last_generated_report = report
        
        return jsonify({
            'success': True,
            'report': report
        })
    
    except Exception as e:
        import traceback
        traceback.print_exc()
        return jsonify({'error': f'Failed to generate report: {str(e)}'}), 500


@app.route('/download-report-pdf', methods=['POST'])
def download_report_pdf():
    """Download the generated report as PDF"""
    try:
        from flask import send_file
        from pdf_report_generator import generate_pdf_report
        
        # Get report data from request or use last generated
        data = request.get_json()
        report_data = data.get('report_data')
        
        if not report_data:
            if 'last_generated_report' not in globals():
                return jsonify({'error': 'No report available. Please generate a report first.'}), 400
            report_data = last_generated_report
        
        # Generate PDF
        pdf_buffer = generate_pdf_report(report_data)
        
        # Create filename with timestamp
        from datetime import datetime
        filename = f"Forensic_Report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf"
        
        return send_file(
            pdf_buffer,
            mimetype='application/pdf',
            as_attachment=True,
            download_name=filename
        )
    
    except Exception as e:
        import traceback
        traceback.print_exc()
        return jsonify({'error': f'Failed to generate PDF: {str(e)}'}), 500


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=True)
