import sys
sys.path.insert(0, '.')
import log_parsers as lp
import pickle
import numpy as np
from collections import Counter

# Load model
model_data = pickle.load(open('behavior_model.pkl', 'rb'))
model = model_data['model']
scaler = model_data['scaler']
pca = model_data['pca']
trained_ids = model_data['event_ids']

print("="*60)
print("Testing Demo Files for ML ANOMALY Detection")
print("="*60)

demo_files = [
    ('etw_rpc_zerologon.evtx', 'Zerologon Attack'),
    ('DE_1102_security_log_cleared.evtx', 'Log Clearing'),
    ('CA_PetiPotam_etw_rpc_efsr_5_6.evtx', 'PetiPotam'),
    ('LM_5145_Remote_FileCopy.evtx', 'Remote File Copy'),
]

for filename, desc in demo_files:
    try:
        filepath = f'DEMO_FILES_FOR_JUDGES\\{filename}'
        events, _ = lp.parse_log_file(filepath, max_events=1000)
        event_ids = lp.extract_event_ids(events)
        
        if len(event_ids) < 10:
            print(f"\n{desc}: SKIP (only {len(event_ids)} events)")
            continue
            
        # Build vector
        counter = Counter(event_ids)
        vector = [counter.get(eid, 0) / len(event_ids) for eid in trained_ids]
        X = np.array(vector).reshape(1, -1)
        
        # Predict
        X_scaled = scaler.transform(X)
        X_pca = pca.transform(X_scaled)
        pred = model.predict(X_pca)
        decision = model.decision_function(X_pca)
        
        is_anomaly = pred[0] == -1
        distance = -decision[0]
        
        print(f"\n{desc} ({filename})")
        print(f"  Events: {len(events)}")
        print(f"  Top Event IDs: {dict(Counter(event_ids).most_common(3))}")
        print(f"  ML Prediction: {'✅ ANOMALY' if is_anomaly else '❌ NORMAL'}")
        print(f"  Distance: {distance:.6f}")
        
        if is_anomaly:
            print(f"  🎯 THIS FILE WILL SHOW ML ANOMALY!")
            
    except Exception as e:
        print(f"\n{desc}: ERROR - {e}")

print("\n" + "="*60)
print("Use files marked with ✅ ANOMALY for demo!")
print("="*60)
