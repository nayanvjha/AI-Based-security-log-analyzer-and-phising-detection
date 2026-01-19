import pickle
import numpy as np
import xml.etree.ElementTree as ET
from collections import Counter

from Evtx.Evtx import Evtx
import os
import sys

# ================= LOAD TRAINED MODEL ================= #
MODEL_PATH = "behavior_model.pkl"

with open(MODEL_PATH, "rb") as f:
    model = pickle.load(f)

EVENT_IDS = model["event_ids"]
scaler = model["scaler"]
pca = model["pca"]
centroid = model.get("centroid")
anomaly_threshold = model.get("anomaly_threshold")
event_id_file_counts = model.get("event_id_file_counts")

# ================= EVTX PARSING ================= #
def extract_event_ids_from_evtx(evtx_path):
    """
    Parses EVTX and returns a list of Event IDs
    """
    event_ids = []

    # Basic file checks
    if not os.path.exists(evtx_path):
        print(f"[!] EVTX path does not exist: {evtx_path}")
        return event_ids

    try:
        size = os.path.getsize(evtx_path)
        print(f"[+] EVTX file: {evtx_path} (size={size} bytes)")
    except Exception:
        print(f"[+] EVTX file: {evtx_path}")

    try:
        with Evtx(evtx_path) as log:
            rec_count = 0
            found = 0
            for record in log.records():
                rec_count += 1
                eid_added = False
                # First attempt: direct accessor
                try:
                    eid = record.event_id()
                    if eid is not None:
                        try:
                            event_ids.append(int(eid))
                            eid_added = True
                            found += 1
                        except Exception:
                            pass
                except Exception:
                    pass

                # Fallback: parse record XML for EventID element
                if not eid_added:
                    try:
                        xml = None
                        try:
                            xml = record.xml()
                        except Exception:
                            try:
                                # some versions provide "record_xml"
                                xml = record.record_xml()
                            except Exception:
                                xml = None

                        if xml:
                            try:
                                root = ET.fromstring(xml)
                                for elem in root.iter():
                                    if elem.tag.endswith('EventID') and elem.text:
                                        try:
                                            event_ids.append(int(elem.text))
                                            eid_added = True
                                            found += 1
                                            break
                                        except Exception:
                                            continue
                            except Exception as e:
                                # XML parse error for this record
                                print(f"[!] Failed parsing record XML: {e}")
                    except Exception:
                        pass

            print(f"[+] Parsed {rec_count} records from EVTX, found {found} EventIDs")
    except Exception as e:
        print(f"[!] Exception while parsing EVTX: {e}")

    return event_ids

# ================= BUILD BEHAVIOR VECTOR ================= #
def build_behavior_vector(evtx_path):
    """
    Converts EVTX file into a PCA-transformed behavior vector
    """
    event_ids = extract_event_ids_from_evtx(evtx_path)

    if not event_ids:
        raise ValueError("No events found in EVTX file")

    total_events = len(event_ids)
    counter = Counter(event_ids)

    # Build frequency vector aligned to training Event IDs
    vector = []
    for eid in EVENT_IDS:
        vector.append(counter.get(eid, 0) / total_events)

    X = np.array(vector).reshape(1, -1)

    # Apply same scaling and PCA
    X_scaled = scaler.transform(X)
    X_pca = pca.transform(X_scaled)

    return X_pca

# ================= CLI TEST ================= #
if __name__ == "__main__":
    # allow passing path on command line
    if len(sys.argv) > 1:
        evtx_file = sys.argv[1]
    else:
        evtx_file = "DE_remote_eventlog_svc_crash_byt3bl33d3r_sysmon_17_1_3.evtx"

    print(f"[+] Testing EVTX: {evtx_file}")
    embedding = None
    try:
        embedding = build_behavior_vector(evtx_file)
    except ValueError as e:
        print(f"[!] {e}")
        sys.exit(1)

    print("[+] Behavior vector shape:", embedding.shape)
    print("[+] Vector preview:", embedding[0])

    # Show which Event IDs the model expects (and file counts if available)
    print(f"[+] Model uses {len(EVENT_IDS)} Event IDs")
    if event_id_file_counts:
        print("[+] Event IDs with training file counts:")
        for i, eid in enumerate(EVENT_IDS):
            cnt = event_id_file_counts.get(str(eid), event_id_file_counts.get(eid, "?"))
            print(f"    idx {i:03d}: EventID {eid} => {cnt} files")
    else:
        print("[+] Event IDs:")
        for i, eid in enumerate(EVENT_IDS):
            print(f"    idx {i:03d}: EventID {eid}")

    # Compute distance to centroid and decide anomaly
    if centroid is None or anomaly_threshold is None:
        print("[!] Model missing centroid or anomaly threshold; cannot score anomaly")
    else:
        dist = np.linalg.norm(embedding - centroid)
        print(f"[+] Distance to centroid: {dist:.6f}")
        print(f"[+] Anomaly threshold: {anomaly_threshold:.6f}")
        if dist > anomaly_threshold:
            print("[!] Anomaly detected: distance exceeds threshold")
        else:
            print("[+] Normal: distance within threshold")
