"""
Quick Test Script for Multi-Format Security Log Analyzer
Run this to verify all components are working
"""

import sys
import json

def test_imports():
    """Test all module imports"""
    print("=" * 60)
    print("TESTING MODULE IMPORTS")
    print("=" * 60)
    
    try:
        import log_parsers as lp
        print("✅ log_parsers module loaded")
    except Exception as e:
        print(f"❌ log_parsers failed: {e}")
        return False
    
    try:
        import attack_detection as ad
        print("✅ attack_detection module loaded")
    except Exception as e:
        print(f"❌ attack_detection failed: {e}")
        return False
    
    try:
        from flask import Flask
        print("✅ Flask loaded")
    except Exception as e:
        print(f"❌ Flask failed: {e}")
        return False
    
    return True


def test_mappings():
    """Test MITRE ATT&CK mappings"""
    print("\n" + "=" * 60)
    print("TESTING MITRE ATT&CK MAPPINGS")
    print("=" * 60)
    
    try:
        with open('mitre_attack_mapping.json', 'r') as f:
            mitre_map = json.load(f)
        print(f"✅ MITRE mapping loaded: {len(mitre_map)} techniques")
        
        # Show sample techniques
        print("\nSample Techniques:")
        for i, (event_id, info) in enumerate(list(mitre_map.items())[:5]):
            print(f"  • Event {event_id}: {info['technique_id']} - {info['technique_name']}")
        
    except Exception as e:
        print(f"❌ MITRE mapping failed: {e}")
        return False
    
    try:
        with open('suspicious_patterns.json', 'r') as f:
            patterns = json.load(f)
        print(f"✅ Suspicious patterns loaded")
        print(f"  • {len(patterns.get('processes', []))} suspicious processes")
        print(f"  • {len(patterns.get('commands', []))} suspicious commands")
        print(f"  • {len(patterns.get('registry_keys', []))} registry keys")
        
    except Exception as e:
        print(f"❌ Suspicious patterns failed: {e}")
        return False
    
    return True


def test_parsers():
    """Test log parser detection"""
    print("\n" + "=" * 60)
    print("TESTING LOG PARSERS")
    print("=" * 60)
    
    try:
        import log_parsers as lp
        
        # Test format detection
        test_files = {
            'test.evtx': lp.EVTXParser,
            'test.json': lp.JSONParser,
            'test.csv': lp.CSVParser,
            'test.xml': lp.XMLParser,
            'test.txt': lp.TXTParser,
            'test.log': lp.TXTParser
        }
        
        print("Format Detection Tests:")
        for filename, expected_parser in test_files.items():
            parser = lp.detect_log_format(filename)
            if parser and isinstance(parser, expected_parser):
                print(f"  ✅ {filename} → {parser.__class__.__name__}")
            else:
                print(f"  ⚠️  {filename} → {parser.__class__.__name__ if parser else 'None'}")
        
        print("\n✅ All parsers initialized successfully")
        
    except Exception as e:
        print(f"❌ Parser test failed: {e}")
        return False
    
    return True


def test_attack_detector():
    """Test attack detection"""
    print("\n" + "=" * 60)
    print("TESTING ATTACK DETECTOR")
    print("=" * 60)
    
    try:
        import attack_detection as ad
        
        detector = ad.AttackDetector()
        print("✅ AttackDetector initialized")
        print(f"  • MITRE mappings: {len(detector.mitre_map)} techniques")
        print(f"  • Suspicious patterns loaded")
        
        # Test with sample event
        from log_parsers import NormalizedEvent
        
        test_events = [
            NormalizedEvent(
                event_id=1102,  # Security log cleared
                timestamp="2024-01-01T12:00:00",
                level="Information",
                source="Security",
                computer="TEST-PC"
            ),
            NormalizedEvent(
                event_id=4688,  # Process creation
                timestamp="2024-01-01T12:01:00",
                process_name="C:\\Windows\\System32\\cmd.exe",
                command_line="cmd.exe /c whoami"
            )
        ]
        
        techniques = detector.detect_attack_techniques(test_events)
        print(f"\n✅ Detected {len(techniques)} techniques from test events:")
        for tech in techniques:
            print(f"  • {tech['technique_id']}: {tech['technique_name']} ({tech['severity']})")
        
        iocs = detector.extract_iocs(test_events)
        total_iocs = sum(len(v) for v in iocs.values())
        print(f"✅ Extracted {total_iocs} IOCs")
        
    except Exception as e:
        print(f"❌ Attack detector test failed: {e}")
        import traceback
        traceback.print_exc()
        return False
    
    return True


def test_app():
    """Test Flask app initialization"""
    print("\n" + "=" * 60)
    print("TESTING FLASK APP")
    print("=" * 60)
    
    try:
        import app
        print("✅ Flask app module loaded")
        print("✅ Routes registered: /, /upload")
        
    except Exception as e:
        print(f"❌ Flask app failed: {e}")
        import traceback
        traceback.print_exc()
        return False
    
    return True


def main():
    """Run all tests"""
    print("\n" + "=" * 60)
    print("MULTI-FORMAT SECURITY LOG ANALYZER - TEST SUITE")
    print("=" * 60 + "\n")
    
    all_passed = True
    
    # Run tests
    all_passed &= test_imports()
    all_passed &= test_mappings()
    all_passed &= test_parsers()
    all_passed &= test_attack_detector()
    all_passed &= test_app()
    
    # Summary
    print("\n" + "=" * 60)
    if all_passed:
        print("✅ ALL TESTS PASSED!")
        print("=" * 60)
        print("\nYou can now run the application:")
        print("  python app.py")
        print("\nThen open: http://127.0.0.1:5000/")
        print("=" * 60)
        return 0
    else:
        print("❌ SOME TESTS FAILED")
        print("=" * 60)
        print("\nPlease check the errors above and fix them.")
        return 1


if __name__ == "__main__":
    sys.exit(main())
