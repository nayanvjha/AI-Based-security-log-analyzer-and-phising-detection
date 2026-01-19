#!/usr/bin/env python3
"""
CLI Test for Gemini API - Find a working model
"""
import google.generativeai as genai

# API Key from app.py
API_KEY = "AIzaSyD3nUKIMqVdIOFvnunN-iqxiOtec2WBVTE"

print(f"Testing with API key: {API_KEY[:15]}...")
print("=" * 60)

# Configure
genai.configure(api_key=API_KEY)

# List available models
print("\n1. Listing all available models...")
try:
    for m in genai.list_models():
        if 'generateContent' in m.supported_generation_methods:
            print(f"   ✓ {m.name}")
except Exception as e:
    print(f"   ✗ Error listing models: {e}")

# Test specific models
print("\n2. Testing specific models...")
test_models = [
    'gemini-1.5-flash',
    'gemini-1.5-flash-latest',
    'gemini-1.5-pro',
    'gemini-1.5-pro-latest', 
    'gemini-pro',
    'gemini-1.0-pro',
    'models/gemini-1.5-flash',
    'models/gemini-pro'
]

working_model = None

for model_name in test_models:
    print(f"\n   Testing: {model_name}")
    try:
        model = genai.GenerativeModel(model_name)
        response = model.generate_content("Say hello")
        print(f"   ✓ SUCCESS! Response: {response.text[:50]}...")
        working_model = model_name
        break
    except Exception as e:
        error_msg = str(e)
        if len(error_msg) > 100:
            error_msg = error_msg[:100] + "..."
        print(f"   ✗ Failed: {error_msg}")

print("\n" + "=" * 60)
if working_model:
    print(f"\n✓ FOUND WORKING MODEL: {working_model}")
    print(f"\nUpdate gemini_report_generator.py line 17 to:")
    print(f"    self.model = genai.GenerativeModel('{working_model}')")
else:
    print("\n✗ NO WORKING MODEL FOUND")
    print("   Possible issues:")
    print("   - API key quota exhausted")
    print("   - API key invalid or expired")
    print("   - Regional restrictions")
