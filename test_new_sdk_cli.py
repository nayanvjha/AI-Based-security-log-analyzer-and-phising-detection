"""
Test using the NEW google-genai SDK properly
"""
from google import genai
from google.genai import types

# API Key
API_KEY = "AIzaSyD3nUKIMqVdIOFvnunN-iqxiOtec2WBVTE"

print(f"Testing NEW SDK with API key: {API_KEY[:15]}...")
print("=" * 60)

client = genai.Client(api_key=API_KEY)

# Test models from the documentation
test_models = [
    "gemini-3-flash-preview",  # From the documentation you provided
    "gemini-2.5-flash",
    "gemini-2.0-flash",
    "gemini-1.5-flash",
]

working_model = None

for model_name in test_models:
    print(f"\nTesting: {model_name}")
    try:
        response = client.models.generate_content(
            model=model_name,
            contents="Say hello",
            config=types.GenerateContentConfig(
                thinking_config=types.ThinkingConfig(thinking_budget=0)  # Disable thinking
            )
        )
        print(f"✓ SUCCESS! Response: {response.text[:50]}...")
        working_model = model_name
        break
    except Exception as e:
        error_msg = str(e)
        if len(error_msg) > 100:
            error_msg = error_msg[:100] + "..."
        print(f"✗ Failed: {error_msg}")

print("\n" + "=" * 60)
if working_model:
    print(f"\n✓ FOUND WORKING MODEL: {working_model}")
    print(f"\nThis model works with the NEW SDK!")
else:
    print("\n✗ NO WORKING MODEL FOUND with new SDK either")
