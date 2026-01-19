
from google import genai
import os

# Use the latest key
API_KEY = "AIzaSyD3nUKIMqVdIOFvnunN-iqxiOtec2WBVTE"
client = genai.Client(api_key=API_KEY)

candidates = [
    "gemini-2.0-flash",
    "gemini-2.0-flash-lite-preview-02-05",
    "gemini-1.5-flash",
    "gemini-1.5-flash-latest",
    "gemini-1.5-pro",
    "gemini-1.5-pro-latest",
    "gemini-1.0-pro",
    "gemini-pro" 
]

print(f"Testing models with API key: {API_KEY[:10]}...")

for model in candidates:
    print(f"\n--- Testing {model} ---")
    try:
        response = client.models.generate_content(
            model=model,
            contents="Hello"
        )
        print(f"SUCCESS with {model}!")
        print(f"Response: {response.text}")
        
        # If we find a working one, update the app immediately
        print(f"Updating gemini_report_generator.py to use {model}...")
        with open('gemini_report_generator.py', 'r') as f:
            content = f.read()
            
        import re
        new_content = re.sub(r'self\.model_name = ".*?"', f'self.model_name = "{model}"', content)
        
        with open('gemini_report_generator.py', 'w') as f:
            f.write(new_content)
            
        print("File updated!")
        break
        
    except Exception as e:
        print(f"Failed: {e}")
