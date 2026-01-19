
from google import genai
import os

# Use the key from app.py
API_KEY = "AIzaSyDLqR2bZKsTJHRJBstU3l9L6atWr6wwq8s"
client = genai.Client(api_key=API_KEY)

# List of models to test (based on previous list_models.py output)
candidates = [
    "gemini-2.0-flash-lite",
    "gemini-2.0-flash-lite-preview-02-05",
    "gemini-2.0-flash-exp",
    "gemini-flash-latest",
    "gemini-1.5-flash", # Retrying just in case
    "gemini-1.5-flash-latest",
    "gemini-1.5-pro-latest",
    "gemini-pro",
    "gemini-2.5-flash"
]

print(f"Testing models with API key: {API_KEY[:10]}...")

for model in candidates:
    print(f"\nTesting {model}...")
    try:
        response = client.models.generate_content(
            model=model,
            contents="Hello, this is a test."
        )
        print(f"SUCCESS! Model {model} is working.")
        print(f"Response: {response.text}")
        
        # If success, update the file immediately
        print(f"Updating gemini_report_generator.py to use {model}...")
        
        # Read file
        with open('gemini_report_generator.py', 'r') as f:
            content = f.read()
        
        # Replace model
        import re
        new_content = re.sub(r'self\.model_name = ".*?"', f'self.model_name = "{model}"', content)
        
        with open('gemini_report_generator.py', 'w') as f:
            f.write(new_content)
            
        print("File updated. Please restart app.py")
        break
        
    except Exception as e:
        print(f"Failed: {e}")
