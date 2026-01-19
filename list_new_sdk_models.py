
from google import genai
import os

# Use the latest key
API_KEY = "AIzaSyD3nUKIMqVdIOFvnunN-iqxiOtec2WBVTE"
client = genai.Client(api_key=API_KEY)

print("Listing models available to new SDK...")
try:
    # The new SDK might have a different way to list, but usually client.models.list()
    # Based on docs, it might be client.models.list() or similar. 
    # Let's try standard iteration.
    for model in client.models.list():
        print(f"Model: {model.name}")
        print(f"  - Supported methods: {model.supported_generation_methods}")
except Exception as e:
    print(f"Error listing models: {e}")

print("\nDirect test of gemini-1.5-flash:")
try:
    response = client.models.generate_content(
        model="gemini-1.5-flash",
        contents="Test"
    )
    print("gemini-1.5-flash WORKED")
except Exception as e:
    print(f"gemini-1.5-flash failed: {e}")

print("\nDirect test of gemini-1.5-pro:")
try:
    response = client.models.generate_content(
        model="gemini-1.5-pro",
        contents="Test"
    )
    print("gemini-1.5-pro WORKED")
except Exception as e:
    print(f"gemini-1.5-pro failed: {e}")
