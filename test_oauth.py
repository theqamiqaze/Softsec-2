import requests
from urllib.parse import urlparse, parse_qs

# Constants
CLIENT_ID = "YOUR_CLIENT_ID"
CLIENT_SECRET = "YOUR_CLIENT_SECRET"
REDIRECT_URI = "http://localhost:5000/callback"

# Step 1: Simulate getting the Authorization Code
auth_data = {
    'client_id': CLIENT_ID,
    'redirect_uri': REDIRECT_URI
}
resp = requests.post("http://localhost:5000/approve_auth", data=auth_data, allow_redirects=True)

# Extract auth_code from the final URL
code = parse_qs(urlparse(resp.url).query).get("code", [None])[0]
if not code:
    raise SystemExit(f"Did not receive an auth code. Final URL was: {resp.url}")

# Step 2: Exchange Authorization Code for Access Token
token_data = {
    'code': code,
    'redirect_uri': REDIRECT_URI,
    'client_id': CLIENT_ID,
    'client_secret': CLIENT_SECRET
}
token_resp = requests.post("http://localhost:5000/token", data=token_data)
token_resp.raise_for_status()
access_token = token_resp.json()['access_token']

# Step 3: Access Protected Resource
headers = {'Authorization': f"Bearer {access_token}"}
r = requests.get("http://localhost:5000/protected_resource", headers=headers)
r.raise_for_status()
print(r.text)