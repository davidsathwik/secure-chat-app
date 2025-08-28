# Secure Chat (E2E example)

## Quick local run

```bash
python -m venv venv
source venv/bin/activate   # or venv\Scripts\activate on Windows
pip install -r requirements.txt

# Generate identities locally (do NOT commit keys/)
python keygen.py alice
python keygen.py bob

# Copy example registry and ensure it contains public keys
cp registry.json.example registry.json
# (Edit registry.json locally if needed, OR let keygen.py update it locally)

# Run relay server
python server.py 0.0.0.0 5678

# In two terminals run clients:
python client.py localhost 5678 alice bob
python client.py localhost 5678 bob alice
