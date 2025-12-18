"""Test the full registration and authentication flow"""

from types import SimpleNamespace
import datetime

from app.main import app
from fastapi.testclient import TestClient


class DummyDoc:
    def __init__(self):
        self.data = None
        self.exists = False

    def get(self):
        return SimpleNamespace(exists=self.exists)

    def set(self, data):
        self.data = data
        self.exists = True
    
    def to_dict(self):
        return self.data


class DummyCollection:
    def __init__(self):
        self.docs = {}

    def document(self, doc_id):
        if doc_id not in self.docs:
            self.docs[doc_id] = DummyDoc()
        return self.docs[doc_id]


class DummyDB:
    def __init__(self):
        self._collections = {"auth_clients": DummyCollection()}

    def collection(self, name):
        return self._collections[name]


def test_full_registration_and_authentication():
    """Test the complete flow: register a client, then authenticate with the same credentials"""
    from app import secret_store, core, keys
    import sys
    
    # Mock secret store
    sys.modules['app.secret_store'].get_secret_value = lambda name: "admin-secret"
    
    # Mock Firestore
    dummy_db = DummyDB()
    
    # Patch the module-level functions
    original_get_firestore = core._get_firestore_client
    original_get_client_record = core._get_client_record
    
    def mock_get_firestore():
        return dummy_db
    
    def mock_get_client_record(client_id):
        doc = dummy_db.collection("auth_clients").document(client_id).get()
        if doc.exists:
            return doc.to_dict()
        return None
    
    core._get_firestore_client = mock_get_firestore
    core._get_client_record = mock_get_client_record
    
    # Generate test keys
    priv, pub = keys.generate_keypair()
    today_kid = datetime.date.today().strftime("%Y%m%d")
    keys.ensure_key_for_date = lambda date: today_kid
    keys.get_private_pem_for_date = lambda kid: priv
    
    try:
        client = TestClient(app)
        
        # Step 1: Register a new client
        register_data = {
            "client_id": "test-client",
            "client_secret": "my-super-secret-password",
            "status": "active",  # Set to active so we can authenticate immediately
            "scopes": "read,write",
        }
        headers = {"x-admin-token": "admin-secret"}
        
        print("Step 1: Registering client...")
        resp = client.post("/v1/admin/register", data=register_data, headers=headers)
        print(f"Registration response: {resp.status_code}")
        print(f"Registration data: {resp.json()}")
        assert resp.status_code == 200, f"Registration failed: {resp.text}"
        
        # Verify the client was stored correctly
        stored = dummy_db.collection("auth_clients").document("test-client").data
        print(f"\nStored client data:")
        print(f"  secret_hash: {stored.get('secret_hash')[:50]}...")
        print(f"  salt: {stored.get('salt')}")
        print(f"  status: {stored.get('status')}")
        print(f"  scopes: {stored.get('scopes')}")
        
        # Step 2: Try to authenticate with the same credentials
        print("\nStep 2: Authenticating with registered credentials...")
        token_data = {
            "client_id": "test-client",
            "client_secret": "my-super-secret-password",
        }
        
        resp = client.post("/token", data=token_data)
        print(f"Authentication response: {resp.status_code}")
        if resp.status_code != 200:
            print(f"Authentication error: {resp.text}")
        else:
            print(f"Authentication successful!")
            print(f"Token response: {resp.json()}")
        
        assert resp.status_code == 200, f"Authentication failed: {resp.text}"
        
        # Step 3: Try with wrong password
        print("\nStep 3: Testing with wrong password...")
        wrong_data = {
            "client_id": "test-client",
            "client_secret": "wrong-password",
        }
        resp = client.post("/token", data=wrong_data)
        print(f"Wrong password response: {resp.status_code}")
        assert resp.status_code == 401, "Should fail with wrong password"
        
        print("\n✓ All tests passed!")
        
    finally:
        # Restore original functions
        core._get_firestore_client = original_get_firestore
        core._get_client_record = original_get_client_record


if __name__ == "__main__":
    test_full_registration_and_authentication()
