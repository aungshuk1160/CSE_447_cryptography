import os
import json
from .crypto_logic import CustomRSA  # Assuming your RSA implementation is here
import os
from .crypto_logic import CustomRSA

class KeyManager:
    # Keys should be stored outside the web root if possible
    BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    KEY_FILE = os.path.join(BASE_DIR, 'system_keys.txt')
    KEY_PATH = 'keys/system_keys.json'


    @staticmethod
    def rotate_keys():
        """Generates new keys and would be used to re-encrypt DB records"""
        pub, priv = CustomRSA.generate_keys()
        with open(KeyManager.KEY_FILE, 'w') as f:
            f.write(f"{pub}|{priv}")
        return pub

    

    @classmethod
    def generate_and_save_keys(cls):
        """Generates new RSA keys and saves them to a secure local file."""
        public_key, private_key = CustomRSA.generate_keys()
        
        if not os.path.exists('keys'):
            os.makedirs('keys')
            
        key_data = {
            'public': public_key, # (e, n)
            'private': private_key, # (d, n)
            'version': 1
        }
        
        with open(cls.KEY_PATH, 'w') as f:
            json.dump(key_data, f)
        return public_key

    @classmethod
    def get_public_key(cls):
        with open(cls.KEY_PATH, 'r') as f:
            return json.load(f)['public']

    @classmethod
    def rotate_keys(cls, all_posts):
        """Logic for Key Rotation requirement."""
        # 1. Generate new keys
        # 2. Decrypt all posts with old keys
        # 3. Re-encrypt with new keys
        pass