from cryptography.fernet import Fernet, MultiFernet
from dotenv import load_dotenv
import os

load_dotenv()

def initialize_encryption() -> MultiFernet:
    keys = [key.strip() for key in os.getenv("CREDENTIALS_ENCRYPTION_KEYS", "").split(",") if key.strip()]

    if not keys:
        raise RuntimeError("CREDENTIALS_ENCRYPTION_KEYS is not configured")

    return MultiFernet([Fernet(key) for key in keys])
