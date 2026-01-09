import bcrypt
from jose import JWTError, jwt
from datetime import datetime, timedelta
from cryptography.fernet import Fernet
from config import settings
import base64
import hashlib


def get_password_hash(password: str) -> str:
    """Хеширует пароль"""
    salt = bcrypt.gensalt()
    hashed = bcrypt.hashpw(password.encode('utf-8'), salt)
    return hashed.decode('utf-8')


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Проверяет пароль"""
    try:
        return bcrypt.checkpw(plain_password.encode('utf-8'), hashed_password.encode('utf-8'))
    except Exception:
        return False


def create_access_token(data: dict, expires_delta: timedelta = None):
    """Создает JWT токен"""
    to_encode = data.copy()
    if expires_delta:
        expire = datetime.utcnow() + expires_delta
    else:
        expire = datetime.utcnow() + timedelta(minutes=settings.access_token_expire_minutes)
    to_encode.update({"exp": expire})
    encoded_jwt = jwt.encode(to_encode, settings.secret_key, algorithm=settings.algorithm)
    return encoded_jwt


def verify_token(token: str):
    """Проверяет JWT токен"""
    try:
        payload = jwt.decode(token, settings.secret_key, algorithms=[settings.algorithm])
        return payload
    except JWTError:
        return None


def get_encryption_key() -> bytes:
    """Генерирует ключ шифрования на основе SECRET_KEY"""
    # Используем SECRET_KEY для генерации ключа шифрования
    key = hashlib.sha256(settings.secret_key.encode()).digest()
    return base64.urlsafe_b64encode(key)


def encrypt_data(data: str) -> str:
    """Шифрует данные (SSH ключи, пароли)"""
    key = get_encryption_key()
    f = Fernet(key)
    encrypted = f.encrypt(data.encode('utf-8'))
    return encrypted.decode('utf-8')


def decrypt_data(encrypted_data: str) -> str:
    """Расшифровывает данные"""
    try:
        key = get_encryption_key()
        f = Fernet(key)
        decrypted = f.decrypt(encrypted_data.encode('utf-8'))
        return decrypted.decode('utf-8')
    except Exception as e:
        raise ValueError(f"Failed to decrypt data: {e}")


def mask_password(password: str) -> str:
    """Маскирует пароль для отображения"""
    if not password:
        return ""
    if len(password) <= 4:
        return "*" * len(password)
    return password[:2] + "*" * (len(password) - 4) + password[-2:]


def mask_ssh_key(key: str) -> str:
    """Маскирует SSH ключ для отображения"""
    if not key:
        return ""
    lines = key.split('\n')
    if len(lines) <= 2:
        return "*" * 50
    # Показываем первую и последнюю строки, остальное маскируем
    result = [lines[0]]
    for line in lines[1:-1]:
        if line.strip():
            result.append("*" * min(len(line), 50))
    if len(lines) > 1:
        result.append(lines[-1])
    return '\n'.join(result)
