from sqlalchemy import Column, Integer, String, Boolean, DateTime, ForeignKey, Text, JSON
from sqlalchemy.orm import relationship
from sqlalchemy.sql import func
from database import Base


class User(Base):
    __tablename__ = "users"
    
    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(50), unique=True, index=True, nullable=False)
    email = Column(String(100), unique=True, index=True, nullable=False)
    password_hash = Column(String(255), nullable=False)
    is_admin = Column(Boolean, default=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), onupdate=func.now())


class Host(Base):
    __tablename__ = "hosts"
    
    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(100), nullable=False)
    hostname = Column(String(255), nullable=False)
    ip_address = Column(String(45))  # IPv4 или IPv6
    port = Column(Integer, default=22)
    description = Column(Text)
    is_active = Column(Boolean, default=True)
    
    # Связи с методами аутентификации
    ssh_key_id = Column(Integer, ForeignKey("ssh_keys.id"), nullable=True)
    host_credential_id = Column(Integer, ForeignKey("host_credentials.id"), nullable=True)
    
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), onupdate=func.now())
    
    # Связи
    ssh_key = relationship("SSHKey", foreign_keys=[ssh_key_id])
    host_credential = relationship("HostCredential", foreign_keys=[host_credential_id])
    playbook_executions = relationship("PlaybookExecution", back_populates="host")


class SSHKey(Base):
    __tablename__ = "ssh_keys"
    
    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(100), nullable=False)
    description = Column(Text)
    
    # Зашифрованный приватный ключ
    encrypted_private_key = Column(Text, nullable=False)
    
    # Публичный ключ (не зашифрован, для отображения)
    public_key = Column(Text)
    
    # Пароль для ключа (если есть, зашифрован)
    encrypted_passphrase = Column(Text, nullable=True)
    
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), onupdate=func.now())
    created_by_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    
    # Связи
    created_by = relationship("User")
    hosts = relationship("Host", foreign_keys="Host.ssh_key_id")


class HostCredential(Base):
    __tablename__ = "host_credentials"
    
    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(100), nullable=False)
    username = Column(String(100), nullable=False)
    
    # Зашифрованный пароль
    encrypted_password = Column(Text, nullable=False)
    
    description = Column(Text)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), onupdate=func.now())
    created_by_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    
    # Связи
    created_by = relationship("User")
    hosts = relationship("Host", foreign_keys="Host.host_credential_id")


class Playbook(Base):
    __tablename__ = "playbooks"
    
    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(200), nullable=False)
    description = Column(Text)
    
    # Путь к файлу playbook
    file_path = Column(String(500), nullable=False)
    
    # Дополнительные переменные для playbook (JSON)
    extra_vars = Column(JSON, nullable=True)
    
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), onupdate=func.now())
    created_by_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    
    # Связи
    created_by = relationship("User")
    executions = relationship("PlaybookExecution", back_populates="playbook")


class PlaybookExecution(Base):
    __tablename__ = "playbook_executions"
    
    id = Column(Integer, primary_key=True, index=True)
    playbook_id = Column(Integer, ForeignKey("playbooks.id"), nullable=True)
    host_id = Column(Integer, ForeignKey("hosts.id"), nullable=True)
    
    # Статус выполнения
    status = Column(String(50), default="pending")  # pending, running, success, failed, cancelled
    
    # Результаты выполнения
    output = Column(Text)
    error_message = Column(Text)
    
    # Время выполнения
    started_at = Column(DateTime(timezone=True))
    finished_at = Column(DateTime(timezone=True))
    duration_seconds = Column(Integer)
    
    # Кто запустил
    executed_by_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    
    # Связи
    playbook = relationship("Playbook", back_populates="executions")
    host = relationship("Host", back_populates="playbook_executions")
    executed_by = relationship("User")


class Settings(Base):
    __tablename__ = "settings"
    
    id = Column(Integer, primary_key=True, index=True)
    
    # SSL настройки
    ssl_enabled = Column(Boolean, default=False)
    ssl_cert_path = Column(String(500), nullable=True)  # Путь к .crt файлу
    ssl_key_path = Column(String(500), nullable=True)    # Путь к .key файлу
    
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), onupdate=func.now())
