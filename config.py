from pydantic_settings import BaseSettings
from typing import Optional
import os


class Settings(BaseSettings):
    # Основные настройки
    secret_key: str = "your-secret-key-change-this-in-production-ansible-web"
    algorithm: str = "HS256"
    access_token_expire_minutes: int = 30
    
    # База данных PostgreSQL
    postgres_host: str = "db"
    postgres_port: int = 5432
    postgres_user: str = "postgres"
    postgres_password: str = "postgres"
    postgres_db: str = "ansible_web"
    
    # URL базы данных
    @property
    def database_url(self) -> str:
        return f"postgresql+asyncpg://{self.postgres_user}:{self.postgres_password}@{self.postgres_host}:{self.postgres_port}/{self.postgres_db}"
    
    # Настройки приложения
    app_name: str = "Ansible Playbook Manager"
    app_version: str = "1.0.0"
    debug: bool = True
    
    # Порт сервера
    server_port: int = 8000
    server_host: str = "0.0.0.0"
    
    # Пути для Ansible
    playbooks_dir: str = "/app/playbooks"
    ansible_config_dir: str = "/app/ansible_config"
    ssh_keys_dir: str = "/app/ssh_keys"
    
    class Config:
        env_file = ".env"
        case_sensitive = False


# Создаем экземпляр настроек
settings = Settings()
