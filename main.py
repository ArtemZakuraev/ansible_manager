"""
Главный модуль Ansible Web Interface
"""
from fastapi import FastAPI, Request
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from fastapi.middleware.cors import CORSMiddleware
from contextlib import asynccontextmanager
import os
import logging

from database import engine, async_session_maker
from models import Base, User, Settings
from web_routes import router as web_router
from config import settings
from utils import get_password_hash
import asyncio

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """
    Управление жизненным циклом приложения
    """
    # Startup
    try:
        logger.info("=" * 60)
        logger.info(f"{settings.app_name} v{settings.app_version}")
        logger.info("=" * 60)
        
        # Создаем директории
        os.makedirs("static/uploads", exist_ok=True)
        os.makedirs("templates", exist_ok=True)
        os.makedirs(settings.playbooks_dir, exist_ok=True)
        os.makedirs(settings.ansible_config_dir, exist_ok=True)
        os.makedirs(settings.ssh_keys_dir, exist_ok=True)
        logger.info("[OK] Directories created")
        
        # Проверяем и создаем базу данных
        try:
            async with engine.begin() as conn:
                # Создаем таблицы
                await conn.run_sync(Base.metadata.create_all)
            
            logger.info("[OK] Database tables created/verified")
            
            # Добавляем колонки для SSL настроек в settings, если их нет (миграция)
            try:
                from sqlalchemy import text
                async with engine.begin() as conn:
                    # Проверяем существование таблицы settings
                    result = await conn.execute(text("""
                        SELECT EXISTS (
                            SELECT 1
                            FROM information_schema.tables
                            WHERE table_name = 'settings'
                        );
                    """))
                    if not result.scalar():
                        # Создаем таблицу settings
                        await conn.execute(text("""
                            CREATE TABLE settings (
                                id SERIAL PRIMARY KEY,
                                ssl_enabled BOOLEAN DEFAULT FALSE,
                                ssl_cert_path VARCHAR(500),
                                ssl_key_path VARCHAR(500),
                                created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
                                updated_at TIMESTAMP WITH TIME ZONE
                            );
                        """))
                        logger.info("[OK] Created settings table")
                    else:
                        # Проверяем и добавляем колонки, если их нет
                        result = await conn.execute(text("""
                            SELECT column_name 
                            FROM information_schema.columns 
                            WHERE table_name='settings' AND column_name='ssl_enabled'
                        """))
                        if result.scalar() is None:
                            await conn.execute(text("ALTER TABLE settings ADD COLUMN ssl_enabled BOOLEAN DEFAULT FALSE"))
                            logger.info("[OK] Added ssl_enabled column to settings table")
                        
                        result = await conn.execute(text("""
                            SELECT column_name 
                            FROM information_schema.columns 
                            WHERE table_name='settings' AND column_name='ssl_cert_path'
                        """))
                        if result.scalar() is None:
                            await conn.execute(text("ALTER TABLE settings ADD COLUMN ssl_cert_path VARCHAR(500)"))
                            logger.info("[OK] Added ssl_cert_path column to settings table")
                        
                        result = await conn.execute(text("""
                            SELECT column_name 
                            FROM information_schema.columns 
                            WHERE table_name='settings' AND column_name='ssl_key_path'
                        """))
                        if result.scalar() is None:
                            await conn.execute(text("ALTER TABLE settings ADD COLUMN ssl_key_path VARCHAR(500)"))
                            logger.info("[OK] Added ssl_key_path column to settings table")
                        
                        logger.info("[OK] Settings table verified")
            except Exception as e:
                logger.warning(f"[WARNING] Could not create/update settings table: {e}")
            
            # Создаем настройки по умолчанию, если их нет
            try:
                async with async_session_maker() as session:
                    from sqlalchemy import select
                    result = await session.execute(select(Settings))
                    app_settings = result.scalar_one_or_none()
                    if not app_settings:
                        app_settings = Settings(
                            ssl_enabled=False,
                            ssl_cert_path=None,
                            ssl_key_path=None
                        )
                        session.add(app_settings)
                        await session.commit()
                        logger.info("[OK] Default settings created")
                    else:
                        logger.info("[OK] Settings already exist")
            except Exception as e:
                logger.warning(f"[WARNING] Could not create/check settings: {e}")
            
            # Создаем администратора по умолчанию, если его нет
            try:
                async with async_session_maker() as session:
                    from sqlalchemy import select
                    result = await session.execute(select(User).where(User.username == "admin"))
                    admin = result.scalar_one_or_none()
                    
                    if not admin:
                        admin = User(
                            username="admin",
                            email="admin@example.com",
                            password_hash=get_password_hash("admin123"),
                            is_admin=True
                        )
                        session.add(admin)
                        await session.commit()
                        logger.info("[OK] Default admin created (admin / admin123)")
                    else:
                        logger.info("[OK] Admin user exists")
                        # Проверяем, что пароль правильный (обновляем если нужно)
                        from utils import verify_password
                        try:
                            if not verify_password("admin123", admin.password_hash):
                                logger.info("[INFO] Admin password doesn't match default, resetting...")
                                admin.password_hash = get_password_hash("admin123")
                                await session.commit()
                                logger.info("[OK] Admin password reset to default (admin123)")
                        except Exception as e:
                            logger.warning(f"[WARNING] Could not verify admin password: {e}, resetting...")
                            admin.password_hash = get_password_hash("admin123")
                            await session.commit()
                            logger.info("[OK] Admin password reset to default (admin123)")
            except Exception as e:
                logger.error(f"[ERROR] Failed to create/check admin user: {e}")
                import traceback
                traceback.print_exc()
                    
        except Exception as e:
            logger.error(f"[ERROR] Database initialization failed: {e}")
            import traceback
            traceback.print_exc()
        
        logger.info("=" * 60)
        logger.info("[SUCCESS] Application ready!")
        logger.info(f"[INFO] URL: http://{settings.server_host}:{settings.server_port}")
        logger.info("=" * 60)
        
    except Exception as e:
        logger.error(f"[ERROR] Startup error: {e}")
        import traceback
        traceback.print_exc()
    
    yield
    
    # Shutdown
    logger.info("[SHUTDOWN] Stopping application...")
    await engine.dispose()
    logger.info("[OK] Application stopped")


# Создаем приложение FastAPI
app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    description="Веб-интерфейс для управления Ansible playbooks",
    lifespan=lifespan
)

# CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Статические файлы
app.mount("/static", StaticFiles(directory="static"), name="static")

# Подключаем роуты
app.include_router(web_router, tags=["Web"])


if __name__ == "__main__":
    import uvicorn
    
    # Функция для получения TLS настроек из БД
    async def get_tls_config():
        """Получает настройки TLS из базы данных"""
        try:
            async with async_session_maker() as session:
                from sqlalchemy import select
                result = await session.execute(select(Settings))
                settings_obj = result.scalar_one_or_none()
                
                if settings_obj and settings_obj.ssl_enabled:
                    if settings_obj.ssl_cert_path and settings_obj.ssl_key_path:
                        # Проверяем существование файлов
                        if os.path.exists(settings_obj.ssl_cert_path) and os.path.exists(settings_obj.ssl_key_path):
                            return {
                                "ssl_keyfile": settings_obj.ssl_key_path,
                                "ssl_certfile": settings_obj.ssl_cert_path
                            }
        except Exception as e:
            logger.warning(f"[WARNING] Could not load TLS settings: {e}")
        
        return None
    
    # Получаем TLS конфигурацию синхронно
    def get_tls_config_sync():
        """Получает настройки TLS из базы данных синхронно"""
        try:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            try:
                return loop.run_until_complete(get_tls_config())
            finally:
                loop.close()
        except Exception as e:
            logger.warning(f"[WARNING] Could not load TLS settings: {e}")
            return None
    
    tls_config = get_tls_config_sync()
    
    if tls_config:
        logger.info(f"[INFO] Starting server with HTTPS on {settings.server_host}:{settings.server_port}")
        logger.info(f"[INFO] SSL Certificate: {tls_config['ssl_certfile']}")
        logger.info(f"[INFO] SSL Key: {tls_config['ssl_keyfile']}")
        uvicorn.run(
            "main:app",
            host=settings.server_host,
            port=settings.server_port,
            reload=settings.debug,
            ssl_keyfile=tls_config["ssl_keyfile"],
            ssl_certfile=tls_config["ssl_certfile"]
        )
    else:
        logger.info(f"[INFO] Starting server with HTTP on {settings.server_host}:{settings.server_port}")
        uvicorn.run(
            "main:app",
            host=settings.server_host,
            port=settings.server_port,
            reload=settings.debug
        )
