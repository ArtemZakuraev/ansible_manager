"""
Веб-маршруты для Ansible Web Interface
"""
from fastapi import APIRouter, Request, Depends, HTTPException, Form, Cookie, Query, UploadFile, File
from fastapi.responses import HTMLResponse, RedirectResponse, JSONResponse
import os
from fastapi.templating import Jinja2Templates
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from typing import Optional, List
from datetime import datetime

from database import get_db
from models import User, Host, SSHKey, HostCredential, Playbook, PlaybookExecution, Settings
from sqlalchemy.orm import selectinload
from utils import verify_password, get_password_hash, create_access_token, verify_token, encrypt_data, decrypt_data, mask_password, mask_ssh_key
from config import settings
from ansible_runner import AnsibleRunner
import logging
import json

logger = logging.getLogger(__name__)

router = APIRouter()
templates = Jinja2Templates(directory="templates")
ansible_runner = AnsibleRunner()


async def get_current_user_web(
    request: Request,
    token: Optional[str] = Cookie(None),
    db: AsyncSession = Depends(get_db)
):
    """Получает текущего пользователя из cookie"""
    if token:
        payload = verify_token(token)
        if payload:
            username = payload.get("sub")
            if username:
                result = await db.execute(select(User).where(User.username == username))
                user = result.scalar_one_or_none()
                if user:
                    return user
    return None


def require_admin(user: Optional[User] = Depends(get_current_user_web)):
    """Требует права администратора"""
    if not user:
        raise HTTPException(status_code=401, detail="Not authenticated")
    if not user.is_admin:
        raise HTTPException(status_code=403, detail="Admin access required")
    return user


# ========== Аутентификация ==========

@router.get("/login", response_class=HTMLResponse)
async def login_page(request: Request):
    """Страница входа"""
    return templates.TemplateResponse("login.html", {
        "request": request,
        "app_name": settings.app_name
    })


@router.post("/login")
async def login(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    db: AsyncSession = Depends(get_db)
):
    """Обработка входа"""
    result = await db.execute(select(User).where(User.username == username))
    user = result.scalar_one_or_none()
    
    if not user or not verify_password(password, user.password_hash):
        return templates.TemplateResponse("login.html", {
            "request": request,
            "app_name": settings.app_name,
            "error": "Неверное имя пользователя или пароль"
        })
    
    # Создаем токен
    token = create_access_token(data={"sub": user.username})
    
    # Устанавливаем cookie и перенаправляем
    response = RedirectResponse(url="/", status_code=302)
    response.set_cookie(key="token", value=token, httponly=True, max_age=1800)
    return response


@router.get("/logout")
async def logout():
    """Выход из системы"""
    response = RedirectResponse(url="/login", status_code=302)
    response.delete_cookie(key="token")
    return response


# ========== Главная страница ==========

@router.get("/", response_class=HTMLResponse)
async def dashboard(
    request: Request,
    db: AsyncSession = Depends(get_db),
    user: Optional[User] = Depends(get_current_user_web)
):
    """Главная страница"""
    if not user:
        return RedirectResponse(url="/login", status_code=302)
    
    # Получаем статистику
    result_hosts = await db.execute(select(Host))
    hosts = result_hosts.scalars().all()
    hosts_count = len(hosts)
    active_hosts = len([h for h in hosts if h.is_active])
    
    result_playbooks = await db.execute(select(Playbook))
    playbooks = result_playbooks.scalars().all()
    playbooks_count = len(playbooks)
    
    # Последние выполнения
    result_executions = await db.execute(
        select(PlaybookExecution)
        .options(selectinload(PlaybookExecution.playbook), selectinload(PlaybookExecution.host))
        .order_by(PlaybookExecution.created_at.desc())
        .limit(10)
    )
    recent_executions = result_executions.scalars().all()
    
    # Статистика по статусам
    result_all_executions = await db.execute(select(PlaybookExecution))
    all_executions = result_all_executions.scalars().all()
    success_count = len([e for e in all_executions if e.status == "success"])
    failed_count = len([e for e in all_executions if e.status == "failed"])
    running_count = len([e for e in all_executions if e.status == "running"])
    
    return templates.TemplateResponse("dashboard.html", {
        "request": request,
        "app_name": settings.app_name,
        "user": user,
        "hosts_count": hosts_count,
        "active_hosts": active_hosts,
        "playbooks_count": playbooks_count,
        "recent_executions": recent_executions,
        "success_count": success_count,
        "failed_count": failed_count,
        "running_count": running_count
    })


# ========== Управление хостами ==========

@router.get("/hosts", response_class=HTMLResponse)
async def hosts_page(
    request: Request,
    db: AsyncSession = Depends(get_db),
    user: Optional[User] = Depends(get_current_user_web)
):
    """Страница управления хостами"""
    if not user:
        return RedirectResponse(url="/login", status_code=302)
    if not user.is_admin:
        raise HTTPException(status_code=403, detail="Admin access required")
    
    result = await db.execute(
        select(Host)
        .options(selectinload(Host.ssh_key), selectinload(Host.host_credential))
    )
    hosts = result.scalars().all()
    
    result_ssh_keys = await db.execute(select(SSHKey))
    ssh_keys = result_ssh_keys.scalars().all()
    
    result_credentials = await db.execute(select(HostCredential))
    credentials = result_credentials.scalars().all()
    
    return templates.TemplateResponse("hosts.html", {
        "request": request,
        "app_name": settings.app_name,
        "user": user,
        "hosts": hosts,
        "ssh_keys": ssh_keys,
        "credentials": credentials
    })


@router.post("/hosts/create")
async def create_host(
    request: Request,
    name: str = Form(...),
    hostname: str = Form(...),
    ip_address: str = Form(None),
    port: int = Form(22),
    description: str = Form(None),
    ssh_key_id: str = Form(None),
    host_credential_id: str = Form(None),
    db: AsyncSession = Depends(get_db),
    user: Optional[User] = Depends(require_admin)
):
    """Создание хоста"""
    ssh_key_id_int = int(ssh_key_id) if ssh_key_id and ssh_key_id != "" else None
    host_credential_id_int = int(host_credential_id) if host_credential_id and host_credential_id != "" else None
    
    host = Host(
        name=name,
        hostname=hostname,
        ip_address=ip_address if ip_address else None,
        port=port,
        description=description if description else None,
        ssh_key_id=ssh_key_id_int,
        host_credential_id=host_credential_id_int
    )
    db.add(host)
    await db.commit()
    await db.refresh(host)
    
    return RedirectResponse(url="/hosts", status_code=302)


@router.post("/hosts/{host_id}/delete")
async def delete_host(
    host_id: int,
    db: AsyncSession = Depends(get_db),
    user: Optional[User] = Depends(require_admin)
):
    """Удаление хоста"""
    result = await db.execute(select(Host).where(Host.id == host_id))
    host = result.scalar_one_or_none()
    if not host:
        raise HTTPException(status_code=404, detail="Host not found")
    
    await db.delete(host)
    await db.commit()
    
    return RedirectResponse(url="/hosts", status_code=302)


# ========== Управление SSH ключами ==========

@router.get("/ssh-keys", response_class=HTMLResponse)
async def ssh_keys_page(
    request: Request,
    db: AsyncSession = Depends(get_db),
    user: Optional[User] = Depends(get_current_user_web)
):
    """Страница управления SSH ключами"""
    if not user:
        return RedirectResponse(url="/login", status_code=302)
    if not user.is_admin:
        raise HTTPException(status_code=403, detail="Admin access required")
    
    result = await db.execute(select(SSHKey))
    ssh_keys = result.scalars().all()
    
    # Маскируем ключи для отображения
    masked_keys = []
    for key in ssh_keys:
        masked_key = {
            "id": key.id,
            "name": key.name,
            "description": key.description,
            "public_key": mask_ssh_key(key.public_key) if key.public_key else "",
            "created_at": key.created_at
        }
        masked_keys.append(masked_key)
    
    return templates.TemplateResponse("ssh_keys.html", {
        "request": request,
        "app_name": settings.app_name,
        "user": user,
        "ssh_keys": masked_keys
    })


@router.post("/ssh-keys/create")
async def create_ssh_key(
    request: Request,
    name: str = Form(...),
    description: str = Form(None),
    private_key: str = Form(...),
    public_key: str = Form(None),
    passphrase: str = Form(None),
    db: AsyncSession = Depends(get_db),
    user: Optional[User] = Depends(require_admin)
):
    """Создание SSH ключа"""
    # Шифруем приватный ключ
    encrypted_private_key = encrypt_data(private_key)
    encrypted_passphrase = encrypt_data(passphrase) if passphrase else None
    
    ssh_key = SSHKey(
        name=name,
        description=description,
        encrypted_private_key=encrypted_private_key,
        public_key=public_key,
        encrypted_passphrase=encrypted_passphrase,
        created_by_id=user.id
    )
    db.add(ssh_key)
    await db.commit()
    
    return RedirectResponse(url="/ssh-keys", status_code=302)


# ========== Управление учетными данными ==========

@router.get("/credentials", response_class=HTMLResponse)
async def credentials_page(
    request: Request,
    db: AsyncSession = Depends(get_db),
    user: Optional[User] = Depends(get_current_user_web)
):
    """Страница управления учетными данными"""
    if not user:
        return RedirectResponse(url="/login", status_code=302)
    if not user.is_admin:
        raise HTTPException(status_code=403, detail="Admin access required")
    
    result = await db.execute(select(HostCredential))
    credentials = result.scalars().all()
    
    # Маскируем пароли для отображения
    masked_credentials = []
    for cred in credentials:
        try:
            decrypted_password = decrypt_data(cred.encrypted_password)
            masked_password = mask_password(decrypted_password)
        except:
            masked_password = "***"
        
        masked_cred = {
            "id": cred.id,
            "name": cred.name,
            "username": cred.username,
            "password": masked_password,
            "description": cred.description,
            "created_at": cred.created_at
        }
        masked_credentials.append(masked_cred)
    
    return templates.TemplateResponse("credentials.html", {
        "request": request,
        "app_name": settings.app_name,
        "user": user,
        "credentials": masked_credentials
    })


@router.post("/credentials/create")
async def create_credential(
    request: Request,
    name: str = Form(...),
    username: str = Form(...),
    password: str = Form(...),
    description: str = Form(None),
    db: AsyncSession = Depends(get_db),
    user: Optional[User] = Depends(require_admin)
):
    """Создание учетных данных"""
    encrypted_password = encrypt_data(password)
    
    credential = HostCredential(
        name=name,
        username=username,
        encrypted_password=encrypted_password,
        description=description,
        created_by_id=user.id
    )
    db.add(credential)
    await db.commit()
    
    return RedirectResponse(url="/credentials", status_code=302)


# ========== Управление Playbooks ==========

@router.get("/playbooks", response_class=HTMLResponse)
async def playbooks_page(
    request: Request,
    db: AsyncSession = Depends(get_db),
    user: Optional[User] = Depends(get_current_user_web)
):
    """Страница управления playbooks"""
    if not user:
        return RedirectResponse(url="/login", status_code=302)
    
    result = await db.execute(select(Playbook))
    playbooks = result.scalars().all()
    
    return templates.TemplateResponse("playbooks.html", {
        "request": request,
        "app_name": settings.app_name,
        "user": user,
        "playbooks": playbooks
    })


@router.post("/playbooks/create")
async def create_playbook(
    request: Request,
    name: str = Form(...),
    description: str = Form(None),
    file: UploadFile = File(...),
    extra_vars: str = Form(None),
    db: AsyncSession = Depends(get_db),
    user: Optional[User] = Depends(get_current_user_web)
):
    """Создание playbook"""
    if not user.is_admin:
        raise HTTPException(status_code=403, detail="Admin access required")
    
    # Сохраняем файл
    file_path = os.path.join(settings.playbooks_dir, file.filename)
    os.makedirs(settings.playbooks_dir, exist_ok=True)
    
    with open(file_path, "wb") as f:
        content = await file.read()
        f.write(content)
    
    # Парсим extra_vars если есть
    extra_vars_dict = None
    if extra_vars:
        try:
            extra_vars_dict = json.loads(extra_vars)
        except:
            pass
    
    playbook = Playbook(
        name=name,
        description=description,
        file_path=file_path,
        extra_vars=extra_vars_dict,
        created_by_id=user.id
    )
    db.add(playbook)
    await db.commit()
    
    return RedirectResponse(url="/playbooks", status_code=302)


# ========== Выполнение Playbooks ==========

@router.get("/execute", response_class=HTMLResponse)
async def execute_page(
    request: Request,
    db: AsyncSession = Depends(get_db),
    user: Optional[User] = Depends(get_current_user_web)
):
    """Страница выполнения playbooks"""
    if not user:
        return RedirectResponse(url="/login", status_code=302)
    
    result_hosts = await db.execute(select(Host))
    hosts = result_hosts.scalars().all()
    
    result_playbooks = await db.execute(select(Playbook).where(Playbook.is_active == True))
    playbooks = result_playbooks.scalars().all()
    
    # Получаем все SSH ключи и учетные данные для выбора
    result_ssh_keys = await db.execute(select(SSHKey))
    ssh_keys = result_ssh_keys.scalars().all()
    
    result_credentials = await db.execute(select(HostCredential))
    credentials = result_credentials.scalars().all()
    
    return templates.TemplateResponse("execute.html", {
        "request": request,
        "app_name": settings.app_name,
        "user": user,
        "hosts": hosts,
        "playbooks": playbooks,
        "ssh_keys": ssh_keys,
        "credentials": credentials
    })


@router.post("/execute/run")
async def run_playbook(
    request: Request,
    playbook_source: str = Form(...),
    playbook_id: str = Form(None),
    playbook_file: UploadFile = File(None),
    inventory_source: str = Form(...),
    host_ids: Optional[List[str]] = Form(None),
    inventory_file: UploadFile = File(None),
    auth_method: str = Form(...),
    ssh_key_id: str = Form(None),
    credential_id: str = Form(None),
    extra_vars: str = Form(None),
    db: AsyncSession = Depends(get_db),
    user: Optional[User] = Depends(get_current_user_web)
):
    """Запуск playbook"""
    if not user:
        raise HTTPException(status_code=401, detail="Not authenticated")
    
    # Обрабатываем playbook
    playbook_path = None
    if playbook_source == "existing":
        if not playbook_id:
            raise HTTPException(status_code=400, detail="Playbook not selected")
        result_playbook = await db.execute(select(Playbook).where(Playbook.id == int(playbook_id)))
        playbook = result_playbook.scalar_one_or_none()
        if not playbook:
            raise HTTPException(status_code=404, detail="Playbook not found")
        playbook_path = playbook.file_path
    else:
        if not playbook_file:
            raise HTTPException(status_code=400, detail="Playbook file not uploaded")
        # Сохраняем загруженный playbook
        file_path = os.path.join(settings.playbooks_dir, playbook_file.filename)
        os.makedirs(settings.playbooks_dir, exist_ok=True)
        with open(file_path, "wb") as f:
            content = await playbook_file.read()
            f.write(content)
        playbook_path = file_path
    
    # Обрабатываем inventory
    inventory_path = None
    hosts_list = []
    
    if inventory_source == "hosts":
        if not host_ids:
            raise HTTPException(status_code=400, detail="No hosts selected")
        # Получаем выбранные хосты (FastAPI передает список для multiple select)
        if isinstance(host_ids, list):
            host_id_list = [int(hid) for hid in host_ids if hid]
        elif isinstance(host_ids, str):
            host_id_list = [int(hid.strip()) for hid in host_ids.split(',') if hid.strip()]
        else:
            host_id_list = [int(host_ids)] if host_ids else []
        
        if not host_id_list:
            raise HTTPException(status_code=400, detail="No valid hosts selected")
        
        result_hosts = await db.execute(
            select(Host).where(Host.id.in_(host_id_list))
        )
        hosts = result_hosts.scalars().all()
        if not hosts:
            raise HTTPException(status_code=404, detail="Hosts not found")
        
        # Формируем список хостов для inventory
        for host in hosts:
            hosts_list.append({
                "hostname": host.hostname,
                "ip_address": host.ip_address or host.hostname,
                "port": host.port
            })
    else:
        if not inventory_file:
            raise HTTPException(status_code=400, detail="Inventory file not uploaded")
        # Сохраняем загруженный inventory
        inventory_path = os.path.join(settings.ansible_config_dir, f"inventory_{datetime.now().strftime('%Y%m%d_%H%M%S')}")
        os.makedirs(settings.ansible_config_dir, exist_ok=True)
        with open(inventory_path, "wb") as f:
            content = await inventory_file.read()
            f.write(content)
    
    # Обрабатываем метод авторизации
    ssh_key_path = None
    username = None
    password = None
    
    if auth_method == "ssh_key":
        if not ssh_key_id:
            raise HTTPException(status_code=400, detail="SSH key not selected")
        result_ssh_key = await db.execute(select(SSHKey).where(SSHKey.id == int(ssh_key_id)))
        ssh_key = result_ssh_key.scalar_one_or_none()
        if not ssh_key:
            raise HTTPException(status_code=404, detail="SSH key not found")
        
        # Сохраняем SSH ключ во временный файл
        try:
            decrypted_key = decrypt_data(ssh_key.encrypted_private_key)
            ssh_key_path = os.path.join(settings.ssh_keys_dir, f"key_{ssh_key.id}_{datetime.now().strftime('%Y%m%d_%H%M%S')}")
            os.makedirs(settings.ssh_keys_dir, exist_ok=True)
            with open(ssh_key_path, "w") as f:
                f.write(decrypted_key)
            os.chmod(ssh_key_path, 0o600)
        except Exception as e:
            logger.error(f"Error preparing SSH key: {e}")
            raise HTTPException(status_code=500, detail=f"Error preparing SSH key: {e}")
    else:
        if not credential_id:
            raise HTTPException(status_code=400, detail="Credential not selected")
        result_credential = await db.execute(select(HostCredential).where(HostCredential.id == int(credential_id)))
        credential = result_credential.scalar_one_or_none()
        if not credential:
            raise HTTPException(status_code=404, detail="Credential not found")
        
        username = credential.username
        try:
            password = decrypt_data(credential.encrypted_password)
        except Exception as e:
            logger.error(f"Error decrypting password: {e}")
            raise HTTPException(status_code=500, detail=f"Error decrypting password: {e}")
    
    # Парсим extra_vars
    extra_vars_dict = None
    if extra_vars and extra_vars.strip():
        try:
            extra_vars_dict = json.loads(extra_vars)
        except:
            pass
    
    # Создаем запись о выполнении
    execution = None
    first_host_id = None
    if inventory_source == "hosts" and host_id_list:
        first_host_id = host_id_list[0]
    
    execution = PlaybookExecution(
        playbook_id=int(playbook_id) if playbook_source == "existing" else None,
        host_id=first_host_id,
        status="running",
        started_at=datetime.utcnow(),
        executed_by_id=user.id
    )
    db.add(execution)
    await db.commit()
    await db.refresh(execution)
    
    # Запускаем playbook
    try:
        if inventory_path:
            # Используем загруженный inventory файл
            result = ansible_runner.run_playbook(
                playbook_path=playbook_path,
                inventory_path=inventory_path,
                ssh_key_path=ssh_key_path,
                username=username,
                password=password,
                extra_vars=extra_vars_dict
            )
        else:
            # Создаем inventory из списка хостов
            result = ansible_runner.run_playbook(
                playbook_path=playbook_path,
                hosts=hosts_list,
                ssh_key_path=ssh_key_path,
                username=username,
                password=password,
                extra_vars=extra_vars_dict
            )
    except Exception as e:
        logger.error(f"Error running playbook: {e}", exc_info=True)
        if execution:
            execution.status = "failed"
            execution.error_message = str(e)
            execution.finished_at = datetime.utcnow()
            await db.commit()
        raise HTTPException(status_code=500, detail=f"Error running playbook: {e}")
    
    # Обновляем запись о выполнении
    execution.status = "success" if result["success"] else "failed"
    execution.output = result["output"]
    execution.error_message = result["error"]
    execution.finished_at = datetime.utcnow()
    if execution.started_at:
        duration = (execution.finished_at - execution.started_at).total_seconds()
        execution.duration_seconds = int(duration)
    await db.commit()
    
    return RedirectResponse(url=f"/executions/{execution.id}", status_code=302)


# ========== История выполнений ==========

@router.get("/executions", response_class=HTMLResponse)
async def executions_page(
    request: Request,
    db: AsyncSession = Depends(get_db),
    user: Optional[User] = Depends(get_current_user_web)
):
    """Страница истории выполнений"""
    if not user:
        return RedirectResponse(url="/login", status_code=302)
    
    result = await db.execute(
        select(PlaybookExecution)
        .options(selectinload(PlaybookExecution.playbook), selectinload(PlaybookExecution.host))
        .order_by(PlaybookExecution.created_at.desc())
        .limit(100)
    )
    executions = result.scalars().all()
    
    return templates.TemplateResponse("executions.html", {
        "request": request,
        "app_name": settings.app_name,
        "user": user,
        "executions": executions
    })


@router.get("/executions/{execution_id}", response_class=HTMLResponse)
async def execution_detail(
    execution_id: int,
    request: Request,
    db: AsyncSession = Depends(get_db),
    user: Optional[User] = Depends(get_current_user_web)
):
    """Детали выполнения playbook"""
    if not user:
        return RedirectResponse(url="/login", status_code=302)
    
    result = await db.execute(
        select(PlaybookExecution)
        .options(selectinload(PlaybookExecution.playbook), selectinload(PlaybookExecution.host))
        .where(PlaybookExecution.id == execution_id)
    )
    execution = result.scalar_one_or_none()
    if not execution:
        raise HTTPException(status_code=404, detail="Execution not found")
    
    return templates.TemplateResponse("execution_detail.html", {
        "request": request,
        "app_name": settings.app_name,
        "user": user,
        "execution": execution
    })


# ========== Управление пользователями (только для админов) ==========

@router.get("/users", response_class=HTMLResponse)
async def users_page(
    request: Request,
    db: AsyncSession = Depends(get_db),
    user: Optional[User] = Depends(require_admin)
):
    """Страница управления пользователями"""
    result = await db.execute(select(User))
    users = result.scalars().all()
    
    return templates.TemplateResponse("users.html", {
        "request": request,
        "app_name": settings.app_name,
        "user": user,
        "users": users
    })


@router.post("/users/create")
async def create_user(
    request: Request,
    username: str = Form(...),
    email: str = Form(...),
    password: str = Form(...),
    is_admin: str = Form("false"),
    db: AsyncSession = Depends(get_db),
    user: Optional[User] = Depends(require_admin)
):
    """Создание пользователя"""
    # Проверяем, что пользователь с таким именем не существует
    result = await db.execute(select(User).where(User.username == username))
    existing_user = result.scalar_one_or_none()
    if existing_user:
        result_all = await db.execute(select(User))
        users = result_all.scalars().all()
        return templates.TemplateResponse("users.html", {
            "request": request,
            "app_name": settings.app_name,
            "user": user,
            "users": users,
            "error": "Пользователь с таким именем уже существует"
        })
    
    is_admin_bool = is_admin.lower() == "true"
    new_user = User(
        username=username,
        email=email,
        password_hash=get_password_hash(password),
        is_admin=is_admin_bool
    )
    db.add(new_user)
    await db.commit()
    
    return RedirectResponse(url="/users", status_code=302)


# ========== Настройки системы (только для админов) ==========

@router.get("/settings", response_class=HTMLResponse)
async def settings_page(
    request: Request,
    db: AsyncSession = Depends(get_db),
    user: Optional[User] = Depends(require_admin)
):
    """Страница настроек системы"""
    result = await db.execute(select(Settings))
    app_settings = result.scalar_one_or_none()
    
    if not app_settings:
        # Создаем настройки по умолчанию
        app_settings = Settings(
            ssl_enabled=False,
            ssl_cert_path=None,
            ssl_key_path=None
        )
        db.add(app_settings)
        await db.commit()
        await db.refresh(app_settings)
    
    return templates.TemplateResponse("settings.html", {
        "request": request,
        "app_name": settings.app_name,
        "user": user,
        "app_settings": app_settings
    })


@router.post("/settings/update")
async def update_settings(
    request: Request,
    ssl_enabled: str = Form("false"),
    ssl_cert_path: str = Form(None),
    ssl_key_path: str = Form(None),
    db: AsyncSession = Depends(get_db),
    user: Optional[User] = Depends(require_admin)
):
    """Обновление настроек системы"""
    result = await db.execute(select(Settings))
    app_settings = result.scalar_one_or_none()
    
    if not app_settings:
        app_settings = Settings()
        db.add(app_settings)
    
    app_settings.ssl_enabled = ssl_enabled.lower() == "true"
    app_settings.ssl_cert_path = ssl_cert_path if ssl_cert_path and ssl_cert_path.strip() else None
    app_settings.ssl_key_path = ssl_key_path if ssl_key_path and ssl_key_path.strip() else None
    
    # Проверяем существование файлов, если SSL включен
    if app_settings.ssl_enabled:
        if not app_settings.ssl_cert_path or not app_settings.ssl_key_path:
            return templates.TemplateResponse("settings.html", {
                "request": request,
                "app_name": settings.app_name,
                "user": user,
                "app_settings": app_settings,
                "error": "При включении SSL необходимо указать пути к сертификату и ключу"
            })
        
        import os
        if not os.path.exists(app_settings.ssl_cert_path):
            return templates.TemplateResponse("settings.html", {
                "request": request,
                "app_name": settings.app_name,
                "user": user,
                "app_settings": app_settings,
                "error": f"Файл сертификата не найден: {app_settings.ssl_cert_path}"
            })
        
        if not os.path.exists(app_settings.ssl_key_path):
            return templates.TemplateResponse("settings.html", {
                "request": request,
                "app_name": settings.app_name,
                "user": user,
                "app_settings": app_settings,
                "error": f"Файл ключа не найден: {app_settings.ssl_key_path}"
            })
    
    await db.commit()
    
    return templates.TemplateResponse("settings.html", {
        "request": request,
        "app_name": settings.app_name,
        "user": user,
        "app_settings": app_settings,
        "success": "Настройки сохранены. Для применения изменений перезапустите сервер."
    })
