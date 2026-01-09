"""
Модуль для выполнения Ansible playbooks
"""
import subprocess
import os
import tempfile
import json
from typing import Optional, Dict, Any
from config import settings
import logging

logger = logging.getLogger(__name__)


class AnsibleRunner:
    """Класс для выполнения Ansible playbooks"""
    
    def __init__(self):
        self.playbooks_dir = settings.playbooks_dir
        self.ansible_config_dir = settings.ansible_config_dir
        self.ssh_keys_dir = settings.ssh_keys_dir
        
    def create_inventory(self, hosts: list, username: Optional[str] = None, password: Optional[str] = None) -> str:
        """Создает временный inventory файл из списка хостов
        
        Args:
            hosts: список словарей с ключами hostname, ip_address, port
            username: имя пользователя для всех хостов
            password: пароль для всех хостов
        """
        inventory_content = ""
        for host in hosts:
            hostname = host.get('hostname', '')
            ip_address = host.get('ip_address', hostname)
            port = host.get('port', 22)
            line = f"{hostname} ansible_host={ip_address} ansible_port={port}"
            if username:
                line += f" ansible_user={username}"
            if password:
                line += f" ansible_ssh_pass={password}"
            inventory_content += line + "\n"
        return inventory_content
    
    def create_ansible_cfg(self, inventory_path: str, ssh_key_path: Optional[str] = None) -> str:
        """Создает временный ansible.cfg файл"""
        cfg_content = "[defaults]\n"
        cfg_content += f"inventory = {inventory_path}\n"
        cfg_content += "host_key_checking = False\n"
        cfg_content += "retry_files_enabled = False\n"
        cfg_content += "stdout_callback = json\n"
        
        if ssh_key_path:
            cfg_content += f"private_key_file = {ssh_key_path}\n"
        
        return cfg_content
    
    def run_playbook(
        self,
        playbook_path: str,
        inventory_path: Optional[str] = None,
        hostname: Optional[str] = None,
        ip_address: Optional[str] = None,
        port: int = 22,
        ssh_key_path: Optional[str] = None,
        username: Optional[str] = None,
        password: Optional[str] = None,
        extra_vars: Optional[Dict[str, Any]] = None,
        become: bool = False,
        become_user: Optional[str] = None,
        become_password: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Выполняет Ansible playbook
        
        Returns:
            dict с ключами: success, output, error, return_code
        """
        result = {
            "success": False,
            "output": "",
            "error": "",
            "return_code": -1
        }
        
        try:
            # Создаем временные файлы
            with tempfile.TemporaryDirectory() as temp_dir:
                # Создаем inventory
                if inventory_path and os.path.exists(inventory_path):
                    # Используем переданный inventory файл
                    temp_inventory_path = os.path.join(temp_dir, "inventory")
                    import shutil
                    shutil.copy(inventory_path, temp_inventory_path)
                    inventory_path = temp_inventory_path
                elif hosts:
                    # Создаем inventory из списка хостов
                    inventory_path = os.path.join(temp_dir, "inventory")
                    inventory_content = self.create_inventory(hosts, username, password)
                    with open(inventory_path, 'w') as f:
                        f.write(inventory_content)
                elif hostname and ip_address:
                    # Создаем inventory из параметров (один хост)
                    inventory_path = os.path.join(temp_dir, "inventory")
                    hosts_list = [{"hostname": hostname, "ip_address": ip_address, "port": port}]
                    inventory_content = self.create_inventory(hosts_list, username, password)
                    with open(inventory_path, 'w') as f:
                        f.write(inventory_content)
                else:
                    raise ValueError("Either inventory_path, hosts list, or hostname/ip_address must be provided")
                
                # Создаем ansible.cfg
                ansible_cfg_path = os.path.join(temp_dir, "ansible.cfg")
                cfg_content = self.create_ansible_cfg(inventory_path, ssh_key_path)
                with open(ansible_cfg_path, 'w') as f:
                    f.write(cfg_content)
                
                # Подготавливаем команду ansible-playbook
                cmd = [
                    "ansible-playbook",
                    "-i", inventory_path,
                    playbook_path
                ]
                
                # Добавляем переменные окружения
                env = os.environ.copy()
                env["ANSIBLE_CONFIG"] = ansible_cfg_path
                env["ANSIBLE_HOST_KEY_CHECKING"] = "False"
                env["ANSIBLE_STDOUT_CALLBACK"] = "json"
                
                # Если используется SSH ключ
                if ssh_key_path and os.path.exists(ssh_key_path):
                    env["ANSIBLE_PRIVATE_KEY_FILE"] = ssh_key_path
                    # Если есть пароль для ключа, используем sshpass
                    # Но для простоты, если есть ключ, используем только ключ
                
                # Добавляем extra vars
                if extra_vars:
                    extra_vars_str = json.dumps(extra_vars)
                    cmd.extend(["-e", extra_vars_str])
                
                # Добавляем become
                if become:
                    cmd.append("--become")
                    if become_user:
                        cmd.extend(["--become-user", become_user])
                    if become_password:
                        env["ANSIBLE_BECOME_PASS"] = become_password
                
                # Username уже указан в inventory, но можно добавить и в команду для совместимости
                # if username:
                #     cmd.extend(["-u", username])
                
                # Выполняем команду
                logger.info(f"Running ansible-playbook: {' '.join(cmd)}")
                process = subprocess.Popen(
                    cmd,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    env=env,
                    cwd=self.playbooks_dir
                )
                
                stdout, stderr = process.communicate()
                return_code = process.returncode
                
                result["return_code"] = return_code
                result["output"] = stdout
                result["error"] = stderr
                result["success"] = return_code == 0
                
                logger.info(f"Ansible playbook execution completed with return code: {return_code}")
                
        except Exception as e:
            logger.error(f"Error running ansible playbook: {e}", exc_info=True)
            result["error"] = str(e)
            result["success"] = False
        
        return result
