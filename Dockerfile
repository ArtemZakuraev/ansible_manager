FROM python:3.11-slim

WORKDIR /app

# Установка системных зависимостей и Ansible
RUN apt-get update && apt-get install -y \
    gcc \
    postgresql-client \
    openssh-client \
    sshpass \
    && rm -rf /var/lib/apt/lists/*

# Установка Ansible
RUN pip install --no-cache-dir ansible

# Копирование requirements и установка зависимостей
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Копирование кода приложения
COPY . .

# Создание директорий
RUN mkdir -p static/uploads templates playbooks ansible_config ssh_keys

# Создание базового ansible.cfg
RUN echo "[defaults]" > ansible_config/ansible.cfg && \
    echo "host_key_checking = False" >> ansible_config/ansible.cfg && \
    echo "inventory = /app/ansible_config/inventory" >> ansible_config/ansible.cfg && \
    echo "roles_path = /app/playbooks/roles" >> ansible_config/ansible.cfg

# Порт приложения
EXPOSE 8000

# Команда запуска
CMD ["python", "main.py"]
