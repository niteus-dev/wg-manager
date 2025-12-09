import os
import tempfile

# Основные настройки WireGuard
WG_INTERFACE = "wg0"
CONFIG_DIR = "/etc/wireguard"

# Используем временную директорию для тестирования
CLIENTS_DIR = tempfile.mkdtemp()

# Тестовая сеть
NETWORK_CIDR = "10.80.4.0/22"  # Пример пользовательской сети
SERVER_IP = "10.80.4.1"
ALLOWED_IPS = "172.26.26.0/24"
SERVER_HOST = "172.26.26.1"

# Настройки авторизации - отключаем для тестирования
AUTH_ENABLED = False
API_AUTH_ENABLED = False

# Параметры для интеграции с PocketID
CLIENT_ID = os.environ.get("POCKETID_CLIENT_ID", "test_client_id")
CLIENT_SECRET = os.environ.get("POCKETID_CLIENT_SECRET", "test_client_secret")
REDIRECT_URI = os.environ.get("POCKETID_REDIRECT_URI", "http://localhost:12000/callback")
AUTH_URL = "https://pocketid.ru/oauth/authorize"
TOKEN_URL = "https://pocketid.ru/oauth/token"
USERINFO_URL = "https://pocketid.ru/api/v1/userinfo"

# Параметры для Basic Auth API
API_USERNAME = os.environ.get("API_USERNAME", "admin")
API_PASSWORD = os.environ.get("API_PASSWORD", "password")