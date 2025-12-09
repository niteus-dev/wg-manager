#!/usr/bin/env python3
"""
Тестовое приложение для демонстрации работы WireGuard Manager
с мокированными командами WireGuard
"""

import os
import sys
from unittest.mock import patch

# Заменяем config на test_config
sys.modules['config'] = __import__('test_config')

# Мокируем команды WireGuard
def mock_run_command(command, input_data=None):
    """Мокированная функция для выполнения команд"""
    if command[0] == "wg":
        if command[1] == "genkey":
            return f"mock_private_key_{hash(str(command)) % 1000}"
        elif command[1] == "pubkey":
            return f"mock_public_key_{hash(input_data or '') % 1000}"
        elif command[1] == "genpsk":
            return f"mock_preshared_key_{hash(str(command)) % 1000}"
        elif command[1] == "show":
            return f"mock_server_public_key_{hash(str(command)) % 1000}"
        elif command[1] == "set":
            return "WireGuard peer configured successfully"
    elif command[0] == "wg-quick":
        if command[1] == "save":
            return "Configuration saved successfully"
    
    return "Mock command executed successfully"

# Применяем мок
with patch('utils.run_command', side_effect=mock_run_command):
    from flask import Flask
    from routes import routes
    import test_config as config
    
    app = Flask(__name__)
    app.config.from_object(config)
    
    # Необходимо для работы сессий
    app.secret_key = os.environ.get("SECRET_KEY", "test-secret-key")
    
    # Регистрируем Blueprint
    app.register_blueprint(routes)
    
    if __name__ == "__main__":
        print("Запуск тестового WireGuard Manager...")
        print(f"Используется сеть: {config.NETWORK_CIDR}")
        print(f"IP сервера: {config.SERVER_IP}")
        print(f"Директория клиентов: {config.CLIENTS_DIR}")
        print(f"Авторизация отключена для тестирования")
        print(f"Приложение доступно по адресу: http://localhost:8080")
        
        app.run(host="0.0.0.0", port=8080, debug=False)