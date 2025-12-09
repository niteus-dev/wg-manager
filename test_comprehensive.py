#!/usr/bin/env python3
"""
Комплексные тесты для WireGuard Manager
Покрывают все основные функции и исправления
"""

import unittest
import os
import tempfile
import shutil
import threading
import time
import ipaddress
from unittest.mock import patch, MagicMock, mock_open
import sys
import json

# Добавляем текущую директорию в путь для импорта модулей
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from app import app
import wireguard
import config
import utils


class TestWireGuardFunctions(unittest.TestCase):
    """Тесты для функций wireguard.py"""
    
    def setUp(self):
        """Настройка тестового окружения"""
        self.test_dir = tempfile.mkdtemp()
        self.original_clients_dir = config.CLIENTS_DIR
        self.original_network_cidr = config.NETWORK_CIDR
        self.original_server_ip = config.SERVER_IP
        
        config.CLIENTS_DIR = self.test_dir
        config.NETWORK_CIDR = "10.80.0.0/22"
        config.SERVER_IP = "10.80.0.1"
        
        # Мокаем команды WireGuard
        self.mock_run_command = patch('wireguard.run_command').start()
        self.mock_run_command.return_value = "mocked_output"
        
        self.mock_generate_keypair = patch('wireguard.generate_keypair').start()
        self.mock_generate_keypair.return_value = ("private_key", "public_key")
        
    def tearDown(self):
        """Очистка после тестов"""
        patch.stopall()
        shutil.rmtree(self.test_dir)
        config.CLIENTS_DIR = self.original_clients_dir
        config.NETWORK_CIDR = self.original_network_cidr
        config.SERVER_IP = self.original_server_ip
        
    def test_generate_unique_ip_with_default_network(self):
        """Тест: генерация уникального IP в сети по умолчанию"""
        # Создаем несколько существующих клиентов
        for i in range(3):
            client_config = f"""[Interface]
PrivateKey = test_private_key_{i}
Address = 10.80.0.{i+2}/22

[Peer]
PublicKey = test_server_public_key
PresharedKey = test_preshared_key_{i}
Endpoint = test.example.com:51830
AllowedIPs = 192.168.1.1/32
PersistentKeepalive = 25
"""
            with open(os.path.join(self.test_dir, f"client_{i}.conf"), "w") as f:
                f.write(client_config)
        
        # Генерируем новый IP
        new_ip = wireguard.generate_unique_ip()
        
        # Проверяем, что IP находится в правильной сети
        network = ipaddress.IPv4Network(config.NETWORK_CIDR, strict=False)
        ip_addr = ipaddress.IPv4Address(new_ip.split('/')[0])
        self.assertIn(ip_addr, network)
        
        # Проверяем, что IP не совпадает с сервером
        self.assertNotEqual(new_ip.split('/')[0], config.SERVER_IP)
        
        # Проверяем правильность маски
        self.assertEqual(new_ip.split('/')[1], str(network.prefixlen))
        
    def test_generate_unique_ip_with_custom_network(self):
        """Тест: генерация уникального IP в пользовательской сети"""
        # Меняем сеть на пользовательскую
        config.NETWORK_CIDR = "10.80.4.0/22"
        config.SERVER_IP = "10.80.4.1"
        
        # Генерируем новый IP
        new_ip = wireguard.generate_unique_ip()
        
        # Проверяем, что IP находится в правильной сети
        network = ipaddress.IPv4Network(config.NETWORK_CIDR, strict=False)
        ip_addr = ipaddress.IPv4Address(new_ip.split('/')[0])
        self.assertIn(ip_addr, network)
        
        # Проверяем, что IP не совпадает с сервером
        self.assertNotEqual(new_ip.split('/')[0], config.SERVER_IP)
        
    def test_generate_unique_ip_exhaustion(self):
        """Тест: исключение при исчерпании IP адресов"""
        # Используем очень маленькую сеть
        config.NETWORK_CIDR = "192.168.1.0/30"  # Только 2 хоста
        config.SERVER_IP = "192.168.1.1"
        
        # Создаем клиента с единственным доступным IP
        client_config = """[Interface]
PrivateKey = test_private_key
Address = 192.168.1.2/30

[Peer]
PublicKey = test_server_public_key
PresharedKey = test_preshared_key
Endpoint = test.example.com:51830
AllowedIPs = 192.168.1.1/32
PersistentKeepalive = 25
"""
        with open(os.path.join(self.test_dir, "client.conf"), "w") as f:
            f.write(client_config)
        
        # Попытка генерации нового IP должна вызвать исключение
        with self.assertRaises(Exception) as context:
            wireguard.generate_unique_ip()
        
        self.assertIn("No available IPs left", str(context.exception))
        
    def test_add_client_success(self):
        """Тест: успешное добавление клиента"""
        client_name = "test_client"
        
        # Добавляем клиента
        config_data = wireguard.add_client(client_name)
        
        # Проверяем, что конфигурация создана
        self.assertIsInstance(config_data, str)
        self.assertIn("PrivateKey", config_data)
        self.assertIn("Address", config_data)
        self.assertIn("PublicKey", config_data)
        
        # Проверяем, что файл создан
        client_path = os.path.join(config.CLIENTS_DIR, f"{client_name}.conf")
        self.assertTrue(os.path.exists(client_path))
        
    def test_add_client_duplicate_name(self):
        """Тест: нельзя создать клиента с существующим именем"""
        client_name = "duplicate_client"
        
        # Создаем первого клиента
        wireguard.add_client(client_name)
        
        # Попытка создать второго с тем же именем
        with self.assertRaises(Exception) as context:
            wireguard.add_client(client_name)
        
        self.assertIn("already exists", str(context.exception))
        
    def test_list_clients_with_ips(self):
        """Тест: получение списка клиентов с IP адресами"""
        # Создаем несколько клиентов
        clients_data = [
            ("client1", "10.80.0.2"),
            ("client2", "10.80.0.3"),
            ("client3", "10.80.0.4")
        ]
        
        for name, ip in clients_data:
            client_config = f"""[Interface]
PrivateKey = test_private_key_{name}
Address = {ip}/22

[Peer]
PublicKey = test_server_public_key
PresharedKey = test_preshared_key_{name}
Endpoint = test.example.com:51830
AllowedIPs = 192.168.1.1/32
PersistentKeepalive = 25
"""
            with open(os.path.join(self.test_dir, f"{name}.conf"), "w") as f:
                f.write(client_config)
        
        # Получаем список клиентов
        clients = wireguard.list_clients_with_ips()
        
        # Проверяем результат
        self.assertEqual(len(clients), 3)
        
        # Проверяем, что все клиенты присутствуют
        client_names = [c["name"] for c in clients]
        client_ips = [c["ip"] for c in clients]
        
        for name, ip in clients_data:
            self.assertIn(name, client_names)
            self.assertIn(ip, client_ips)
            
    def test_delete_client_success(self):
        """Тест: успешное удаление клиента"""
        client_name = "client_to_delete"
        
        # Создаем клиента
        client_config = """[Interface]
PrivateKey = test_private_key
Address = 10.80.0.2/22

[Peer]
PublicKey = test_server_public_key
PresharedKey = test_preshared_key
Endpoint = test.example.com:51830
AllowedIPs = 192.168.1.1/32
PersistentKeepalive = 25
"""
        client_path = os.path.join(self.test_dir, f"{client_name}.conf")
        with open(client_path, "w") as f:
            f.write(client_config)
        
        # Удаляем клиента
        result = wireguard.delete_client(client_name)
        
        # Проверяем результат
        self.assertTrue(result)
        self.assertFalse(os.path.exists(client_path))
        
    def test_delete_client_not_found(self):
        """Тест: удаление несуществующего клиента"""
        result = wireguard.delete_client("nonexistent_client")
        self.assertFalse(result)
        
    def test_suspend_client_success(self):
        """Тест: успешная приостановка клиента"""
        client_name = "client_to_suspend"
        
        # Создаем клиента
        client_config = """[Interface]
PrivateKey = test_private_key
Address = 10.80.0.2/22

[Peer]
PublicKey = test_server_public_key
PresharedKey = test_preshared_key
Endpoint = test.example.com:51830
AllowedIPs = 192.168.1.1/32
PersistentKeepalive = 25
"""
        client_path = os.path.join(self.test_dir, f"{client_name}.conf")
        with open(client_path, "w") as f:
            f.write(client_config)
        
        # Мокаем get_public_key
        with patch('wireguard.get_public_key') as mock_get_public_key:
            mock_get_public_key.return_value = "public_key"
            
            # Приостанавливаем клиента
            result = wireguard.suspend_client(client_name)
            
            # Проверяем результат
            self.assertTrue(result)
            self.assertFalse(os.path.exists(client_path))
            
            # Проверяем, что создан файл с суффиксом _suspend
            suspended_path = os.path.join(self.test_dir, f"{client_name}_suspend.conf")
            self.assertTrue(os.path.exists(suspended_path))
            
    def test_unsuspend_client_success(self):
        """Тест: успешное восстановление клиента"""
        client_name = "client_to_unsuspend"
        
        # Создаем приостановленного клиента
        client_config = """[Interface]
PrivateKey = test_private_key
Address = 10.80.0.2/22

[Peer]
PublicKey = test_server_public_key
PresharedKey = test_preshared_key
Endpoint = test.example.com:51830
AllowedIPs = 192.168.1.1/32
PersistentKeepalive = 25
"""
        suspended_path = os.path.join(self.test_dir, f"{client_name}_suspend.conf")
        with open(suspended_path, "w") as f:
            f.write(client_config)
        
        # Мокаем get_public_key
        with patch('wireguard.get_public_key') as mock_get_public_key:
            mock_get_public_key.return_value = "public_key"
            
            # Восстанавливаем клиента
            result = wireguard.unsuspend_client(client_name)
            
            # Проверяем результат
            self.assertTrue(result)
            self.assertFalse(os.path.exists(suspended_path))
            
            # Проверяем, что создан обычный файл
            client_path = os.path.join(self.test_dir, f"{client_name}.conf")
            self.assertTrue(os.path.exists(client_path))


class TestRoutes(unittest.TestCase):
    """Тесты для маршрутов routes.py"""
    
    def setUp(self):
        """Настройка тестового окружения"""
        self.test_dir = tempfile.mkdtemp()
        self.original_clients_dir = config.CLIENTS_DIR
        config.CLIENTS_DIR = self.test_dir
        
        self.app = app
        self.app.config['TESTING'] = True
        self.client = self.app.test_client()
        
        # Сохраняем оригинальные настройки авторизации
        self.original_auth_enabled = config.AUTH_ENABLED
        self.original_api_auth_enabled = config.API_AUTH_ENABLED
        
        # Мокаем команды WireGuard
        self.mock_run_command = patch('wireguard.run_command').start()
        self.mock_run_command.return_value = "mocked_output"
        
        self.mock_generate_keypair = patch('wireguard.generate_keypair').start()
        self.mock_generate_keypair.return_value = ("private_key", "public_key")
        
    def tearDown(self):
        """Очистка после тестов"""
        patch.stopall()
        shutil.rmtree(self.test_dir)
        config.CLIENTS_DIR = self.original_clients_dir
        config.AUTH_ENABLED = self.original_auth_enabled
        config.API_AUTH_ENABLED = self.original_api_auth_enabled
        
    def test_index_page_without_auth(self):
        """Тест: главная страница без авторизации"""
        config.AUTH_ENABLED = False
        
        response = self.client.get('/')
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'WireGuard Clients', response.data)
        
    def test_index_page_with_auth_redirect(self):
        """Тест: главная страница с авторизацией перенаправляет на логин"""
        config.AUTH_ENABLED = True
        
        response = self.client.get('/')
        self.assertEqual(response.status_code, 302)
        self.assertIn('/login', response.location)
        
    def test_index_page_with_auth_and_session(self):
        """Тест: главная страница с авторизацией и активной сессией"""
        config.AUTH_ENABLED = True
        
        with self.client.session_transaction() as sess:
            sess['user'] = {
                'id': 'test_user_id',
                'name': 'Test User',
                'email': 'test@example.com'
            }
        
        response = self.client.get('/')
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'WireGuard Clients', response.data)
        self.assertIn(b'Test User', response.data)
        
    def test_create_client_web(self):
        """Тест: создание клиента через веб-интерфейс"""
        config.AUTH_ENABLED = False
        
        response = self.client.post('/', data={'client_name': 'web_test_client'})
        self.assertEqual(response.status_code, 302)  # Редирект после создания
        
        # Проверяем, что файл создан
        client_path = os.path.join(config.CLIENTS_DIR, "web_test_client.conf")
        self.assertTrue(os.path.exists(client_path))
        
    def test_api_create_client_without_auth(self):
        """Тест: создание клиента через API без авторизации"""
        config.API_AUTH_ENABLED = False
        
        response = self.client.post('/api/clients', 
                                  json={'name': 'api_test_client'},
                                  content_type='application/json')
        self.assertEqual(response.status_code, 201)
        
        data = response.get_json()
        self.assertEqual(data['message'], 'Client created')
        self.assertIn('config', data)
        
    def test_api_create_client_with_auth(self):
        """Тест: создание клиента через API с авторизацией"""
        config.API_AUTH_ENABLED = True
        
        # Без авторизации
        response = self.client.post('/api/clients', 
                                  json={'name': 'api_test_client'},
                                  content_type='application/json')
        self.assertEqual(response.status_code, 401)
        
        # С авторизацией
        import base64
        credentials = base64.b64encode(f"{config.API_USERNAME}:{config.API_PASSWORD}".encode()).decode()
        headers = {'Authorization': f'Basic {credentials}'}
        
        response = self.client.post('/api/clients', 
                                  json={'name': 'api_test_client'},
                                  content_type='application/json',
                                  headers=headers)
        self.assertEqual(response.status_code, 201)
        
    def test_web_client_config_endpoint(self):
        """Тест: новый веб-эндпоинт для получения конфигурации клиента"""
        config.AUTH_ENABLED = False
        
        # Создаем клиента
        client_name = "web_config_test"
        client_config = """[Interface]
PrivateKey = test_private_key
Address = 10.80.0.2/22

[Peer]
PublicKey = test_server_public_key
PresharedKey = test_preshared_key
Endpoint = test.example.com:51830
AllowedIPs = 192.168.1.1/32
PersistentKeepalive = 25
"""
        client_path = os.path.join(config.CLIENTS_DIR, f"{client_name}.conf")
        with open(client_path, "w") as f:
            f.write(client_config)
        
        # Запрашиваем конфигурацию через веб-эндпоинт
        response = self.client.get(f'/web/client/{client_name}')
        self.assertEqual(response.status_code, 200)
        
        data = response.get_json()
        self.assertEqual(data['name'], client_name)
        self.assertIn('PrivateKey', data['config'])
        
    def test_web_client_config_not_found(self):
        """Тест: веб-эндпоинт возвращает 404 для несуществующего клиента"""
        config.AUTH_ENABLED = False
        
        response = self.client.get('/web/client/nonexistent_client')
        self.assertEqual(response.status_code, 404)
        
        data = response.get_json()
        self.assertEqual(data['error'], 'Client not found')
        
    def test_pagination_functionality(self):
        """Тест: функциональность пагинации"""
        config.AUTH_ENABLED = False
        
        # Создаем много клиентов
        for i in range(75):  # Больше чем PER_PAGE (50)
            client_config = f"""[Interface]
PrivateKey = test_private_key_{i}
Address = 10.80.0.{i+2}/22

[Peer]
PublicKey = test_server_public_key
PresharedKey = test_preshared_key_{i}
Endpoint = test.example.com:51830
AllowedIPs = 192.168.1.1/32
PersistentKeepalive = 25
"""
            with open(os.path.join(config.CLIENTS_DIR, f"client_{i:03d}.conf"), "w") as f:
                f.write(client_config)
        
        # Тестируем первую страницу
        response = self.client.get('/?page=1')
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'Page 1 of 2', response.data)
        
        # Тестируем вторую страницу
        response = self.client.get('/?page=2')
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'Page 2 of 2', response.data)
        
    def test_search_functionality(self):
        """Тест: функциональность поиска"""
        config.AUTH_ENABLED = False
        
        # Создаем клиентов с разными именами
        clients_data = [
            ("production_server", "10.80.0.2"),
            ("test_client", "10.80.0.3"),
            ("development_env", "10.80.0.4"),
            ("prod_database", "10.80.0.5")
        ]
        
        for name, ip in clients_data:
            client_config = f"""[Interface]
PrivateKey = test_private_key_{name}
Address = {ip}/22

[Peer]
PublicKey = test_server_public_key
PresharedKey = test_preshared_key_{name}
Endpoint = test.example.com:51830
AllowedIPs = 192.168.1.1/32
PersistentKeepalive = 25
"""
            with open(os.path.join(config.CLIENTS_DIR, f"{name}.conf"), "w") as f:
                f.write(client_config)
        
        # Поиск по имени
        response = self.client.get('/?search=prod')
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'production_server', response.data)
        self.assertIn(b'prod_database', response.data)
        self.assertNotIn(b'test_client', response.data)
        
        # Поиск по IP
        response = self.client.get('/?search=10.80.0.3')
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'test_client', response.data)
        self.assertNotIn(b'production_server', response.data)


class TestConcurrency(unittest.TestCase):
    """Тесты для проверки работы в многопоточной среде"""
    
    def setUp(self):
        """Настройка тестового окружения"""
        self.test_dir = tempfile.mkdtemp()
        self.original_clients_dir = config.CLIENTS_DIR
        config.CLIENTS_DIR = self.test_dir
        
        # Мокаем команды WireGuard
        self.mock_run_command = patch('wireguard.run_command').start()
        self.mock_run_command.return_value = "mocked_output"
        
        self.mock_generate_keypair = patch('wireguard.generate_keypair').start()
        self.mock_generate_keypair.return_value = ("private_key", "public_key")
        
    def tearDown(self):
        """Очистка после тестов"""
        patch.stopall()
        shutil.rmtree(self.test_dir)
        config.CLIENTS_DIR = self.original_clients_dir
        
    def test_concurrent_client_creation(self):
        """Тест: одновременное создание клиентов не приводит к дублированию IP"""
        def create_client_thread(client_name, results, index):
            try:
                config_data = wireguard.add_client(client_name)
                results[index] = config_data
            except Exception as e:
                results[index] = str(e)
        
        # Создаем несколько потоков для одновременного создания клиентов
        threads = []
        results = {}
        num_threads = 10
        
        for i in range(num_threads):
            thread = threading.Thread(
                target=create_client_thread,
                args=(f"concurrent_client_{i}", results, i)
            )
            threads.append(thread)
        
        # Запускаем все потоки одновременно
        for thread in threads:
            thread.start()
        
        # Ждем завершения всех потоков
        for thread in threads:
            thread.join()
        
        # Проверяем, что все клиенты были созданы успешно
        self.assertEqual(len(results), num_threads)
        
        # Извлекаем IP адреса из созданных конфигураций
        created_ips = set()
        for result in results.values():
            if isinstance(result, str) and "Address = " in result:
                for line in result.split('\n'):
                    if line.startswith('Address = '):
                        ip = line.split(' = ')[1].strip().split('/')[0]
                        created_ips.add(ip)
        
        # Проверяем, что все IP адреса уникальны
        self.assertEqual(len(created_ips), num_threads, 
                        f"Обнаружено дублирование IP адресов: {created_ips}")


class TestUtils(unittest.TestCase):
    """Тесты для функций utils.py"""
    
    def setUp(self):
        """Настройка тестового окружения"""
        # Мокаем subprocess для тестирования run_command
        self.mock_subprocess = patch('utils.subprocess').start()
        
    def tearDown(self):
        """Очистка после тестов"""
        patch.stopall()
        
    def test_run_command_success(self):
        """Тест: успешное выполнение команды"""
        # Настраиваем мок
        mock_process = MagicMock()
        mock_process.communicate.return_value = (b"success output", b"")
        mock_process.returncode = 0
        self.mock_subprocess.Popen.return_value = mock_process
        
        # Выполняем команду
        result = utils.run_command(["echo", "test"])
        
        # Проверяем результат
        self.assertEqual(result, "success output")
        
    def test_run_command_with_input(self):
        """Тест: выполнение команды с входными данными"""
        # Настраиваем мок
        mock_process = MagicMock()
        mock_process.communicate.return_value = (b"output with input", b"")
        mock_process.returncode = 0
        self.mock_subprocess.Popen.return_value = mock_process
        
        # Выполняем команду с входными данными
        result = utils.run_command(["cat"], input_data="test input")
        
        # Проверяем результат
        self.assertEqual(result, "output with input")
        # Проверяем, что входные данные были переданы
        mock_process.communicate.assert_called_once_with(input=b"test input")
        
    def test_run_command_failure(self):
        """Тест: обработка ошибки выполнения команды"""
        # Настраиваем мок для ошибки
        mock_process = MagicMock()
        mock_process.communicate.return_value = (b"", b"error message")
        mock_process.returncode = 1
        self.mock_subprocess.Popen.return_value = mock_process
        
        # Выполняем команду, которая должна завершиться с ошибкой
        with self.assertRaises(Exception) as context:
            utils.run_command(["false"])
        
        self.assertIn("Command failed", str(context.exception))
        
    def test_generate_keypair(self):
        """Тест: генерация пары ключей"""
        # Настраиваем моки для двух вызовов subprocess
        mock_process1 = MagicMock()
        mock_process1.communicate.return_value = (b"private_key_data", b"")
        mock_process1.returncode = 0
        
        mock_process2 = MagicMock()
        mock_process2.communicate.return_value = (b"public_key_data", b"")
        mock_process2.returncode = 0
        
        self.mock_subprocess.Popen.side_effect = [mock_process1, mock_process2]
        
        # Генерируем пару ключей
        private_key, public_key = utils.generate_keypair()
        
        # Проверяем результат
        self.assertEqual(private_key, "private_key_data")
        self.assertEqual(public_key, "public_key_data")


if __name__ == '__main__':
    # Запускаем тесты с подробным выводом
    unittest.main(verbosity=2)