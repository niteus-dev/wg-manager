#!/usr/bin/env python3
"""
Тесты для проверки исправлений в WireGuard Manager:
1. Проблема дублирования IP адресов
2. Кнопка перехода на последнюю страницу
3. Авторизация при suspend клиента
"""

import unittest
import os
import tempfile
import shutil
import threading
import time
from unittest.mock import patch, MagicMock, mock_open
import sys

# Добавляем текущую директорию в путь для импорта модулей
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from app import app
import wireguard
import config


class TestIPDuplicationFix(unittest.TestCase):
    """Тесты для проверки исправления дублирования IP адресов"""
    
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
        
    def test_concurrent_client_creation_no_ip_duplication(self):
        """Тест: одновременное создание клиентов не должно приводить к дублированию IP"""
        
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
        
        # Функция для создания клиента в отдельном потоке
        def create_client_thread(client_name, results, index):
            try:
                config_data = wireguard.add_client(client_name)
                results[index] = config_data
            except Exception as e:
                results[index] = str(e)
        
        # Создаем несколько потоков для одновременного создания клиентов
        threads = []
        results = {}
        num_threads = 5
        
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
        
    def test_client_name_uniqueness(self):
        """Тест: нельзя создать клиента с уже существующим именем"""
        
        # Создаем первого клиента
        wireguard.add_client("test_client")
        
        # Пытаемся создать клиента с тем же именем
        with self.assertRaises(Exception) as context:
            wireguard.add_client("test_client")
        
        self.assertIn("already exists", str(context.exception))


class TestPaginationFix(unittest.TestCase):
    """Тесты для проверки исправления пагинации"""
    
    def setUp(self):
        """Настройка тестового окружения"""
        self.app = app
        self.app.config['TESTING'] = True
        self.client = self.app.test_client()
        
        # Отключаем авторизацию для тестов
        self.original_auth_enabled = config.AUTH_ENABLED
        config.AUTH_ENABLED = False
        
    def tearDown(self):
        """Очистка после тестов"""
        config.AUTH_ENABLED = self.original_auth_enabled
        
    @patch('routes.list_clients_with_ips')
    def test_pagination_with_last_page_button(self, mock_list_clients):
        """Тест: проверка наличия кнопки 'Last' в пагинации"""
        
        # Создаем много клиентов для тестирования пагинации
        mock_clients = []
        for i in range(150):  # Больше чем PER_PAGE (50)
            mock_clients.append({
                "name": f"client_{i:03d}",
                "ip": f"10.80.0.{i+2}"
            })
        
        mock_list_clients.return_value = mock_clients
        
        # Запрашиваем первую страницу
        response = self.client.get('/?page=1')
        self.assertEqual(response.status_code, 200)
        
        # Проверяем наличие кнопки "Last"
        self.assertIn(b'Last', response.data)
        # На первой странице кнопка "First" не отображается, это нормально
        
        # Проверяем правильность ссылки на последнюю страницу
        self.assertIn(b'?page=3', response.data)  # 150 клиентов / 50 на страницу = 3 страницы
        
    @patch('routes.list_clients_with_ips')
    def test_pagination_with_search_preserves_query(self, mock_list_clients):
        """Тест: поиск сохраняется в ссылках пагинации"""
        
        mock_clients = []
        for i in range(100):
            mock_clients.append({
                "name": f"test_client_{i:03d}",
                "ip": f"10.80.0.{i+2}"
            })
        
        mock_list_clients.return_value = mock_clients
        
        # Запрашиваем с поиском
        response = self.client.get('/?page=1&search=test')
        self.assertEqual(response.status_code, 200)
        
        # Проверяем, что поисковый запрос сохраняется в ссылках пагинации
        self.assertIn(b'&search=test', response.data)


class TestSuspendAuthFix(unittest.TestCase):
    """Тесты для проверки исправления авторизации при suspend"""
    
    def setUp(self):
        """Настройка тестового окружения"""
        self.app = app
        self.app.config['TESTING'] = True
        self.client = self.app.test_client()
        
        # Включаем авторизацию для тестов
        self.original_auth_enabled = config.AUTH_ENABLED
        config.AUTH_ENABLED = True
        
        # Мокаем функции suspend/unsuspend
        self.mock_suspend = patch('routes.suspend_client').start()
        self.mock_unsuspend = patch('routes.unsuspend_client').start()
        self.mock_suspend.return_value = True
        self.mock_unsuspend.return_value = True
        
    def tearDown(self):
        """Очистка после тестов"""
        patch.stopall()
        config.AUTH_ENABLED = self.original_auth_enabled
        
    def test_suspend_requires_web_auth(self):
        """Тест: suspend через веб-интерфейс требует авторизации"""
        
        # Пытаемся suspend без авторизации
        response = self.client.post('/client/test_client/suspend')
        
        # Должно перенаправить на страницу входа
        self.assertEqual(response.status_code, 302)
        self.assertIn('/login', response.location)
        
    def test_unsuspend_requires_web_auth(self):
        """Тест: unsuspend через веб-интерфейс требует авторизации"""
        
        # Пытаемся unsuspend без авторизации
        response = self.client.post('/client/test_client/unsuspend')
        
        # Должно перенаправить на страницу входа
        self.assertEqual(response.status_code, 302)
        self.assertIn('/login', response.location)
        
    def test_suspend_with_auth_works(self):
        """Тест: suspend работает с авторизацией"""
        
        # Симулируем авторизованную сессию
        with self.client.session_transaction() as sess:
            sess['user'] = {
                'id': 'test_user_id',
                'name': 'Test User',
                'email': 'test@example.com'
            }
        
        # Пытаемся suspend с авторизацией
        response = self.client.post('/client/test_client/suspend')
        
        # Должно перенаправить на главную страницу
        self.assertEqual(response.status_code, 302)
        self.assertIn('/', response.location)
        
        # Проверяем, что функция suspend была вызвана
        self.mock_suspend.assert_called_once_with('test_client')


class TestIntegration(unittest.TestCase):
    """Интеграционные тесты"""
    
    def setUp(self):
        """Настройка тестового окружения"""
        self.test_dir = tempfile.mkdtemp()
        self.original_clients_dir = config.CLIENTS_DIR
        config.CLIENTS_DIR = self.test_dir
        
        self.app = app
        self.app.config['TESTING'] = True
        self.client = self.app.test_client()
        
        # Отключаем авторизацию для интеграционных тестов
        self.original_auth_enabled = config.AUTH_ENABLED
        self.original_api_auth_enabled = config.API_AUTH_ENABLED
        config.AUTH_ENABLED = False
        config.API_AUTH_ENABLED = False
        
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
        
    def test_full_client_lifecycle(self):
        """Тест: полный жизненный цикл клиента"""
        
        # 1. Создаем клиента через веб-интерфейс
        response = self.client.post('/', data={'client_name': 'integration_test_client'})
        self.assertEqual(response.status_code, 302)  # Редирект после создания
        
        # 2. Проверяем, что клиент появился в списке
        response = self.client.get('/')
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'integration_test_client', response.data)
        
        # 3. Получаем конфигурацию клиента
        response = self.client.get('/client/integration_test_client')
        self.assertEqual(response.status_code, 200)
        
        # 4. Проверяем API для получения конфигурации
        response = self.client.get('/api/client/integration_test_client')
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertEqual(data['name'], 'integration_test_client')
        self.assertIn('config', data)


if __name__ == '__main__':
    # Запускаем тесты
    unittest.main(verbosity=2)