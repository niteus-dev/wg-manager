import subprocess

def run_command(command, input_data=None):
    """Выполняет команду и возвращает результат stdout"""
    try:
        # Если есть входные данные, передаем их как bytes
        stdin_data = input_data.encode() if input_data else None
        
        process = subprocess.Popen(
            command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE
        )
        
        stdout, stderr = process.communicate(input=stdin_data)
        
        if process.returncode != 0:
            error_msg = stderr.decode().strip() if stderr else "Unknown error"
            raise Exception(f"Command failed with code {process.returncode}: {error_msg}")
        
        return stdout.decode().strip()
        
    except Exception as e:
        print(f"Command execution error: {e}")
        raise

def generate_keypair():
    private_key = run_command(["wg", "genkey"])
    public_key = run_command(["wg", "pubkey"], input_data=private_key)
    return private_key, public_key
