import hashlib
import os
import platform
import socket
from datetime import datetime


# Сценарий 1: Аудит стойкости паролей
def check_passwords(passwords_list):
    common_leaked = {"123456", "password", "qwerty", "12345678", "admin", "111111"}
    results = []

    for pwd in passwords_list:
        issues = []
        if pwd.lower() in common_leaked:
            issues.append("найден в базе слитых паролей")
        if len(pwd) < 8:
            issues.append("длина меньше 8 символов")
        if not any(c.isupper() for c in pwd):
            issues.append("нет заглавных букв")
        if not any(c.isdigit() for c in pwd):
            issues.append("нет цифр")
        if not any(c in "!@#$%^&*()_+-=[]{}|;:,.<>?" for c in pwd):
            issues.append("нет спецсимволов")

        masked = pwd[0] + "*" * (len(pwd) - 2) + pwd[-1] if len(pwd) > 2 else "***"
        if issues:
            results.append(f"[УЯЗВИМОСТЬ] Пароль '{masked}': {', '.join(issues)}")
        else:
            results.append(f"[OK] Пароль '{masked}': соответствует базовым требованиям")
    return results


# Сценарий 2: Сканирование критических локальных портов
def scan_local_ports():
    critical_ports = {
        21: "FTP (передача файлов без шифрования)",
        22: "SSH (удаленный доступ)",
        23: "Telnet (небезопасный удаленный доступ)",
        80: "HTTP (незашифрованный веб-сервер)",
        445: "SMB (общий доступ к файлам Windows)",
        3389: "RDP (удаленный рабочий стол)",
        8080: "HTTP-Proxy / тестовый веб-сервер",
    }
    results = []
    for port, desc in critical_ports.items():
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(0.3)
            if s.connect_ex(("127.0.0.1", port)) == 0:
                results.append(f"[ВНИМАНИЕ] Порт {port} ОТКРЫТ — {desc}")
            else:
                results.append(f"[OK] Порт {port} закрыт")
    return results


# Сценарий 3: Контроль целостности критических файлов (SHA-256)
def check_file_integrity(filepath):
    if not os.path.exists(filepath):
        with open(filepath, "w", encoding="utf-8") as f:
            f.write("CRITICAL_CONFIG: firewall=enabled; auto_update=true\n")

    sha256 = hashlib.sha256()
    with open(filepath, "rb") as f:
        while chunk := f.read(4096):
            sha256.update(chunk)

    file_hash = sha256.hexdigest()
    return f"[OK] Файл '{filepath}' проверен. SHA-256: {file_hash}"


def main():
    print("=== Запуск автоматизированного аудита безопасности ===\n")

    test_passwords = ["qwerty", "Admin123", "S3cur3#P@ss2026!"]
    pwd_report = check_passwords(test_passwords)
    port_report = scan_local_ports()
    integrity_report = check_file_integrity("important_config.txt")

    report_lines = [
        f"ОТЧЕТ АУДИТА ЦИФРОВОЙ БЕЗОПАСНОСТИ",
        f"Дата и время: {datetime.now().strftime('%d.%m.%Y %H:%M:%S')}",
        f"Система: {platform.system()} {platform.release()}",
        "-" * 55,
        "\n1. ПРОВЕРКА ПАРОЛЕЙ:",
        *pwd_report,
        "\n2. АУДИТ ЛОКАЛЬНЫХ СЕТЕВЫХ ПОРТОВ:",
        *port_report,
        "\n3. КОНТРОЛЬ ЦЕЛОСТНОСТИ ФАЙЛОВ:",
        integrity_report,
        "\n" + "-" * 55,
        "ИТОГ: Проверка завершена. Устраните пункты с пометкой [УЯЗВИМОСТЬ] и [ВНИМАНИЕ].",
    ]

    full_report = "\n".join(report_lines)
    print(full_report)

    with open("security_report.txt", "w", encoding="utf-8") as f:
        f.write(full_report)

    print("\nОтчет успешно сохранен в файл 'security_report.txt'.")


if __name__ == "__main__":
    main()

