
import json
import requests
import pandas as pd
import matplotlib.pyplot as plt
import argparse
import logging
import os
import time
from dotenv import load_dotenv

def load_config(filename):
    with open(filename, "r", encoding = "utf-8") as file:
        return json.load(file)

def read_suricata(filename):
    ip_addresses = {}

    try:
        with open(filename, "r", encoding = "utf-8") as file:
            for line in file:

                try:
                    event = json.loads(line)

                    if event["event_type"] == "dns":
                        ip = event["dest_ip"]

                        if ip in ip_addresses:
                            ip_addresses[ip] += 1
                        else:
                            ip_addresses[ip] = 1
                
                except (json.JSONDecodeError, KeyError, TypeError):
                    logging.warning("Некорректная запись в журнале")

    except (OSError, UnicodeError):
        logging.error(f"не удалось прочитать файл: {filename}")
    return ip_addresses

def check_virustotal(ip, api_key, config):
    url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"

    headers = {
        "x-apikey": api_key
    }

    try:
        response = requests.get(
            url,
            headers = headers,
            timeout = config["timeout"]
        )

        if response.status_code == 200:
            data = response.json()
            stats = data["data"]["attributes"]["last_analysis_stats"]
            stats["malicious"]
            stats["suspicious"]
            return stats, "ok"
        elif response.status_code == 429:
            logging.warning("Превышен лимит запросов VirusTotal")
            return None, "429"
        else: 
            logging.error(f"Ошибка API: {response.status_code}")
            return None, str(response.status_code)
    
    except requests.exceptions.Timeout:
        logging.error(f"Превышено время ожидания: {ip}")
    except requests.exceptions.RequestException:
        logging.error(f"Ошибка подключения к API: {ip}")
    except (KeyError, ValueError, TypeError):
        logging.error(f"Некорректный ответ API: {ip}")
    return None, "error"

def calculate_risk_score(requests_count, malicious, suspicious, config):

    score = (
        malicious * config["malicious_weight"]
        + suspicious * config["suspicious_weight"]
        + min(requests_count, config["dns_max_score"])
        )
    return min(score, 100)

def risk_level(score, config):
    if score is None:
        return "не определен"
    elif score >= config["critical_threshold"]:
        return "критический"
    elif score >= config["high_threshold"]:
        return "высокий"
    elif score >= config["medium_threshold"]:
        return "средний"
    else:
        return "низкий"

def action(risk, ip):
    if risk == "критический":
        return f"Имитация блокировки IP и уведомления: {ip}"
    elif risk == "высокий":
        return f"Имитация уведомления специалиста ИБ: {ip}"
    elif risk == "средний":
        return f"Предупреждение: {ip}"
    elif risk == "не определен":
        return f"Требуется дополнительная проверка: {ip}"
    else:
        return f"Событие зарегистрировано: {ip}"

def generate_reports(results, output):
    os.makedirs(output, exist_ok = True)
    columns = [
        "ip", "requests_count", "malicious",
        "suspicious", "risk_score", "risk_level",
        "reaction", "vt_status"
    ]
    df = pd.DataFrame(results, columns = columns)
    df.to_csv(
        os.path.join(output, "report.csv"),
        index = False,
        encoding = "utf-8-sig"
    )
    df.to_json(
        os.path.join(output, "report.json"),
        orient = "records",
        force_ascii = False,
        indent = 4
    )
    valid = df.dropna(subset = ["risk_score"])
    plt.figure(figsize = (10, 5))
    plt.bar(valid["ip"], valid["risk_score"])
    plt.title("Оценка риска IP адресов")
    plt.xlabel("IP адрес")
    plt.ylabel("Risk Score")
    plt.ylim(0, 100)

    if valid.empty:
        plt.text(
            0.5, 0.5, "нет данных для оценки",
            transform = plt.gca().transAxes,
            ha = "center"
        )
    plt.tight_layout()
    plt.savefig(os.path.join(output, "risk_scores.png"))
    plt.close()

    risk_counts = df["risk_level"].value_counts()
    risk_counts = risk_counts.reindex(
        [
            "низкий", "средний", "высокий",
            "критический", "не определен"
        ],
        fill_value = 0
    )
    
    plt.figure(figsize = (10,5))
    plt.bar(
        risk_counts.index,
        risk_counts.values,
        color = ["green", "gold", "orange", "red", "gray"]
    )
    plt.title("распредление ip по уровню риска")
    plt.xlabel("уровень риска")
    plt.ylabel("количество ip адресов")

    plt.tight_layout()
    plt.savefig(os.path.join(output, "risk_distribution.png"))
    plt.close()
    logging.info("отчеты и графики сформированы")
    print(df.to_string(index = False))

def main():
    logging.basicConfig(
        level = logging.INFO,
        format ="%(asctime)s | %(levelname)s | %(message)s",
        handlers = [
            logging.FileHandler(
                "monitoring.log",
                encoding = "utf-8"
            )
        ]
    )
    parser = argparse.ArgumentParser(
        description = "Система мониторинга угроз"
    )
    parser.add_argument("--log", default = None)
    parser.add_argument("--config", default = "config.json")
    parser.add_argument("--output", default = None)
    args = parser.parse_args()
    logging.info("система мониторинга запущена")

    try:
        config = load_config(args.config)
    except(OSError, ValueError) as e:
        logging.error("ошибка чтения конфигурации: {e}")
        print("ошибка чтения конфигурации: {e}")
        return
    
    args.log = args.log or config["log_path"]
    args.output = args.output or config["output_path"]
   
    load_dotenv()
    api_key = os.getenv("VT_API_KEY")

    if not api_key:
        logging.warning("API ключ отсутствует")
    
    ip_addresses = read_suricata(args.log)

    if not ip_addresses:
        logging.warning(
            "Нет данных Suricata. Используется резервный список IP"
        )

        print("Нет данных Suricata. Проверяем резервные IP")

        ip_addresses = {
            ip: 0 for ip in config["fallback_ips"]
        }

    results = []
    api_available = bool(api_key)

    for ip, requests_count in ip_addresses.items():
        stats = None
        status = "not_checked"

        if api_available:
            stats, status = check_virustotal(
                ip, api_key, config
            )

            if status in ("429", "401", "403"):
                api_available = False
            elif status != "error":
                time.sleep(config["request_delay"])

        if stats is not None:
            malicious = stats["malicious"]
            suspicious = stats["suspicious"]
            score = calculate_risk_score(
                requests_count,
                malicious,
                suspicious,
                config
            )
        else:
            malicious = None
            suspicious = None
            score = None
        
        risk = risk_level(score, config)
        reaction = action(risk, ip)
        result = {
            "ip": ip,
            "requests_count": requests_count,
            "malicious": malicious,
            "suspicious": suspicious,
            "risk_score": score,
            "risk_level": risk,
            "reaction": reaction,
            "vt_status": status
        }

        results.append(result)

        print(reaction)
        logging.info(reaction)

    generate_reports(results, args.output)
    logging.info("работа программы завершена")
    print("работа программы завершена")

if __name__ == "__main__":
    main()
