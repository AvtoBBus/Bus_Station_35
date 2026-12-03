import os
import time
import json
import re
import subprocess
import requests
import pandas as pd
import numpy as np
from urllib.parse import urlparse, parse_qs
from sklearn.metrics import (
    roc_auc_score, average_precision_score, 
    confusion_matrix, accuracy_score, roc_curve
)
from concurrent.futures import ThreadPoolExecutor

# --- НАСТРОЙКИ ---
DATA_PATH = './XSSDetector.ML/ml/datasets/processed/mendeley_data.csv'
LOG_DIR = './crs_logs'
LOG_FILE = os.path.join(LOG_DIR, 'modsec_audit.log')
COMPOSE_FILE = 'docker-compose.crs.yml'
URL = "http://localhost:8080/"

MAX_SAMPLES = 10000
MAX_WORKERS = 1  # Уменьшили, чтобы Nginx не терял логи
# ----------------

def wait_for_waf(timeout=120):
    start_time = time.time()
    while time.time() - start_time < timeout:
        try:
            r = requests.get(f"{URL}", timeout=2)
            if r.status_code in [200, 404, 403, 502]:
                return True
        except requests.exceptions.ConnectionError:
            pass
        time.sleep(1)
    return False

def extract_anomaly_score(tx):
    total_score = 0.0
    if not tx.get('messages'):
        return total_score
    for msg in tx['messages']:
        rid = str(msg.get('ruleId', ''))
        if rid == '949110' or rid.startswith('95'):
            continue
        sev_str = str(msg.get('details', {}).get('severity', '0'))
        if sev_str == '2': total_score += 5
        elif sev_str == '3': total_score += 4
        elif sev_str == '4': total_score += 3
        elif sev_str == '5': total_score += 2
    return total_score

def send_request(item):
    """Отправляет запрос с уникальным ID."""
    idx, row = item
    text = str(row['text'])
    if len(text) > 4000: # Nginx не любит длинные URL
        return
    try:
        # Добавляем уникальный параметр id
        url = f"{URL}?id={idx}&q={requests.utils.quote(text)}"
        requests.get(url, timeout=10)
    except Exception:
        pass

def parse_logs_to_dict():
    """Возвращает словарь {id: (score, blocked)}."""
    log_data = {}
    if not os.path.exists(LOG_FILE):
        return log_data
    with open(LOG_FILE, 'r') as f:
        for line in f:
            try:
                tx = json.loads(line).get('transaction', {})
                uri = tx.get('request', {}).get('uri', '')
                params = parse_qs(urlparse(uri).query)
                if 'id' in params:
                    req_id = params['id'][0]
                    http_code = tx.get('response', {}).get('http_code')
                    is_blocked = (http_code == 403) or tx.get('is_interrupted', False)
                    score = extract_anomaly_score(tx)
                    log_data[req_id] = (score, int(is_blocked))
            except json.JSONDecodeError:
                continue
    return log_data

def calculate_tpr_at_fpr(y_true, y_scores, target_fpr=0.01):
    fpr, tpr, _ = roc_curve(y_true, y_scores)
    valid_indices = np.where(fpr <= target_fpr)[0]
    if len(valid_indices) == 0:
        return 0.0
    return float(np.max(tpr[valid_indices]))

def run_for_paranoia_level(pl, df):
    print(f"\n{'='*50}\nЗАПУСК OWASP CRS PL{pl}\n{'='*50}")
    
    env = os.environ.copy()
    env['PARANOIA'] = str(pl)
    
    subprocess.run(["docker-compose", "-f", COMPOSE_FILE, "down"], capture_output=True)
    subprocess.run(
        ["docker-compose", "-f", COMPOSE_FILE, "up", "-d", "--force-recreate"], 
        env=env, capture_output=True
    )
    
    if not wait_for_waf():
        print("Ошибка: WAF не запустился.")
        print(subprocess.run(["docker", "logs", "crs_test"], capture_output=True, text=True).stdout[-3000:])
        return None

    if os.path.exists(LOG_FILE):
        with open(LOG_FILE, 'w') as f:
            f.write('')

    print(f"Отправка {len(df)} запросов...")
    start_time = time.time()
    
    items = list(df.iterrows())
    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
        list(executor.map(send_request, items))
    
    print(f"Отправка завершена за {time.time() - start_time:.1f} сек.")
    time.sleep(20)
    
    # ВАЖНО: Останавливаем контейнер, чтобы Nginx принудительно сбросил логи на диск
    print("Остановка контейнера для сброса логов на диск...")
    subprocess.run(["docker-compose", "-f", COMPOSE_FILE, "stop"], capture_output=True)
    time.sleep(30) # Ждем файловых операций

    log_data = parse_logs_to_dict()
    print(f"[*] Извлечено уникальных ID из логов: {len(log_data)}")
    
    y_true, y_scores, y_pred = [], [], []
    for idx, row in df.iterrows():
        req_id = str(idx)
        if req_id in log_data:
            score, blocked = log_data[req_id]
            y_true.append(int(row['label']))
            y_scores.append(score)
            y_pred.append(blocked)
            
    n_test = len(y_true)
    print(f"[*] Сопоставлено записей: {n_test} из {len(df)}")
    
    if n_test == 0:
        return None

    roc_auc = roc_auc_score(y_true, y_scores) if len(set(y_true)) > 1 else 0.5
    pr_auc = average_precision_score(y_true, y_scores) if len(set(y_true)) > 1 else 0.0
    tpr_at_1fpr = calculate_tpr_at_fpr(y_true, y_scores, 0.01)
    
    cm = confusion_matrix(y_true, y_pred)
    tn, fp, fn, tp = cm.ravel()
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    accuracy = accuracy_score(y_true, y_pred)
    
    metrics = {
        'Model': f'CRS PL{pl}',
        'ROC-AUC': round(roc_auc, 4),
        'PR-AUC': round(pr_auc, 4),
        'TPR@1%FPR': round(tpr_at_1fpr, 4),
        'FPR': round(fpr, 4),
        'Accuracy': round(accuracy, 4),
        'n_test': n_test
    }
    
    print(f"PL{pl} Результаты: {metrics}")
    return metrics

def main():
    os.makedirs(LOG_DIR, exist_ok=True)
    
    print("Загрузка датасета...")
    df_all = pd.read_csv(DATA_PATH).dropna(subset=['text', 'label'])
    
    samples = []
    for label in [0, 1]:
        subset = df_all[df_all['label'] == label]
        n = min(len(subset), MAX_SAMPLES // 2)
        samples.append(subset.sample(n=n, random_state=42))
    
    # reset_index(drop=True) гарантирует, что индексы будут от 0 до 9999
    df = pd.concat(samples).sample(frac=1, random_state=42).reset_index(drop=True)
    print(f"В выборке: {len(df)} записей")
    
    results = []
    for pl in [1, 2, 3, 4]:
        res = run_for_paranoia_level(pl, df)
        if res:
            results.append(res)
            
    if results:
        print("\n" + "="*50)
        print("ИТОГОВОЕ СРАВНЕНИЕ УРОВНЕЙ ПАРАНОЙИ")
        print("="*50)
        res_df = pd.DataFrame(results)
        cols = ['Model', 'ROC-AUC', 'PR-AUC', 'TPR@1%FPR', 'FPR', 'Accuracy', 'n_test']
        print(res_df[cols].to_string(index=False))
        res_df.to_csv('./XSSDetector.ML/results/crs_all_pl_results.csv', index=False)

if __name__ == '__main__':
    main()