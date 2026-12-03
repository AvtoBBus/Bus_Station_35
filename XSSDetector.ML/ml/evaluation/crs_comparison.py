"""
Скрипт для оценки ML-моделей на независимом тестовом наборе (пункт 2.5).
Собирает метрики: ROC-AUC, PR-AUC, TPR@1%FPR, FPR, Accuracy.
Результаты сохраняются в CRS_baseline/ml_evaluation_only.csv
"""

import argparse
import sys
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import (
    average_precision_score, 
    confusion_matrix,
    roc_auc_score,
)

# Добавляем корень проекта в sys.path
sys.path.append(str(Path(__file__).resolve().parent.parent.parent))
from ml.paths import PROJECT_ROOT, TEST_DATASET
from ml.evaluation.advanced_metrics import tpr_at_fpr
from ml.evaluation.scoring import score_texts
from ml.registry.loader import ModelRegistry

ROOT = PROJECT_ROOT
OUTPUT_DIR = ROOT / "CRS_baseline"


def summarize_scores(name: str, kind: str, labels, probs, threshold: float = 0.5) -> dict:
    """Единый набор метрик для ML-моделей."""
    labels = np.asarray(labels)
    probs = np.asarray(probs, dtype=float)
    preds = (probs >= threshold).astype(int)
    
    cm = confusion_matrix(labels, preds, labels=[0, 1])
    tn, fp, fn, tp = (int(x) for x in cm.ravel())
    nan = float('nan')
    two_classes = len(np.unique(labels)) > 1
    
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
    
    return {
        'model': name,
        'type': kind,
        'n_test': int(len(labels)),
        'roc_auc': float(roc_auc_score(labels, probs)) if two_classes else nan,
        'pr_auc': float(average_precision_score(labels, probs)) if two_classes else nan,
        'tpr_at_1pct_fpr': tpr_at_fpr(labels, probs, 0.01),
        'precision_xss': precision,
        'recall_xss': recall,
        'f1_xss': f1,
        'fpr': fp / (fp + tn) if (fp + tn) else nan,
        'tnr': tn / (fp + tn) if (fp + tn) else nan,
        'accuracy': (tp + tn) / len(labels) if len(labels) else nan,
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description='Оценка ML-моделей на независимом наборе (пункт 2.5)')
    parser.add_argument('--dataset', default=str(TEST_DATASET), help='Тестовый набор (text,label)')
    parser.add_argument('--models', nargs='*', default=None, help='Какие модели оценивать (по умолчанию все)')
    parser.add_argument('--max-samples', type=int, default=0, help='Стратифицированная подвыборка (0 = весь набор)')
    args = parser.parse_args(argv)

    dataset_path = Path(args.dataset)
    if not dataset_path.exists():
        print(f"Ошибка: датасет не найден: {dataset_path}")
        return 1
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    test_df = pd.read_csv(dataset_path).dropna(subset=['text', 'label'])
    
    # Если нужна подвыборка
    if args.max_samples and len(test_df) > args.max_samples:
        sampled_dfs = []
        for _, group in test_df.groupby('label'):
            n_samples = max(1, int(args.max_samples * len(group) / len(test_df)))
            sampled_dfs.append(group.sample(n=min(n_samples, len(group)), random_state=42))
        test_df = pd.concat(sampled_dfs).sample(frac=1, random_state=42).reset_index(drop=True)
        
    texts_raw = test_df['text'].astype(str).tolist()
    labels = test_df['label'].astype(int).values
    eval_set = dataset_path.name
    print(f'Набор {eval_set}: {len(labels)} примеров, XSS={int(labels.sum())}, Normal={int(len(labels) - labels.sum())}')

    # Получаем список моделей
    if args.models:
        names = args.models
    else:
        names = list(ModelRegistry().manifest.get('active_models', {}).keys())

    ml_rows = []
    for name in names:
        print(f"Оценка модели {name}...")
        try:
            probs = score_texts(name, texts_raw)
        except Exception as exc:
            print(f'  {name}: ошибка оценки: {exc}')
            probs = None
            
        if probs is None or len(probs) != len(labels):
            ml_rows.append({'model': name, 'type': 'ML', 'eval_set': eval_set, 'status': 'missing'})
            continue
            
        row = summarize_scores(name, 'ML', labels, probs)
        row['eval_set'] = eval_set
        ml_rows.append(row)

    comp = pd.DataFrame(ml_rows)
    comp.to_csv(OUTPUT_DIR / 'ml_evaluation_only.csv', index=False)
    
    show = [c for c in ['model', 'n_test', 'roc_auc', 'pr_auc', 'tpr_at_1pct_fpr', 'fpr', 'accuracy'] if c in comp.columns]
    
    print('\n' + '=' * 70)
    print(f'РЕЗУЛЬТАТЫ ML-МОДЕЛЕЙ НА НАБОРЕ {eval_set}')
    print('=' * 70)
    print(comp[show].round(4).fillna('missing').to_string(index=False))
    
    print('\nРезультаты сохранены в CRS_baseline/ml_evaluation_only.csv')
    return 0

if __name__ == '__main__':
    sys.exit(main())