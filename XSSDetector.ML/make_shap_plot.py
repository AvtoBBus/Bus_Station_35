import pandas as pd
import shap
import matplotlib.pyplot as plt
import numpy as np
import pickle  # Импортируем pickle вместо json
from catboost import CatBoostClassifier, Pool

from ml.features.extract_features import extract_features
from ml.features.preprocess import decode_recursive

MODEL_PATH = './ml/models/catboost/weights/catboost_xss_model.cbm'
DATA_PATH = './ml/datasets/processed/mendeley_data.csv' 
METADATA_PATH = './ml/models/catboost/weights/model_metadata.pkl' 
# ----------------

def generate_plots():
    # 1. Загружаем модель
    model = CatBoostClassifier()
    model.load_model(MODEL_PATH)
    feature_names = model.feature_names_
    print(f"Модель ожидает {len(feature_names)} признаков.")

    # 2. Загружаем метаданные через pickle
    cat_features = []
    try:
        with open(METADATA_PATH, 'rb') as f: # 'rb' - режим чтения бинарных файлов
            metadata = pickle.load(f)
            
            # Пытаемся достать cat_features (может быть словарем или объектом)
            if isinstance(metadata, dict):
                cat_features = metadata.get('cat_features', [])
            else:
                cat_features = getattr(metadata, 'cat_features', [])
                
            print(f"Успешно загружены метаданные. Категориальных признаков: {len(cat_features)}")
    except Exception as e:
        print(f"Не удалось загрузить метаданные: {e}. Работаем без категориальных признаков.")

    # 3. Загружаем данные
    df = pd.read_csv(DATA_PATH)
    benign = df[df['label'] == 0].sample(min(100, len(df[df['label'] == 0])), random_state=42)
    malicious = df[df['label'] == 1].sample(min(100, len(df[df['label'] == 1])), random_state=42)
    sample_df = pd.concat([benign, malicious]).sample(frac=1, random_state=42).reset_index(drop=True)
    
    print("Извлекаем признаки...")
    features_list = [extract_features(decode_recursive(str(text))) for text in sample_df['text']]
    X_sample = pd.DataFrame(features_list)
    
    # 4. СТРОГО ВЫРАВНИВАЕМ КОЛОНКИ ПО МОДЕЛИ
    X_sample = X_sample.reindex(columns=feature_names, fill_value=0)

    # 5. Приводим категориальные колонки к типу category (решает ошибку CatBoost)
    for col in cat_features:
        if col in X_sample.columns:
            X_sample[col] = X_sample[col].astype(str).astype('category') # На всякий случай приводим к строке, затем к категории

    # 6. Создаем Pool
    text_features = ['text'] if 'text' in X_sample.columns else None
    pool = Pool(
        X_sample, 
        cat_features=cat_features, # Передаем список категориальных фичей
        text_features=text_features
    )
    
    # 7. Считаем SHAP
    print("Считаем SHAP...")
    shap_values_all = model.get_feature_importance(pool, type='ShapValues')
    
    shap_values = shap_values_all[:, :-1] 
    base_values = shap_values_all[:, -1]
    
    # ==========================================
    # ГРАФИК 1: Summary Plot
    # ==========================================
    plt.figure(figsize=(10, 7))
    
    X_plot = X_sample.drop(columns=['text']) if 'text' in X_sample.columns else X_sample
    
    if 'text' in X_sample.columns:
        text_idx = X_sample.columns.get_loc('text')
        shap_values_plot = np.delete(shap_values, text_idx, axis=1)
    else:
        shap_values_plot = shap_values

    # Для красивой отрисовки приводим категориальные колонки в X_plot обратно к числам или строкам
    # (SHAP summary plot нормально работает с pandas category)
    shap.summary_plot(
        shap_values_plot, 
        X_plot, 
        max_display=15,
        show=False
    )
    plt.title("Глобальная важность признаков (TreeSHAP) для CatBoost", fontsize=14, pad=20)
    plt.tight_layout()
    plt.savefig('shap_summary_plot.png', dpi=300, bbox_inches='tight')
    plt.close()
    print("✅ Сохранено: shap_summary_plot.png")

    # ==========================================
    # ГРАФИК 2: Waterfall Plot (Локальное объяснение)
    # ==========================================
    malicious_idx = np.where(sample_df['label'].values == 1)[0][0]
    
    plt.figure(figsize=(10, 6))
    
    shap.waterfall_plot(
        shap.Explanation(
            values=shap_values_plot[malicious_idx], 
            base_values=base_values[malicious_idx],
            data=X_plot.iloc[malicious_idx].values,
            feature_names=X_plot.columns.tolist()
        ),
        max_display=10,
        show=False
    )
    plt.title("Локальное объяснение конкретного XSS-запроса", fontsize=14, pad=20)
    plt.tight_layout()
    plt.savefig('shap_waterfall_plot.png', dpi=300, bbox_inches='tight')
    plt.close()
    print("✅ Сохранено: shap_waterfall_plot.png")

if __name__ == '__main__':
    generate_plots()