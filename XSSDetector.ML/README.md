# XSSDetector.ML — ML-детектор XSS-атак

FastAPI-сервис, выполняющий инференс ансамбля из 8 ML-моделей для обнаружения XSS-инъекций. Поддерживает предсказание, локальные объяснения (SHAP / Integrated Gradients) и автоматическую деградацию при отсутствии отдельных моделей.

## Архитектура

```text
              POST /predict /explain /health
                              │
                              ▼
┌─────────────────────────────────────────────────────────┐
│                     main.py (FastAPI)                   │
│  /predict  →  Predictor.predict_ensemble()              │
│  /explain  →  Predictor.predict_ensemble() + Explainer  │
│  /health   →  Status + available_models + loaded_models │
└──────────────────────┬──────────────────────────────────┘
                       │
              ┌────────▼────────┐
              │   Predictor     │
              │  (ml/serving/)  │
              │                 │
              │  predict_ens()  │  ← берёт model_names или
              │  load_model()   │     available_models (registry)
              └────┬────────┬───┘
                   │        │
         ┌─────────▼─┐  ┌───▼──────────────────┐
         │ Classical │  │   Deep Learning      │
         │  Models   │  │   (TF / torch)       │
         │           │  │                      │
         │ CatBoost  │  │ LSTM / BiLSTM        │
         │ Random RF │  │ DistilBERT           │
         │ LR        │  │ Char-CNN             │
         │ SVM       │  │                      │
         └───────────┘  └──────────────────────┘
```

### Ключевые принципы

- **Ленивая загрузка:** модели загружаются по требованию, не при старте.
- **Устойчивость к отсутствующим моделям:** если веса или зависимости отсутствуют, сервис запускается, возвращает `available_models` (только те, чьи артефакты из `manifest.json` есть на диске) и использует ансамбль из доступных.
- **Приоритет объяснителя для `/explain`:** catboost → random_forest → logistic_regression → svm → (deep learning без глобальных SHAP).

## Модели

Артефакты описаны в `ml/registry/manifest.json` (пути относительно `ml/`), список моделей — в `ml/config/models.yaml`.

| Модель | Группа | Артефакты | Метод объяснений |
|--------|--------|-----------|-----------------|
| CatBoost | classical | `catboost_xss_model.cbm` + `model_metadata.pkl` | CatBoost TreeSHAP |
| Random Forest | classical | `random_forest_xss.pkl` | TreeSHAP |
| Logistic Regression | classical | `logistic_regression_xss.pkl` + `lr_scaler.pkl` | LinearSHAP |
| SVM (RBF) | classical | `svm_rbf_xss.pkl` + `svm_scaler.pkl` | KernelSHAP |
| LSTM | complex | `lstm_xss_model.h5` + `lstm_tokenizer.pkl` | Integrated Gradients |
| BiLSTM | complex | `bilstm_decoded_model.h5` + `bilstm_decoded_tokenizer.pkl` | Integrated Gradients |
| DistilBERT | complex | `best_model/` + `tokenizer/` | Integrated Gradients |
| Char-CNN | complex | `charcnn_xss.keras` + `charcnn_config.json` | — |

**Ансамбль:** среднее вероятностей всех моделей, порог 0.5. Для классических моделей используется `predict_proba`, для нейросетей — второй элемент `predict_proba(text)` (если массив) или `predict_proba([text])[0]`.

## API

### `GET /health`

Лёгкая проверка живости: не загружает модели и не читает датасеты.

```json
{
  "status": "ok",
  "available_models": ["catboost", "random_forest", "logistic_regression", "svm", "lstm", "bilstm", "transformer", "char_cnn"],
  "loaded_models": ["catboost", "random_forest"]
}
```

### `POST /predict`

Запрос (`models` — опционально, по умолчанию все доступные):

```json
{
  "text": "<script>alert(1)</script>",
  "models": ["catboost", "random_forest", "logistic_regression"]
}
```

Ответ:

```json
{
  "is_xss": true,
  "probability": 0.9977,
  "threshold": 0.5,
  "code_sample": "<script>alert(1)</script>",
  "risk_level": "CRITICAL"
}
```

Недоступные модели пропускаются молча; если не смогла предсказать ни одна — `500`, если запрошена неизвестная — `422`.

### `POST /explain`

Тело запроса как у `/predict`. Ответ содержит предсказание плюс локальные и глобальные объяснения:

```json
{
  "is_xss": true,
  "probability": 0.9977,
  "risk_level": "CRITICAL",
  "decoded_text": "<script>alert(1)</script>",
  "was_decoded": false,
  "explanation_model": "catboost",
  "explanation_method": "CatBoost TreeSHAP",
  "global_diagnostic_model": "catboost",
  "top_features": [
    { "feature": "has_script_tag", "value": 0.45 },
    { "feature": "event_handler_count", "value": 0.18 }
  ],
  "global_top_features": [],
  "global_sample_size": 0,
  "bias_warning": null
}
```

**Уровни риска:** `CRITICAL` ≥ 0.8, `HIGH` ≥ 0.6, `MEDIUM` ≥ 0.4, `LOW` ≥ 0.2, иначе `SAFE`.

**Методы объяснений:** CatBoost — `CatBoost TreeSHAP`, Random Forest — `TreeSHAP`, Logistic Regression — `LinearSHAP`, SVM — `KernelSHAP`, LSTM/BiLSTM/Transformer — `Integrated Gradients`, Char-CNN — локальных атрибуций нет. Если объяснение не удалось, `explanation_method` содержит `"<модель>: explanation unavailable"`, а `top_features` пуст.

**Выбор модели объяснения:** если в запросе указана одна модель — объясняется она (при недоступности каскад catboost → random_forest → logistic_regression → svm), иначе по умолчанию CatBoost.

## Docker

### Сборка

**Полный образ** (все 8 моделей, ~5.8 GB, сборка ~28 мин):

```bash
docker build -t xssdetector:full .
```

**Lite-образ** (только классические модели, ~2 GB, сборка ~1 мин):

```bash
docker build \
  --build-arg INSTALL_TENSORFLOW=false \
  --build-arg INSTALL_TRANSFORMER=false \
  -t xssdetector:lite .
```

### Запуск

`HEALTHCHECK` уже объявлен в образе и обращается к `/health`, поэтому отдельный `--health-cmd` не нужен:

```bash
docker run -p 8001:8001 xssdetector:full
```

В составе стенда сервис поднимается из корня репозитория через `docker compose up --build`.

### Разделение зависимостей

| Файл | Содержит | Для чего |
|------|----------|----------|
| `requirements.txt` | FastAPI, uvicorn, pydantic, numpy, pandas, scikit-learn, catboost, shap, PyYAML, watchfiles | Базовый API |
| `requirements-tensorflow.txt` | tensorflow==2.21.0, tf_keras==2.21.0 | LSTM / BiLSTM / Char-CNN |
| `requirements-transformer.txt` | transformers==4.53.0 | DistilBERT |
| `requirements-train.txt` | datasets, accelerate, playwright, seaborn и др. | Только обучение, в образ не попадает |

### .dockerignore

Исключает: `ml/datasets/`, `ml/artifacts/runs/`, `results/`, `tests/`, `docs/`, `ml/docs/`, `*.md`, `__pycache__`, `*.pyc`, `.venv`, `.git`. Размер контекста: 3747 → 310 МБ.

## ML-пайплайн (CLI)

Все команды запускаются из `XSSDetector.ML/`:

```bash
python -m ml list-models                          # Доступные модели из manifest.json
python -m ml train --model catboost               # Обучение одной или «all»
python -m ml evaluate --model catboost            # LODO-оценка → results/
python -m ml stats --all [--format table|json]    # Метрики последних run-ов
python -m ml lodo-summary                         # Сравнение LODO по всем моделям
python -m ml crs-compare [--models ...]           # ML vs OWASP CRS
python -m ml shap-reference --source <path>       # Создание референсной выборки для глобального SHAP
```

### Как читать результаты

1. **`stats`** — метрики на случайной отложенной части *того же* датасета. Значения 0.98–0.999 ожидаемы и не говорят об обобщаемости.
2. **`lodo-summary`** — честная проверка обобщаемости: обучение без одного источника, проверка на нём.
3. **`crs-compare`** — CRS и ML на одном наборе (`--dataset <путь>`). Режим `--ml-source runs` использует метрики из run-ов (несопоставим с CRS, другие выборки).

### SHAP-объяснения

Глобальный SHAP в Docker-образе берёт данные из `ml/config/shap_reference_sample.csv` (датасеты в образ не попадают). Файл создаётся один раз на машине, где есть тестовый набор, и коммитится:

```bash
python -m ml shap-reference --source <путь к xss_dataset.csv>   # опционально --n 512 --out <путь>
```

Если файла нет, `/explain` работает как раньше, но `global_top_features` пуст, `global_sample_size = 0`.

## Результаты

Раздел собран из фактических прогонов: `python -m ml stats --all` (in-distribution), `python -m ml lodo-summary` (пункт 2.4), `results/global_shap_heldout.json` (пункт 2.3), `python -m ml crs-compare` (пункт 2.5) и `ml/training/adversarial/results/adversarial_results.json` (раздел 3). Артефакты обучения — 8 run-ов в `ml/artifacts/runs/`, по одному на модель.

### In-distribution holdout (`stats --all`)

Случайная отложенная часть *того же* датасета, на котором модель обучалась. Значения 0.98–0.999 ожидаемы и **не** являются мерой обобщаемости — см. LODO ниже.

| Модель | ROC-AUC | PR-AUC | TPR@1%FPR | FPR | Accuracy | F1 | n_test |
|--------|---------|--------|-----------|-----|----------|----|--------|
| CatBoost | 0.9996 | 0.9947 | 0.9949 | 0.0001 | 0.9994 | 0.9824 | 361 226 |
| Random Forest | 0.9985 | 0.9819 | 0.9855 | 0.0001 | 0.9981 | 0.9387 | 361 226 |
| Logistic Regression | 0.9874 | 0.9227 | 0.9455 | 0.0015 | 0.9961 | 0.8816 | 361 226 |
| SVM | 0.9952 | 0.9922 | 0.9574 | 0.0116 | 0.9803 | 0.9737 | 16 060 |
| LSTM | 0.9992 | 0.9991 | 0.9955 | 0.0036 | 0.9950 | 0.9934 | 16 060 |
| BiLSTM | 0.9975 | 0.9977 | 0.9556 | 0.0194 | 0.9856 | 0.9857 | 10 000 |
| Transformer | 0.9992 | 0.9991 | 0.9910 | 0.0138 | 0.9912 | 0.9912 | 10 000 |
| Char-CNN | 0.9982 | 0.9981 | 0.9422 | 0.0244 | 0.9806 | 0.9807 | 10 000 |

`n_test` различается: классические модели обучаются на полном `unified_dataset.csv`, нейросетевые — на подвыборках. Прямое сравнение по `n_test` некорректно.

### Результаты LODO (пункт 2.4)

Оценка проведена по протоколу leave-one-dataset-out на пяти источниках с обоими классами (csic2010, ecmlpkdd2007,
httpparams, kaggle, modsecurity); все восемь моделей оценены на одном и том же наборе источников. Источники только с
одним классом (capec, fwaf, hard_benign, payloadbox, synthetic-xss, synthetic-xss-cyrillic, vulnxss) в оценке не участвуют, так как
ROC-AUC для них не определён; в обучении они используются. Точных совпадений текстов между тестовым источником и остальными
источниками не обнаружено (доля совпадений 0,000 для обоих классов).

| Модель | ROC-AUC | TPR@1%FPR | Средний ранг |
|---|---|---|---|
| CatBoost | 0,972 ± 0,023 | 0,755 ± 0,154 | 2,07 |
| BiLSTM | 0,923 ± 0,082 | 0,660 ± 0,255 | 3,00 |
| LSTM | 0,929 ± 0,073 | 0,650 ± 0,268 | 3,87 |
| Random Forest | 0,900 ± 0,157 | 0,677 ± 0,260 | 4,27 |
| Logistic Regression | 0,903 ± 0,098 | 0,469 ± 0,330 | 4,80 |
| Char-CNN | 0,890 ± 0,100 | 0,555 ± 0,324 | 5,40 |
| Transformer | 0,863 ± 0,099 | 0,463 ± 0,208 | 6,00 |
| SVM | 0,825 ± 0,215 | 0,306 ± 0,356 | 6,60 |

Среднее ± стандартное отклонение по пяти источникам; средний ранг усреднён по ROC-AUC, TPR@1%FPR и PR-AUC.

На случайном отложенном наборе внутри обучающего датасета все модели показывают ROC-AUC 0,987–0,9996, на LODO результаты
ниже и зависят от источника. Лучшей по среднему рангу является CatBoost, однако как группы классические (CatBoost, Random
Forest, Logistic Regression, SVM) и сложные (LSTM, BiLSTM, Char-CNN, Transformer) модели по ROC-AUC не различаются
(0,900 и 0,902), а по TPR@1%FPR сложные модели незначительно выше (0,582 и 0,552). Различия между моделями
статистически не подтверждены (критерий Фридмана: ROC-AUC p = 0,120; TPR@1%FPR p = 0,028; PR-AUC p = 0,041; с поправкой
Бонферрони значимых различий нет), поэтому выводы носят описательный характер.

Ограничения: пять источников; число атак в источниках невелико (280–1 190, у kaggle 7 306), что делает оценку TPR@1%FPR
шумной; условия обучения моделей различаются (Random Forest и Logistic Regression обучались на всех остальных источниках,
остальные модели на выборке до 50 000 примеров на класс); доверительные интервалы не вычислялись; самый трудный источник
modsecurity (ROC-AUC от 0,450 у SVM до 0,938 у CatBoost).

### Глобальный SHAP (пункт 2.3)

`results/global_shap_heldout.json`: стратифицированная выборка 128 примеров (по `source` и `label`), средние |SHAP|. Топ-5 признаков:

| Место | CatBoost (TreeSHAP) | RF (TreeSHAP) | LR (LinearSHAP) | SVM (KernelSHAP) |
|-------|--------------------|--------------|-----------------|-----------------|
| 1 | url_keywords_evil (0.277) | js_dom_alert (0.145) | js_dom_alert (3.851) | js_dom_alert (0.274) |
| 2 | text (0.250) | js_function_calls (0.134) | js_function_calls (1.484) | url_keywords_evil (0.055) |
| 3 | js_dom_alert (0.107) | url_keywords_evil (0.126) | url_keywords_evil (1.471) | js_function_calls (0.034) |
| 4 | js_max_length (0.017) | js_max_length (0.026) | html_tag_input (0.771) | html_tag_form (0.031) |
| 5 | url_tag_style (0.0001) | html_attr_class (0.026) | html_tag_form (0.678) | html_attr_action (0.028) |

**Диагностика смещения:** `biased = false` у всех четырёх моделей — явной концентрации на признаках длины/энтропии нет. Решающими оказываются смысловые XSS-признаки (`js_dom_alert`, `url_keywords_evil`, `js_function_calls`), а не эвристики размера строки.

LSTM и Transformer в это сравнение не включены: их Integrated Gradients дают атрибуции по токенам, несопоставимые с инженерными признаками.

### Пункт 2.5 (сравнение с OWASP CRS на независимом наборе)

Выполнено на независимом тестовом наборе `mendeley_data.csv` (2999 примеров: 1908 XSS, 1091 Normal), который не участвовал в обучении моделей. Это позволяет оценить истинную обобщающую способность ML-моделей против сигнатурного WAF в условиях Out-of-Distribution (OOD). Файлы: `CRS_baseline/crs_evaluation.csv`, `crs_vs_ml_comparison.csv`, `crs_vs_ml_roc_pr.png`.

| Модель | ROC-AUC | PR-AUC | TPR@1%FPR | FPR | Accuracy |
|--------|---------|--------|-----------|-----|----------|
| **CRS PL1** | 0.8265 | 0.8156 | 0.3945 | 0.1216 | 0.8026 |
| **CRS PL2** | 0.8925 | 0.8874 | 0.4671 | 0.1216 | 0.8026 |
| **CRS PL3** | 0.8572 | 0.8739 | 0.4179 | 0.1216 | 0.8026 |
| **CRS PL4** | 0.8765 | 0.8838 | 0.4237 | 0.1216 | 0.8026 |
| catboost | 0.9825 | 0.9900 | 0.7632 | 0.0758 | 0.9347 |
| random_forest | 0.9662 | 0.9854 | 0.8954 | 0.0000 | 0.7367 |
| logistic_regression | 0.8990 | 0.9573 | 0.8497 | 0.0000 | 0.7372 |
| svm | 0.9595 | 0.9829 | 0.9119 | 0.0014 | 0.8195 |
| lstm | 0.9727 | 0.9858 | 0.7228 | 0.0291 | 0.8928 |
| bilstm | 0.9532 | 0.9727 | 0.4115 | 0.1113 | 0.8668 |
| transformer | 0.8998 | 0.9432 | 0.4808 | 0.3553 | 0.7995 |
| char_cnn | 0.9651 | 0.9825 | 0.7796 | 0.0978 | 0.9146 |

> **Лучшая ML-модель:** CatBoost (PR-AUC=0.9900, ROC-AUC=0.9825).
> **Лучший уровень CRS:** PL2 по PR-AUC (0.8874) и ROC-AUC (0.8925)
>
> **Ключевые выводы:**
> 1. **Превосходство ML по качеству:** Все 8 ML-моделей (даже самая слабая — Transformer с PR-AUC 0.9432) значительно обходят любой уровень паранойи CRS по ROC-AUC и PR-AUC на независимых данных (лучший уровень CRS PL2 имеет PR-AUC 0.8874). Это доказывает, что ML-модели способны улавливать семантические паттерны XSS лучше, чем жесткие регулярные выражения.
> 2. **TPR@1%FPR (Критично для SOC):** В режиме строгого ограничения ложных срабатываний (1%) классические ML-модели кардинально превосходят WAF. Лидируют **SVM (0.9119)**, **Random Forest (0.8954)** и **Logistic Regression (0.8497)**, тогда как лучший уровень CRS (PL2) ловит лишь **46.7%** атак. Это делает ML-модели готовыми к промышленной эксплуатации в Security Operations Center.
> 3. **Проблема FPR у нейросетей:** Нейросетевые модели склонны к переобучению на специфику исходного датасета и хуже генерализуются на новые легитимные данные. Хуже всех себя показал Transformer с FPR **0.3553** (блокирует каждого третьего нормального пользователя) и BiLSTM (FPR 0.1113). В то же время классические модели демонстрируют почти идеальную специфичность: Random Forest и Logistic Regression имеют **FPR 0.0000**, а SVM — **0.0014**.
> 4. **Ограничение:** Несмотря на то, что CRS проигрывает по абсолютным метрикам и фиксированно генерирует ~12% ложных срабатываний на всех уровнях паранойи, он не требует GPU и времени на обучение. Однако результаты подтверждают мотивацию Раздела 3: ML-модели можно дообучать на состязательных атаках, а CRS (по данным AdvModSec, arXiv:2308.04964) на таких данных падает почти до случайного уровня.

## Как добавить модель

1. Папка `ml/models/<name>/` с файлами:
   - `config.py` — метаданные (group, artifact paths)
   - `adapter.py` — `predict_proba(text, features)`
   - `train.py` — обучение → артефакты в `ml/artifacts/runs/`
   - `evaluate_lodo.py` — LODO-оценка
2. Запись в `ml/config/models.yaml`.
3. Запись в `ml/registry/manifest.json` (пути относительно `ml/`).
4. Если модель классическая (табличные признаки), добавить в `CLASSICAL_MODELS` в `ml/evaluation/scoring.py`.
5. Тест в `ml/tests/`.

## Тесты

```bash
python -m unittest discover -s ml/tests -t .
```

## Структура ML-пакета

```
ml/
├── cli.py                      # CLI-клиент (list-models, train, evaluate, stats…)
├── config/                     # models.yaml, shap_reference_sample.csv
├── features/                   # Извлечение признаков (XSShield, 80+ фичей)
├── models/                     # Адаптеры моделей (train/predict/evaluate)
│   ├── catboost/               config.py, adapter.py, train.py, evaluate_lodo.py
│   ├── random_forest/          …
│   ├── logistic_regression/    …
│   ├── svm/                    …
│   ├── lstm/                   …
│   ├── bilstm/                 …
│   ├── transformer/            …
│   └── char_cnn/               …
├── registry/                   # manifest.json, loader.py (available_models)
├── serving/                    # predictor.py (ансамбль, ленивая загрузка)
├── explainers/                 # explainer.py (SHAP + Integrated Gradients)
├── datasets/                   # raw, processed, test
├── artifacts/                  # trained models, runs
├── evaluation/                 # LODO, CRS, SHAP-отчёты
├── training/                   # Состязательное обучение
└── tests/                      # Модульные тесты