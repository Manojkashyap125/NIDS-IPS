# Model Training Guide

## Using Sample Data (Quick Start)

The application ships with synthetic sample data and auto-trains on first run. To manually retrain:

```bash
python models/train_model.py
```

## Using Real Datasets

### CICIDS2017

1. Download from [University of New Brunswick](https://www.unb.ca/cic/datasets/ids-2017.html)
2. Get the `MachineLearningCSV.zip` file
3. Extract and place CSV files in `data/`
4. Update `data/prepare_data.py` to point to your files
5. Run: `python models/train_model.py`

### UNSW-NB15

1. Download from [UNSW](https://research.unsw.edu.au/projects/unsw-nb15-dataset)
2. Place CSV files in `data/`
3. Update training script to use UNSW schema

## Training Process

The training script performs:

1. **Data Loading** — Reads CSV with pandas
2. **Cleaning** — Removes NaN, Inf values, and duplicates
3. **Feature Selection** — Uses 26 key features
4. **Label Encoding** — LabelEncoder for attack categories
5. **Normalization** — StandardScaler for feature values
6. **Train/Test Split** — 70/30 stratified split
7. **Training** — Random Forest (100 trees, balanced classes)
8. **Evaluation** — Classification report + confusion matrix
9. **Saving** — Model, scaler, encoder saved via joblib

## Output Files

| File | Description |
|------|-------------|
| `models/trained_model.joblib` | Trained Random Forest model |
| `models/scaler.joblib` | Feature scaler |
| `models/label_encoder.joblib` | Label encoder |
| `models/feature_names.joblib` | Feature name list |

## Custom Training

To train with different parameters:

```python
from models.train_model import load_and_prepare_data, train_model

df = load_and_prepare_data("path/to/your/data.csv")
model, scaler, encoder, features = train_model(df)
```

## Supported Attack Classes

- BENIGN (Normal traffic)
- DoS (Denial of Service)
- DDoS (Distributed DoS)
- PortScan
- Bot (C2 communication)
- Infiltration
