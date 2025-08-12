import os
import joblib

def load_flow_model(model_path="ml_model/flow_model.pkl"):
    if not os.path.exists(model_path):
        raise FileNotFoundError(f"Model file not found: {model_path}")
    print(f"[ML] Loading model from {model_path}")
    return joblib.load(model_path)
