import os
import pandas as pd
import pickle
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import confusion_matrix, accuracy_score

MODEL_FILE = "flow_model.pkl"
DATA_FILE = "FlowStatsfile.csv"

def train_flow_model():
    print("Flow Training started...")
    
    try:
        # Check if dataset exists
        if not os.path.exists(DATA_FILE):
            print(f"ERROR: Training file '{DATA_FILE}' not found!")
            print("Creating dummy model for testing...")
            clf = RandomForestClassifier(n_estimators=10, criterion="entropy", random_state=0)
            save_model(clf)
            return clf

        # Load dataset
        flow_dataset = pd.read_csv(DATA_FILE)

        if flow_dataset.empty:
            print("ERROR: Training dataset is empty!")
            return None

        print(f"Loaded {len(flow_dataset)} training samples")
        print(f"Dataset columns: {list(flow_dataset.columns)}")

        # Shuffle dataset to prevent bias
        flow_dataset = flow_dataset.sample(frac=1, random_state=42).reset_index(drop=True)

        # Define expected columns (same as controller)
        expected_cols = [
            'timestamp', 'datapath_id', 'flow_id', 'ip_src', 'tp_src', 'ip_dst', 'tp_dst',
            'ip_proto', 'icmp_code', 'icmp_type', 'flow_duration_sec', 'flow_duration_nsec',
            'idle_timeout', 'hard_timeout', 'flags', 'packet_count', 'byte_count',
            'packet_count_per_second', 'packet_count_per_nsecond', 'byte_count_per_second', 
            'byte_count_per_nsecond', 'label'  # assuming 'label' is the last column
        ]

        # Check if we have the expected columns or use positional approach
        if len(flow_dataset.columns) == len(expected_cols):
            print("Using column-based approach...")
            flow_dataset.columns = expected_cols
            
            # Clean IP address columns (remove dots) - same as controller preprocessing
            flow_dataset['ip_src'] = flow_dataset['ip_src'].astype(str).str.replace('.', '', regex=False)
            flow_dataset['ip_dst'] = flow_dataset['ip_dst'].astype(str).str.replace('.', '', regex=False)
            flow_dataset['tp_src'] = flow_dataset['tp_src'].astype(str).str.replace('.', '', regex=False)
            
            # Define feature columns (exclude flow_id and label)
            feature_columns = [
                'timestamp', 'datapath_id', 'ip_src', 'tp_src', 'ip_dst', 'tp_dst',
                'ip_proto', 'icmp_code', 'icmp_type', 'flow_duration_sec', 'flow_duration_nsec',
                'idle_timeout', 'hard_timeout', 'flags', 'packet_count', 'byte_count',
                'packet_count_per_second', 'packet_count_per_nsecond', 'byte_count_per_second', 
                'byte_count_per_nsecond'
            ]
            
            # Features and labels
            X_flow_df = flow_dataset[feature_columns].apply(pd.to_numeric, errors='coerce').fillna(0)
            X_flow = X_flow_df.values.astype('float64')
            y_flow = flow_dataset['label'].values
            
        else:
            print("Using positional approach (fallback)...")
            # Clean IP address columns (remove dots) - assuming positions 2, 3, 5 are IP-related
            if flow_dataset.shape[1] > 5:
                flow_dataset.iloc[:, 2] = flow_dataset.iloc[:, 2].astype(str).str.replace('.', '', regex=False)
                flow_dataset.iloc[:, 3] = flow_dataset.iloc[:, 3].astype(str).str.replace('.', '', regex=False) 
                flow_dataset.iloc[:, 5] = flow_dataset.iloc[:, 5].astype(str).str.replace('.', '', regex=False)
            
            # Features and labels (exclude flow_id column if it exists)
            # Assuming flow_id is at position 2, skip it
            feature_indices = list(range(flow_dataset.shape[1] - 1))  # all except last (label)
            if 2 < len(feature_indices):  # if flow_id exists at position 2, remove it
                # Check if column 2 contains string identifiers (flow_id pattern)
                sample_val = str(flow_dataset.iloc[0, 2])
                if '-' in sample_val and any(char.isalpha() for char in sample_val):
                    # This looks like a flow_id, exclude it from features
                    feature_indices.remove(2)
                    print("Detected flow_id column at position 2, excluding from features")
            
            X_flow = flow_dataset.iloc[:, feature_indices].apply(pd.to_numeric, errors='coerce').fillna(0).values.astype('float64')
            y_flow = flow_dataset.iloc[:, -1].values

        print(f"Feature matrix shape: {X_flow.shape}")
        print(f"Label vector shape: {y_flow.shape}")

        # Train/test split
        X_train, X_test, y_train, y_test = train_test_split(
            X_flow, y_flow, test_size=0.25, random_state=0
        )

        print(f"Training model with {len(X_train)} samples...")

        # Train model
        clf = RandomForestClassifier(n_estimators=10, criterion="entropy", random_state=0)
        clf.fit(X_train, y_train)

        # Evaluate
        y_pred = clf.predict(X_test)
        cm = confusion_matrix(y_test, y_pred)
        acc = accuracy_score(y_test, y_pred)

        print("-" * 80)
        print("Training Results:")
        print(f"Confusion matrix:\n{cm}")
        print(f"Success accuracy = {acc * 100:.2f}%")
        print(f"Fail accuracy = {(1.0 - acc) * 100:.2f}%")
        print("-" * 80)

        # Save model
        save_model(clf)

        return clf

    except Exception as e:
        print(f"ERROR during training: {e}")
        import traceback
        traceback.print_exc()
        clf = RandomForestClassifier(n_estimators=10, criterion="entropy", random_state=0)
        save_model(clf)
        return clf

def save_model(model):
    with open(MODEL_FILE, "wb") as f:
        pickle.dump(model, f)
    print(f"[+] Model saved to {MODEL_FILE}")

def load_flow_model():
    if os.path.exists(MODEL_FILE):
        with open(MODEL_FILE, "rb") as f:
            clf = pickle.load(f)
        print(f"[+] Model loaded from {MODEL_FILE}")
        return clf
    else:
        print("[!] No saved model found — training new one...")
        return train_flow_model()

if __name__ == "__main__":
    train_flow_model()