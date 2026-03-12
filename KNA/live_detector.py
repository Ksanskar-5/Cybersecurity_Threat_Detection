# CYBER DEFENSE MODEL - TRAINING & EVALUATION (NO SAVING)
import pandas as pd
import numpy as np
from sklearn.preprocessing import LabelEncoder, RobustScaler
from sklearn.feature_selection import SelectKBest, mutual_info_classif, f_classif
from imblearn.over_sampling import BorderlineSMOTE
from imblearn.under_sampling import TomekLinks
from imblearn.combine import SMOTETomek
from xgboost import XGBClassifier
from lightgbm import LGBMClassifier
from catboost import CatBoostClassifier
from sklearn.model_selection import train_test_split
from sklearn.ensemble import ExtraTreesClassifier, VotingClassifier
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix, f1_score
from tqdm import tqdm
import time
import warnings
warnings.filterwarnings('ignore')

print("🚀 CYBER DEFENSE MODEL - TRAINING & EVALUATION")
print("=" * 60)

start_time = time.time()

# 1. Data Loading with Memory Optimization
print("📁 Loading data efficiently...")
def load_data_efficiently(filepath):
    try:
        dtype_optimization = {
            'dur': 'float32', 'spkts': 'int32', 'dpkts': 'int32',
            'sbytes': 'int64', 'dbytes': 'int64', 'rate': 'float32',
            'sttl': 'int16', 'dttl': 'int16', 'sload': 'float32',
            'dload': 'float32', 'sloss': 'int16', 'dloss': 'int16',
            'sinpkt': 'float32', 'dinpkt': 'float32', 'sjit': 'float32',
            'djit': 'float32', 'swin': 'int32', 'stcpb': 'int64',
            'dtcpb': 'int64', 'dwin': 'int32', 'tcprtt': 'float32',
            'synack': 'float32', 'ackdat': 'float32', 'smean': 'float32',
            'dmean': 'float32', 'trans_depth': 'int16',
            'response_body_len': 'int32', 'ct_srv_src': 'int16',
            'ct_state_ttl': 'int16', 'ct_dst_ltm': 'int16',
            'ct_src_dport_ltm': 'int16', 'ct_dst_sport_ltm': 'int16',
            'ct_dst_src_ltm': 'int16', 'is_ftp_login': 'int8',
            'ct_ftp_cmd': 'int16', 'ct_flw_http_mthd': 'int16',
            'ct_src_ltm': 'int16', 'ct_srv_dst': 'int16',
            'is_sm_ips_ports': 'int8', 'label': 'int8'
        }
        
        chunk_size = 100000
        chunks = []
        total_rows = 0
        
        for chunk in pd.read_csv(filepath, chunksize=chunk_size, dtype=dtype_optimization, low_memory=False):
            chunks.append(chunk)
            total_rows += len(chunk)
            if total_rows % 500000 == 0:
                print(f"   Processed {total_rows:,} rows...")
        
        df = pd.concat(chunks, ignore_index=True)
        print(f"✅ Loaded {total_rows:,} records")
        return df
    except Exception as e:
        print(f"Fallback loading: {e}")
        return pd.read_csv(filepath)

# Load the dataset
df = load_data_efficiently("/Users/ksanskar/Work/ASEP_2/KNA/CSV Files/Training and Testing Sets/UNSW_NB15_training-set.csv")

# Remove ID column if present
if 'id' in df.columns:
    df = df.drop(columns=['id'])

print(f"📊 Dataset shape: {df.shape}")

# 2. Data Preprocessing
print("🔧 Advanced preprocessing...")

# Handle missing values
df['attack_cat'] = df['attack_cat'].fillna('Normal')

# Feature engineering
print("🛡️ Feature engineering...")
df['bytes_ratio'] = df['sbytes'] / (df['dbytes'] + 1)
df['packets_ratio'] = df['spkts'] / (df['dpkts'] + 1)
df['load_ratio'] = df['sload'] / (df['dload'] + 1)
df['jitter_ratio'] = df['sjit'] / (df['djit'] + 1)
df['ttl_diff'] = df['sttl'] - df['dttl']
df['loss_rate'] = (df['sloss'] + df['dloss']) / (df['spkts'] + df['dpkts'] + 1)
df['service_frequency'] = df.groupby('service')['service'].transform('count')
df['protocol_frequency'] = df.groupby('proto')['proto'].transform('count')

# Handle missing values
numeric_cols = df.select_dtypes(include=[np.number]).columns.tolist()
if 'label' in numeric_cols:
    numeric_cols.remove('label')

for col in numeric_cols:
    if df[col].isnull().sum() > 0:
        skewness = df[col].skew()
        if abs(skewness) > 1:
            df[col] = df[col].fillna(df[col].median())
        else:
            df[col] = df[col].fillna(df[col].mean())

categorical_cols = df.select_dtypes(include=['object']).columns.tolist()
if 'attack_cat' in categorical_cols:
    categorical_cols.remove('attack_cat')

for col in categorical_cols:
    if df[col].isnull().sum() > 0:
        df[col] = df[col].fillna(df[col].mode()[0] if not df[col].mode().empty else 'Unknown')

# 3. Target Encoding
print("🎯 Target encoding...")
label_encoder = LabelEncoder()
df['attack_cat_encoded'] = label_encoder.fit_transform(df['attack_cat'])

print(f"📈 Attack categories ({len(label_encoder.classes_)}): {list(label_encoder.classes_)}")
class_dist = df['attack_cat'].value_counts()
print(f"📊 Class distribution:\n{class_dist}")

# Calculate class weights
class_weights = len(df) / (len(class_dist) * class_dist.values)
class_weight_dict = dict(zip(range(len(class_dist)), class_weights))

# 4. Feature Preparation
print("🛠️ Feature preparation...")
X = df.drop(columns=['label', 'attack_cat', 'attack_cat_encoded'])
y = df['attack_cat_encoded']

# Advanced categorical encoding
categorical_features = X.select_dtypes(include=['object']).columns.tolist()
print(f"🏷️ Processing {len(categorical_features)} categorical features...")

for col in categorical_features:
    # Frequency encoding
    freq_map = X[col].value_counts().to_dict()
    X[f'{col}_freq'] = X[col].map(freq_map)
    
    # Target encoding
    target_mean = y.mean()
    target_map = df.groupby(col)['attack_cat_encoded'].mean().to_dict()
    X[f'{col}_target_enc'] = X[col].map(target_map).fillna(target_mean)
    
    # Keep top categories
    value_counts = X[col].value_counts()
    top_categories = value_counts.head(5).index.tolist()
    X[col] = X[col].apply(lambda x: x if x in top_categories else 'Other')

# One-hot encoding
X_encoded = pd.get_dummies(X, columns=categorical_features, drop_first=True)
print(f"✅ Features after encoding: {X_encoded.shape[1]}")

# 5. Feature Scaling
print("⚖️ Feature scaling...")
scaler = RobustScaler()
X_scaled = scaler.fit_transform(X_encoded)
X_scaled = pd.DataFrame(X_scaled, columns=X_encoded.columns)

# 6. Feature Selection
print("🔍 Feature selection...")
def advanced_feature_selection(X, y, k=80):
    # Mutual Information
    mi_selector = SelectKBest(score_func=mutual_info_classif, k=k)
    mi_selector.fit(X, y)
    mi_features = set(X.columns[mi_selector.get_support()])
    
    # F-classif
    f_selector = SelectKBest(score_func=f_classif, k=k)
    f_selector.fit(X, y)
    f_features = set(X.columns[f_selector.get_support()])
    
    # Tree-based importance
    rf_temp = ExtraTreesClassifier(n_estimators=100, random_state=42, n_jobs=-1)
    rf_temp.fit(X, y)
    rf_importance = pd.Series(rf_temp.feature_importances_, index=X.columns)
    rf_features = set(rf_importance.nlargest(k).index)
    
    # Combine features
    combined_features = mi_features.union(f_features).union(rf_features)
    
    if len(combined_features) > k:
        feature_votes = {}
        for feat in combined_features:
            votes = 0
            if feat in mi_features: votes += 1
            if feat in f_features: votes += 1
            if feat in rf_features: votes += 1
            feature_votes[feat] = votes
        
        sorted_features = sorted(feature_votes.items(), key=lambda x: x[1], reverse=True)
        selected_features = [feat for feat, _ in sorted_features[:k]]
    else:
        selected_features = list(combined_features)
    
    return X[selected_features], selected_features

X_selected, selected_features = advanced_feature_selection(X_scaled, y, k=100)
print(f"✅ Selected {len(selected_features)} features")

# 7. Train-Test Split
print("📊 Creating train-test split...")
X_temp, X_test, y_temp, y_test = train_test_split(
    X_selected, y, test_size=0.15, stratify=y, random_state=42
)
X_train, X_val, y_train, y_val = train_test_split(
    X_temp, y_temp, test_size=0.176, stratify=y_temp, random_state=42
)

print(f"Train: {X_train.shape[0]}, Validation: {X_val.shape[0]}, Test: {X_test.shape[0]}")

# 8. Class Balancing
print("⚖️ Class balancing...")
borderline_smote = BorderlineSMOTE(random_state=42, k_neighbors=3)
tomek = TomekLinks()
combined_sampler = SMOTETomek(smote=borderline_smote, tomek=tomek, random_state=42)

try:
    X_train_balanced, y_train_balanced = combined_sampler.fit_resample(X_train, y_train)
    print(f"✅ Applied BorderlineSMOTE + Tomek Links")
except Exception as e:
    print(f"Error: {e}, using basic SMOTE")
    from imblearn.over_sampling import SMOTE
    smote = SMOTE(random_state=42)
    X_train_balanced, y_train_balanced = smote.fit_resample(X_train, y_train)

print(f"📊 Balanced training set: {X_train_balanced.shape}")

# 9. Model Training
print("🏋️ Training models...")

# Define models
models = {
    'XGBoost': XGBClassifier(
        n_estimators=200, max_depth=6, learning_rate=0.1,
        subsample=0.85, colsample_bytree=0.85,
        random_state=42, n_jobs=-1, tree_method='hist'
    ),
    'LightGBM': LGBMClassifier(
        n_estimators=200, max_depth=8, learning_rate=0.1,
        subsample=0.85, colsample_bytree=0.85,
        random_state=42, n_jobs=-1, verbose=-1
    ),
    'CatBoost': CatBoostClassifier(
        iterations=150, depth=6, learning_rate=0.1,
        random_seed=42, thread_count=-1, verbose=False
    ),
    'ExtraTrees': ExtraTreesClassifier(
        n_estimators=150, max_depth=10, min_samples_split=4,
        random_state=42, n_jobs=-1, class_weight='balanced'
    )
}

trained_models = {}
validation_scores = {}

for name, model in models.items():
    print(f"Training {name}...")
    try:
        model.fit(X_train_balanced, y_train_balanced)
        val_pred = model.predict(X_val)
        val_score = accuracy_score(y_val, val_pred)
        validation_scores[name] = val_score
        trained_models[name] = model
        print(f"   Validation accuracy: {val_score:.4f}")
    except Exception as e:
        print(f"   Error training {name}: {e}")

# 10. Ensemble Creation
print("🤝 Creating ensemble...")
if len(validation_scores) >= 3:
    top_models = sorted(validation_scores.items(), key=lambda x: x[1], reverse=True)[:3]
    ensemble_models = [(name, trained_models[name]) for name, score in top_models]
    ensemble = VotingClassifier(estimators=ensemble_models, voting='soft', n_jobs=-1)
    ensemble.fit(X_train_balanced, y_train_balanced)
    trained_models['Ensemble'] = ensemble

# 11. Model Evaluation
print("\n📈 MODEL EVALUATION RESULTS:")
print("=" * 60)

best_model = None
best_score = 0
best_name = ""

for name, model in trained_models.items():
    print(f"\n🎯 {name} Results:")
    
    y_pred_train = model.predict(X_train_balanced)
    y_pred_val = model.predict(X_val)
    y_pred_test = model.predict(X_test)
    
    train_accuracy = accuracy_score(y_train_balanced, y_pred_train)
    val_accuracy = accuracy_score(y_val, y_pred_val)
    test_accuracy = accuracy_score(y_test, y_pred_test)
    f1 = f1_score(y_test, y_pred_test, average='weighted')
    
    print(f"   Training Accuracy:   {train_accuracy:.4f}")
    print(f"   Validation Accuracy: {val_accuracy:.4f}")
    print(f"   Test Accuracy:       {test_accuracy:.4f}")
    print(f"   Weighted F1 Score:   {f1:.4f}")
    
    if val_accuracy > best_score:
        best_score = val_accuracy
        best_model = model
        best_name = name

print(f"\n🏆 BEST MODEL: {best_name}")
print(f"🏆 VALIDATION ACCURACY: {best_score:.4f}")

# 12. Final Evaluation
y_pred_final = best_model.predict(X_test)
final_accuracy = accuracy_score(y_test, y_pred_final)

print(f"\n🎯 FINAL TEST ACCURACY: {final_accuracy:.4f}")
print(f"\n📊 DETAILED CLASSIFICATION REPORT:")
print("=" * 80)
print(classification_report(y_test, y_pred_final, target_names=label_encoder.classes_, digits=4))

print(f"\n📊 CONFUSION MATRIX:")
print("=" * 50)
cm = confusion_matrix(y_test, y_pred_final)
print("Classes:", label_encoder.classes_)
print("\nConfusion Matrix:")
print(cm)

# Display confusion matrix in a more readable format
print(f"\nConfusion Matrix (Readable Format):")
cm_df = pd.DataFrame(cm, 
                     index=[f'True_{cls}' for cls in label_encoder.classes_],
                     columns=[f'Pred_{cls}' for cls in label_encoder.classes_])
print(cm_df)

# Calculate per-class metrics
print(f"\n📊 PER-CLASS ACCURACY:")
print("=" * 40)
for i, class_name in enumerate(label_encoder.classes_):
    class_accuracy = cm[i, i] / cm[i, :].sum() if cm[i, :].sum() > 0 else 0
    print(f"{class_name:<15}: {class_accuracy:.4f}")

# Feature importance
if hasattr(best_model, 'feature_importances_'):
    print(f"\n🔍 TOP 15 MOST IMPORTANT FEATURES:")
    print("=" * 60)
    feature_importance = pd.DataFrame({
        'feature': selected_features,
        'importance': best_model.feature_importances_
    }).sort_values('importance', ascending=False)
    
    for i, (_, row) in enumerate(feature_importance.head(15).iterrows()):
        print(f"{i+1:2d}. {row['feature']:<35} {row['importance']:.4f}")

# Training summary
end_time = time.time()
total_time = end_time - start_time

print(f"\n🎉 TRAINING COMPLETED!")
print("=" * 50)
print(f"⏱️  Total time: {total_time/60:.1f} minutes")
print(f"🎯 Best model: {best_name}")
print(f"🎯 Validation accuracy: {best_score:.4f}")
print(f"🎯 Final test accuracy: {final_accuracy:.4f}")
print(f"📊 Dataset size: {df.shape[0]:,} samples")
print(f"🔍 Selected features: {len(selected_features)}")
print(f"🏷️ Classes: {len(label_encoder.classes_)}")