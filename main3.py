import os 
import time 
import requests 
import tkinter as tk 
import customtkinter as ctk 
from tkinter import messagebox 
from threading import Thread, Lock 
from collections import defaultdict, deque 
import joblib 
import pandas as pd 
import traceback 
import numpy as np 
from scapy.all import sniff, IP, TCP, UDP, Raw, ICMP 
from scapy.layers.http import HTTP, HTTPRequest, HTTPResponse 
from urllib.parse import urlparse 
import tldextract 
import re 
import socket 
import whois 
import warnings 
from datetime import datetime 
import random 
import json 
import queue 
import logging
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple
import struct
import psutil
import argparse
from colorama import init, Fore, Back, Style

# Initialize colorama for colored output
init(autoreset=True)

# ====================== MODERN UI CONFIGURATION ====================== 
ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")

# ====================== SECURITY CONFIGURATION ====================== 
API_KEY = "deead0ff7baa51f93e527310e32ae747aee4a3000dfc4437050fdf7c10ac971d" 
alert_queue = queue.Queue(maxsize=50) 
vt_queue = queue.Queue(maxsize=20) 
last_vt_check = 0 
MIN_VT_INTERVAL = 15
packet_counter = 0
LAST_COUNTER_UPDATE = time.time()

# Thread-safe locks
model_lock = Lock()
gui_lock = Lock()

warnings.filterwarnings('ignore')

# ====================== ENHANCED LOGGING SETUP ======================
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('cyber_detection.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

# ====================== DETECTION RESULT CLASS ======================
@dataclass
class DetectionResult:
    """Structure for detection results"""
    timestamp: datetime
    attack_type: str
    confidence: float
    source_ip: str
    dest_ip: str
    protocol: str
    packet_features: Dict
    risk_level: str

# ====================== IMPROVED MODEL LOADING WITH ERROR HANDLING ====================== 
def load_models():
    """Load ML models with proper error handling"""
    print("📦 Loading security models...")
    
    # Initialize model variables
    models = {
        'attack_model': None,
        'attack_encoder': None,
        'selected_features': None,
        'feature_scaler': None,
        'feature_selector': None,
        'dtype_mapping': None,
        'phishing_model': None,
        'phishing_features': [],
        'model_metadata': None
    }
    
    # Define model paths — relative to this script's location
    model_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "KNA")
    
    # Try to load models in order of preference
    model_configs = [
        {
            'name': 'ULTRA',
            'files': {
                'model': f"{model_path}/cyber_defense_ultra_optimized.pkl",
                'encoder': f"{model_path}/attack_encoder_ultra.pkl",
                'scaler': f"{model_path}/feature_scaler_ultra.pkl",
                'selector': f"{model_path}/selected_features_ultra.pkl",
                'metadata': f"{model_path}/model_metadata_ultra.pkl"
            }
        },
        {
            'name': 'FAST',
            'files': {
                'model': f"{model_path}/cyber_defense_fast.pkl",
                'xgb_model': f"{model_path}/cyber_defense_xgboost_fast.pkl",
                'encoder': f"{model_path}/attack_encoder_fast.pkl",
                'scaler': f"{model_path}/feature_scaler_fast.pkl",
                'selector': f"{model_path}/feature_selector_fast.pkl",
                'features': f"{model_path}/selected_features_fast.pkl",
                'dtypes': f"{model_path}/dtype_mapping_fast.pkl"
            }
        },
        {
            'name': 'ORIGINAL',
            'files': {
                'model': f"{model_path}/cyber_defense_xgboost.pkl",
                'encoder': f"{model_path}/attack_encoder.pkl",
                'features': f"{model_path}/training_columns.pkl",
                'dtypes': f"{model_path}/dtype_mapping.pkl"
            }
        }
    ]
    
    # Try each model configuration
    for config in model_configs:
        try:
            # Check if all required files exist
            missing_files = [f for f in config['files'].values() if not os.path.exists(f)]
            if missing_files:
                print(f"⚠️ {config['name']} models incomplete: {len(missing_files)} missing files")
                continue
            
            print(f"🚀 Loading {config['name']} optimized models...")
            
            # Load based on configuration
            if config['name'] == 'ULTRA':
                models['attack_model'] = joblib.load(config['files']['model'])
                models['attack_encoder'] = joblib.load(config['files']['encoder'])
                models['feature_scaler'] = joblib.load(config['files']['scaler'])
                models['selected_features'] = joblib.load(config['files']['selector'])
                models['model_metadata'] = joblib.load(config['files']['metadata'])
                print(f"✅ {config['name']} models loaded with {len(models['selected_features'])} features")
                print(f"   Model: {models['model_metadata']['best_model_name']}")
                print(f"   Accuracy: {models['model_metadata']['validation_accuracy']:.4f}")
                
            elif config['name'] == 'FAST':
                models['attack_model'] = joblib.load(config['files']['model'])
                models['attack_encoder'] = joblib.load(config['files']['encoder'])
                models['feature_scaler'] = joblib.load(config['files']['scaler'])
                models['feature_selector'] = joblib.load(config['files']['selector'])
                models['selected_features'] = joblib.load(config['files']['features'])
                models['dtype_mapping'] = joblib.load(config['files']['dtypes'])
                print(f"✅ {config['name']} models loaded with {len(models['selected_features'])} features")
                
            elif config['name'] == 'ORIGINAL':
                models['attack_model'] = joblib.load(config['files']['model'])
                models['attack_encoder'] = joblib.load(config['files']['encoder'])
                models['selected_features'] = joblib.load(config['files']['features'])
                models['dtype_mapping'] = joblib.load(config['files']['dtypes'])
                print(f"✅ {config['name']} models loaded with {len(models['selected_features'])} features")
            
            break  # Successfully loaded, exit loop
            
        except Exception as e:
            print(f"❌ Failed to load {config['name']} models: {e}")
            continue
    
    # Load phishing model separately
    try:
        phishing_path = "phishing/phishing_model.pkl"
        if os.path.exists(phishing_path):
            models['phishing_model'] = joblib.load(phishing_path)
            models['phishing_features'] = models['phishing_model'].feature_names_in_.tolist()
            print(f"✅ Phishing model loaded with {len(models['phishing_features'])} features")
        else:
            print("⚠️ Phishing model file not found")
    except Exception as e:
        print(f"❌ Failed to load phishing model: {e}")
    
    return models

# Load models
model_components = load_models()

# ====================== ENHANCED NETWORK FEATURE EXTRACTOR ======================
class NetworkFeatureExtractor:
    """Extract features from network packets for ML model"""
    
    def __init__(self):
        self.connection_states = defaultdict(dict)
        self.flow_cache = defaultdict(lambda: defaultdict(list))
        self.time_window = 60  # seconds
        
    def extract_packet_features(self, packet) -> Dict:
        """Extract features from a single packet"""
        features = {}
        
        try:
            if IP in packet:
                ip_layer = packet[IP]
                
                # Basic IP features
                features['src_ip'] = ip_layer.src
                features['dst_ip'] = ip_layer.dst
                features['proto'] = ip_layer.proto
                features['ttl'] = ip_layer.ttl
                features['len'] = ip_layer.len
                
                # Protocol-specific features
                if TCP in packet:
                    tcp_layer = packet[TCP]
                    features['sport'] = tcp_layer.sport
                    features['dport'] = tcp_layer.dport
                    features['seq'] = tcp_layer.seq
                    features['ack'] = tcp_layer.ack
                    features['window'] = tcp_layer.window
                    features['flags'] = tcp_layer.flags
                    features['urgptr'] = getattr(tcp_layer, 'urgptr', 0)
                    
                    # TCP state tracking
                    conn_key = f"{ip_layer.src}:{tcp_layer.sport}-{ip_layer.dst}:{tcp_layer.dport}"
                    self._update_connection_state(conn_key, tcp_layer, features)
                    
                elif UDP in packet:
                    udp_layer = packet[UDP]
                    features['sport'] = udp_layer.sport
                    features['dport'] = udp_layer.dport
                    features['len'] = udp_layer.len
                    
                elif ICMP in packet:
                    icmp_layer = packet[ICMP]
                    features['icmp_type'] = icmp_layer.type
                    features['icmp_code'] = icmp_layer.code
                    
        except Exception as e:
            logger.error(f"Feature extraction error: {e}")
            # Return minimal features on error
            features = {
                'src_ip': '0.0.0.0',
                'dst_ip': '0.0.0.0',
                'proto': 0,
                'len': 0,
                'sport': 0,
                'dport': 0
            }
        
        return features
    
    def _update_connection_state(self, conn_key: str, tcp_layer, features: Dict):
        """Update connection state tracking"""
        try:
            current_time = time.time()
            
            if conn_key not in self.connection_states:
                self.connection_states[conn_key] = {
                    'start_time': current_time,
                    'packets': 0,
                    'bytes': 0,
                    'flags_seen': set(),
                    'seq_numbers': deque(maxlen=100)
                }
            
            conn_state = self.connection_states[conn_key]
            conn_state['packets'] += 1
            conn_state['bytes'] += features.get('len', 0)
            conn_state['flags_seen'].add(tcp_layer.flags)
            conn_state['seq_numbers'].append(tcp_layer.seq)
            
            # Add derived features
            features['conn_duration'] = current_time - conn_state['start_time']
            features['conn_packets'] = conn_state['packets']
            features['conn_bytes'] = conn_state['bytes']
            features['unique_flags'] = len(conn_state['flags_seen'])
            
            # Clean old connections periodically
            if len(self.connection_states) > 1000:  # Prevent memory overflow
                old_connections = [k for k, v in self.connection_states.items() 
                                 if current_time - v['start_time'] > self.time_window]
                for k in old_connections[:500]:  # Remove oldest 500
                    del self.connection_states[k]
                    
        except Exception as e:
            logger.error(f"Connection state update error: {e}")
    
    def calculate_flow_features(self, packet_features: Dict) -> Dict:
        """Calculate flow-based features"""
        try:
            src_ip = packet_features.get('src_ip', '')
            dst_ip = packet_features.get('dst_ip', '')
            proto = packet_features.get('proto', 0)
            
            flow_key = f"{src_ip}-{dst_ip}-{proto}"
            current_time = time.time()
            
            # Update flow cache
            flow_data = self.flow_cache[flow_key]
            flow_data['timestamps'].append(current_time)
            flow_data['packet_sizes'].append(packet_features.get('len', 0))
            
            # Keep only recent data
            cutoff_time = current_time - self.time_window
            flow_data['timestamps'] = [t for t in flow_data['timestamps'] if t > cutoff_time]
            flow_data['packet_sizes'] = flow_data['packet_sizes'][-len(flow_data['timestamps']):]
            
            # Calculate flow features
            if len(flow_data['timestamps']) > 1:
                time_diffs = np.diff(flow_data['timestamps'])
                packet_features['flow_rate'] = len(flow_data['timestamps']) / self.time_window
                packet_features['inter_arrival_mean'] = np.mean(time_diffs) if len(time_diffs) > 0 else 0
                packet_features['inter_arrival_std'] = np.std(time_diffs) if len(time_diffs) > 1 else 0
                packet_features['packet_size_mean'] = np.mean(flow_data['packet_sizes'])
                packet_features['packet_size_std'] = np.std(flow_data['packet_sizes'])
            else:
                packet_features['flow_rate'] = 0
                packet_features['inter_arrival_mean'] = 0
                packet_features['inter_arrival_std'] = 0
                packet_features['packet_size_mean'] = packet_features.get('len', 0)
                packet_features['packet_size_std'] = 0
                
            # Clean flow cache periodically
            if len(self.flow_cache) > 1000:
                old_flows = list(self.flow_cache.keys())[:500]
                for flow in old_flows:
                    del self.flow_cache[flow]
            
        except Exception as e:
            logger.error(f"Flow feature calculation error: {e}")
            # Set default values on error
            packet_features.update({
                'flow_rate': 0,
                'inter_arrival_mean': 0,
                'inter_arrival_std': 0,
                'packet_size_mean': packet_features.get('len', 0),
                'packet_size_std': 0
            })
        
        return packet_features

# ====================== ENHANCED NETWORK MONITORING ====================== 
class UnifiedNetworkMonitor: 
    def __init__(self, models_dict): 
        self.attack_model = models_dict['attack_model']
        self.phishing_model = models_dict['phishing_model']
        self.attack_encoder = models_dict['attack_encoder']
        self.selected_features = models_dict['selected_features'] or []
        self.phishing_features = models_dict['phishing_features'] or []
        self.feature_scaler = models_dict['feature_scaler']
        self.feature_selector = models_dict['feature_selector']
        self.dtype_mapping = models_dict['dtype_mapping']
        self.model_metadata = models_dict['model_metadata']
        self.last_cleanup = time.time()
        
        # Initialize feature extractor
        self.feature_extractor = NetworkFeatureExtractor()
        
        # Detection thresholds
        self.high_risk_threshold = 0.7
        self.medium_risk_threshold = 0.5
        self.min_alert_threshold = 0.5  # Lowered for better detection
        
        # Performance optimization
        self.packet_count = 0
        self.last_model_check = 0
        self.model_check_interval = 0.1  # Check models every 100ms max

    def preprocess_features_for_model(self, features):
        """Preprocess features to match the trained model's expectations"""
        try:
            # Get basic packet info with safe defaults
            packet_len = max(features.get('len', 0), 1)
            conn_duration = max(features.get('conn_duration', 0), 0)
            conn_packets = max(features.get('conn_packets', 1), 1)
            conn_bytes = max(features.get('conn_bytes', packet_len), 1)
            flow_rate = max(features.get('flow_rate', 0), 0)
            
            # Create comprehensive feature vector
            feature_vector = {
                # Duration and basic stats
                'dur': conn_duration,
                'spkts': conn_packets,
                'dpkts': 1,
                'sbytes': conn_bytes,
                'dbytes': packet_len,
                'rate': flow_rate,
                
                # TTL features
                'sttl': features.get('ttl', 64),
                'dttl': 64,
                
                # Load features
                'sload': flow_rate * packet_len if flow_rate > 0 else packet_len,
                'dload': packet_len,
                
                # Loss features
                'sloss': 0,
                'dloss': 0,
                
                # Inter-packet features
                'sinpkt': features.get('inter_arrival_mean', 0),
                'dinpkt': 0,
                'sjit': features.get('inter_arrival_std', 0),
                'djit': 0,
                
                # TCP features
                'swin': features.get('window', 0),
                'dwin': 0,
                'stcpb': features.get('seq', 0),
                'dtcpb': features.get('ack', 0),
                'tcprtt': 0,
                
                # TCP flags
                'synack': 1 if (features.get('flags', 0) & 0x12) == 0x12 else 0,
                'ackdat': 1 if (features.get('flags', 0) & 0x10) == 0x10 else 0,
                
                # Mean features
                'smean': features.get('packet_size_mean', packet_len),
                'dmean': packet_len,
                
                # Transaction features
                'trans_depth': 1,
                'response_body_len': 0,
                
                # Connection tracking features
                'ct_srv_src': 1,
                'ct_state_ttl': 1,
                'ct_dst_ltm': 1,
                'ct_src_dport_ltm': 1,
                'ct_dst_sport_ltm': 1,
                'ct_dst_src_ltm': 1,
                'ct_src_ltm': 1,
                'ct_srv_dst': 1,
                
                # Service features
                'is_ftp_login': 1 if features.get('dport') == 21 else 0,
                'ct_ftp_cmd': 0,
                'ct_flw_http_mthd': 1 if features.get('dport') in [80, 443, 8080] else 0,
                'is_sm_ips_ports': 1 if features.get('sport', 0) == features.get('dport', 1) else 0
            }
            
            # Add derived features (with safe division)
            feature_vector['bytes_ratio'] = feature_vector['sbytes'] / max(feature_vector['dbytes'], 1)
            feature_vector['packets_ratio'] = feature_vector['spkts'] / max(feature_vector['dpkts'], 1)
            feature_vector['load_ratio'] = feature_vector['sload'] / max(feature_vector['dload'], 1)
            feature_vector['jitter_ratio'] = feature_vector['sjit'] / max(feature_vector['djit'], 0.001)
            feature_vector['ttl_diff'] = feature_vector['sttl'] - feature_vector['dttl']
            feature_vector['loss_rate'] = (feature_vector['sloss'] + feature_vector['dloss']) / max(feature_vector['spkts'] + feature_vector['dpkts'], 1)
            
            # Convert to DataFrame
            df = pd.DataFrame([feature_vector])
            
            # Handle inf and nan values
            df = df.replace([np.inf, -np.inf], 0)
            df = df.fillna(0)
            
            # Apply feature scaling if available
            if self.feature_scaler is not None:
                try:
                    numerical_cols = df.select_dtypes(include=[np.number]).columns
                    df[numerical_cols] = self.feature_scaler.transform(df[numerical_cols])
                except Exception as e:
                    logger.warning(f"Feature scaling failed: {e}")
            
            # Apply feature selection if available
            if self.feature_selector is not None:
                try:
                    df = pd.DataFrame(
                        self.feature_selector.transform(df),
                        columns=self.selected_features
                    )
                except Exception as e:
                    logger.warning(f"Feature selection failed: {e}")
                    df = df.reindex(columns=self.selected_features, fill_value=0)
            else:
                # Align with selected features
                df = df.reindex(columns=self.selected_features, fill_value=0)
            
            return df
            
        except Exception as e:
            logger.error(f"Feature preprocessing error: {e}")
            logger.error(f"Features causing error: {features}")
            return None

    def detect_known_attack(self, features): 
        """Detect known attacks using the loaded model"""
        if not self.attack_model or not self.selected_features: 
            return None, 0.0, "LOW"
            
        try: 
            with model_lock:
                # Preprocess features to match model expectations
                processed_df = self.preprocess_features_for_model(features)
                if processed_df is None:
                    return None, 0.0, "LOW"
                
                # Get prediction and confidence
                prediction_proba = self.attack_model.predict_proba(processed_df)[0]
                predicted_class = np.argmax(prediction_proba)
                confidence = prediction_proba[predicted_class]
                
                # Decode attack type
                attack_type = self.attack_encoder.inverse_transform([predicted_class])[0]
                
                # Don't alert for normal traffic
                if attack_type == 'Normal':
                    return None, 0.0, "LOW"
                
                # Only alert if confidence is above minimum threshold
                if confidence < self.min_alert_threshold:
                    return None, confidence, "LOW"
                
                # Determine risk level based on attack type and confidence
                attack_severity = {
                    'DoS': 'HIGH', 'DDoS': 'HIGH', 'Backdoor': 'HIGH', 'Shellcode': 'HIGH',
                    'Worm': 'HIGH', 'U2R': 'HIGH', 'R2L': 'MEDIUM', 'Probe': 'MEDIUM',
                    'Analysis': 'MEDIUM', 'Fuzzer': 'LOW', 'Generic': 'LOW',
                    'Reconnaissance': 'MEDIUM', 'Exploits': 'HIGH', 'Fuzzers': 'LOW'
                }
                
                base_risk = attack_severity.get(attack_type, 'MEDIUM')
                
                # Adjust risk based on confidence
                if confidence >= self.high_risk_threshold:
                    risk_level = base_risk
                elif confidence >= self.medium_risk_threshold:
                    if base_risk == 'HIGH':
                        risk_level = 'HIGH'
                    else:
                        risk_level = base_risk
                else:
                    # Lower confidence - reduce risk level
                    if base_risk == 'HIGH':
                        risk_level = 'MEDIUM'
                    elif base_risk == 'MEDIUM':
                        risk_level = 'LOW'
                    else:
                        risk_level = 'LOW'
                
                return attack_type, confidence, risk_level
                
        except Exception as e: 
            logger.error(f"Attack detection error: {e}") 
            logger.error(f"Traceback: {traceback.format_exc()}")
            return None, 0.0, "LOW"

    def extract_phishing_features(self, url):
        """Extract features for phishing detection"""
        try:
            if not url or not isinstance(url, str):
                return None
                
            features = {}
            parsed_url = urlparse(url)
            domain = parsed_url.netloc
            
            if not domain:
                return None
                
            # Basic URL features
            features['url_length'] = len(url)
            features['domain_length'] = len(domain)
            features['path_length'] = len(parsed_url.path)
            features['query_length'] = len(parsed_url.query)
            
            # Character-based features
            features['num_dots'] = url.count('.')
            features['num_hyphens'] = url.count('-')
            features['num_underscores'] = url.count('_')
            features['num_slashes'] = url.count('/')
            features['num_digits'] = sum(c.isdigit() for c in url)
            
            # Suspicious patterns
            features['has_ip'] = 1 if re.search(r'\d+\.\d+\.\d+\.\d+', domain) else 0
            features['has_suspicious_words'] = 1 if any(word in url.lower() for word in 
                ['secure', 'account', 'update', 'confirm', 'verify', 'login']) else 0
            
            # Protocol and port
            features['is_https'] = 1 if parsed_url.scheme == 'https' else 0
            features['has_port'] = 1 if ':' in domain and not domain.endswith(':80') and not domain.endswith(':443') else 0
            
            return features
            
        except Exception as e:
            logger.error(f"Phishing feature extraction error: {e}")
            return None

    def detect_phishing(self, url):
        """Detect phishing URLs"""
        if not self.phishing_model or not url:
            return None, 0.0, "LOW"
            
        try:
            features = self.extract_phishing_features(url)
            if not features:
                return None, 0.0, "LOW"
                
            # Create feature vector matching training data
            feature_vector = []
            for feature_name in self.phishing_features:
                feature_vector.append(features.get(feature_name, 0))
            
            # Predict
            prediction_proba = self.phishing_model.predict_proba([feature_vector])[0]
            phishing_prob = prediction_proba[1] if len(prediction_proba) > 1 else prediction_proba[0]
            
            if phishing_prob > 0.7:
                return "Phishing", phishing_prob, "HIGH"
            elif phishing_prob > 0.5:
                return "Phishing", phishing_prob, "MEDIUM"
            else:
                return None, phishing_prob, "LOW"
                
        except Exception as e:
            logger.error(f"Phishing detection error: {e}")
            return None, 0.0, "LOW"

    def cleanup_flows(self):
        """Periodic cleanup of old flow data"""
        try:
            current_time = time.time()
            if current_time - self.last_cleanup > 300:  # Every 5 minutes
                self.feature_extractor.connection_states.clear()
                self.feature_extractor.flow_cache.clear()
                self.last_cleanup = current_time
                logger.info("Cleaned up flow data")
        except Exception as e:
            logger.error(f"Cleanup error: {e}")

    def process_packet(self, packet):
        """Process a network packet and detect threats"""
        try:
            self.packet_count += 1
            
            # Extract features from packet
            features = self.feature_extractor.extract_packet_features(packet)
            if not features:
                return None
                
            # Add flow-based features
            features = self.feature_extractor.calculate_flow_features(features)
            
            # Detect attacks
            attack_type, confidence, risk_level = self.detect_known_attack(features)
            
            if attack_type and confidence > self.min_alert_threshold:
                result = DetectionResult(
                    timestamp=datetime.now(),
                    attack_type=attack_type,
                    confidence=confidence,
                    source_ip=features.get('src_ip', 'Unknown'),
                    dest_ip=features.get('dst_ip', 'Unknown'),
                    protocol=features.get('proto', 'Unknown'),
                    packet_features=features,
                    risk_level=risk_level
                )
                
                # Add to alert queue
                try:
                    alert_queue.put_nowait(result)
                except queue.Full:
                    pass  # Skip if queue is full
                
                return result
            
            # Periodic cleanup
            if self.packet_count % 1000 == 0:
                self.cleanup_flows()
            
            return None
            
        except Exception as e:
            logger.error(f"Packet processing error: {e}")
            return None

# Initialize the network monitor
if any(model_components.values()):
    network_monitor = UnifiedNetworkMonitor(model_components)
    print("✅ Network monitor initialized successfully")
else:
    network_monitor = None
    print("❌ Network monitor initialization failed - no models loaded")

# ====================== MAIN PACKET CAPTURE FUNCTION ======================
def packet_callback(packet):
    """Callback function for packet capture"""
    global packet_counter
    
    try:
        packet_counter += 1
        
        if network_monitor:
            result = network_monitor.process_packet(packet)
            if result:
                print(f"🚨 ALERT: {result.attack_type} detected from {result.source_ip} "
                      f"(Confidence: {result.confidence:.2f}, Risk: {result.risk_level})")
        
        # Print packet count every 100 packets
        if packet_counter % 100 == 0:
            print(f"📊 Processed {packet_counter} packets")
            
    except Exception as e:
        logger.error(f"Packet callback error: {e}")

# ====================== MAIN EXECUTION ======================
# ====================== MAIN EXECUTION (CONTINUED) ======================
def main():
    """Main function to start packet capture"""
    print("🚀 Starting Network Security Monitor...")
    print("Press Ctrl+C to stop")
    
    if not network_monitor:
        print("❌ Cannot start monitoring - models not loaded")
        return
    
    try:
        # Start packet capture
        sniff(prn=packet_callback, store=0, count=0)
        
    except KeyboardInterrupt:
        print("\n🛑 Monitoring stopped by user")
    except Exception as e:
        logger.error(f"Packet capture error: {e}")
        print(f"❌ Error during packet capture: {e}")

# ====================== GUI APPLICATION ======================
class CyberSecurityApp(ctk.CTk):
    """Modern GUI for the cyber security monitoring system"""
    
    def __init__(self):
        super().__init__()
        
        # Configure window
        self.title("🛡️ Advanced Cyber Security Monitor")
        self.geometry("1400x900")
        self.minsize(1200, 800)
        
        # Variables
        self.monitoring_active = False
        self.monitoring_thread = None
        self.gui_update_thread = None
        self.alert_count = 0
        self.packet_count = 0
        
        # Create GUI elements
        self.create_widgets()
        self.start_gui_updates()
        
    def create_widgets(self):
        """Create all GUI widgets"""
        
        # Main container
        main_frame = ctk.CTkFrame(self, corner_radius=10)
        main_frame.pack(fill="both", expand=True, padx=20, pady=20)
        
        # Header
        header_frame = ctk.CTkFrame(main_frame, height=80, corner_radius=8)
        header_frame.pack(fill="x", padx=10, pady=(10, 5))
        header_frame.pack_propagate(False)
        
        title_label = ctk.CTkLabel(header_frame, text="🛡️ Advanced Cyber Security Monitor", 
                                  font=ctk.CTkFont(size=24, weight="bold"))
        title_label.pack(pady=20)
        
        # Control Panel
        control_frame = ctk.CTkFrame(main_frame, height=100, corner_radius=8)
        control_frame.pack(fill="x", padx=10, pady=5)
        control_frame.pack_propagate(False)
        
        # Control buttons
        button_frame = ctk.CTkFrame(control_frame, fg_color="transparent")
        button_frame.pack(pady=20)
        
        self.start_button = ctk.CTkButton(button_frame, text="🚀 Start Monitoring", 
                                         command=self.start_monitoring, width=150, height=40,
                                         font=ctk.CTkFont(size=14, weight="bold"))
        self.start_button.pack(side="left", padx=10)
        
        self.stop_button = ctk.CTkButton(button_frame, text="🛑 Stop Monitoring", 
                                        command=self.stop_monitoring, width=150, height=40,
                                        font=ctk.CTkFont(size=14, weight="bold"), state="disabled")
        self.stop_button.pack(side="left", padx=10)
        
        self.clear_button = ctk.CTkButton(button_frame, text="🗑️ Clear Alerts", 
                                         command=self.clear_alerts, width=150, height=40,
                                         font=ctk.CTkFont(size=14, weight="bold"))
        self.clear_button.pack(side="left", padx=10)
        
        # Status Panel
        status_frame = ctk.CTkFrame(main_frame, height=80, corner_radius=8)
        status_frame.pack(fill="x", padx=10, pady=5)
        status_frame.pack_propagate(False)
        
        # Status indicators
        status_content = ctk.CTkFrame(status_frame, fg_color="transparent")
        status_content.pack(fill="both", expand=True, padx=20, pady=15)
        
        # Status labels in a grid
        self.status_label = ctk.CTkLabel(status_content, text="Status: ⏸️ Stopped", 
                                        font=ctk.CTkFont(size=16, weight="bold"))
        self.status_label.pack(side="left")
        
        self.packet_label = ctk.CTkLabel(status_content, text="Packets: 0", 
                                        font=ctk.CTkFont(size=14))
        self.packet_label.pack(side="left", padx=(50, 0))
        
        self.alert_label = ctk.CTkLabel(status_content, text="Alerts: 0", 
                                       font=ctk.CTkFont(size=14))
        self.alert_label.pack(side="left", padx=(50, 0))
        
        # Model status
        model_status = "✅ Models Loaded" if network_monitor else "❌ Models Not Loaded"
        self.model_label = ctk.CTkLabel(status_content, text=model_status, 
                                       font=ctk.CTkFont(size=14))
        self.model_label.pack(side="right")
        
        # Alert Display
        alert_frame = ctk.CTkFrame(main_frame, corner_radius=8)
        alert_frame.pack(fill="both", expand=True, padx=10, pady=5)
        
        alert_header = ctk.CTkLabel(alert_frame, text="🚨 Security Alerts", 
                                   font=ctk.CTkFont(size=18, weight="bold"))
        alert_header.pack(pady=(15, 10))
        
        # Alert text widget
        self.alert_text = ctk.CTkTextbox(alert_frame, wrap="word", font=ctk.CTkFont(size=12))
        self.alert_text.pack(fill="both", expand=True, padx=15, pady=(0, 15))
        
        # Add initial message
        self.alert_text.insert("1.0", "🛡️ Cyber Security Monitor Ready\n")
        self.alert_text.insert("end", "Click 'Start Monitoring' to begin network analysis.\n\n")
        
        if not network_monitor:
            self.alert_text.insert("end", "⚠️ WARNING: ML models not loaded. Limited detection capabilities.\n")
            self.alert_text.insert("end", "Please ensure model files are in the correct directory.\n\n")
    
    def start_monitoring(self):
        """Start network monitoring"""
        if not network_monitor:
            messagebox.showerror("Error", "Cannot start monitoring - ML models not loaded!")
            return
            
        if not self.monitoring_active:
            self.monitoring_active = True
            self.start_button.configure(state="disabled")
            self.stop_button.configure(state="normal")
            self.status_label.configure(text="Status: 🟢 Active")
            
            # Start monitoring thread
            self.monitoring_thread = Thread(target=self.monitor_network, daemon=True)
            self.monitoring_thread.start()
            
            self.log_alert("🚀 Network monitoring started")
    
    def stop_monitoring(self):
        """Stop network monitoring"""
        self.monitoring_active = False
        self.start_button.configure(state="normal")
        self.stop_button.configure(state="disabled")
        self.status_label.configure(text="Status: ⏸️ Stopped")
        
        self.log_alert("🛑 Network monitoring stopped")
    
    def monitor_network(self):
        """Network monitoring thread"""
        try:
            def packet_handler(packet):
                if not self.monitoring_active:
                    return
                    
                global packet_counter
                packet_counter += 1
                self.packet_count = packet_counter
                
                if network_monitor:
                    result = network_monitor.process_packet(packet)
                    if result:
                        self.alert_count += 1
                        alert_msg = (f"🚨 {result.attack_type} detected from {result.source_ip} → {result.dest_ip}\n"
                                   f"   Confidence: {result.confidence:.2f} | Risk: {result.risk_level}\n"
                                   f"   Time: {result.timestamp.strftime('%H:%M:%S')}\n")
                        self.log_alert(alert_msg)
            
            # Start packet capture
            sniff(prn=packet_handler, stop_filter=lambda x: not self.monitoring_active, store=0)
            
        except Exception as e:
            self.log_alert(f"❌ Monitoring error: {str(e)}")
            self.monitoring_active = False
    
    def log_alert(self, message):
        """Add alert message to the display"""
        try:
            with gui_lock:
                self.alert_text.insert("end", f"{message}\n")
                self.alert_text.see("end")
        except Exception as e:
            logger.error(f"GUI logging error: {e}")
    
    def clear_alerts(self):
        """Clear all alerts from display"""
        self.alert_text.delete("1.0", "end")
        self.alert_text.insert("1.0", "🛡️ Alerts cleared\n\n")
        self.alert_count = 0
    
    def start_gui_updates(self):
        """Start GUI update thread"""
        self.gui_update_thread = Thread(target=self.update_gui_loop, daemon=True)
        self.gui_update_thread.start()
    
    def update_gui_loop(self):
        """Update GUI elements periodically"""
        while True:
            try:
                time.sleep(1)  # Update every second
                
                # Update counters
                self.packet_label.configure(text=f"Packets: {self.packet_count:,}")
                self.alert_label.configure(text=f"Alerts: {self.alert_count}")
                
                # Process any queued alerts
                try:
                    while True:
                        result = alert_queue.get_nowait()
                        self.alert_count += 1
                        alert_msg = (f"🚨 {result.attack_type} detected from {result.source_ip} → {result.dest_ip}\n"
                                   f"   Confidence: {result.confidence:.2f} | Risk: {result.risk_level}\n"
                                   f"   Time: {result.timestamp.strftime('%H:%M:%S')}\n")
                        self.log_alert(alert_msg)
                except queue.Empty:
                    pass
                    
            except Exception as e:
                logger.error(f"GUI update error: {e}")
                time.sleep(5)  # Wait longer on error

# ====================== COMMAND LINE INTERFACE ======================
def run_cli():
    """Run the command line interface"""
    parser = argparse.ArgumentParser(description="Advanced Cyber Security Monitor")
    parser.add_argument("--mode", choices=["gui", "cli"], default="gui",
                       help="Run in GUI or CLI mode")
    parser.add_argument("--interface", help="Network interface to monitor")
    parser.add_argument("--output", help="Output file for alerts")
    
    args = parser.parse_args()
    
    if args.mode == "cli":
        print(f"{Fore.CYAN}🛡️ Advanced Cyber Security Monitor - CLI Mode{Style.RESET_ALL}")
        print(f"{Fore.YELLOW}Press Ctrl+C to stop{Style.RESET_ALL}")
        
        if not network_monitor:
            print(f"{Fore.RED}❌ Error: ML models not loaded{Style.RESET_ALL}")
            return
        
        try:
            # Enhanced CLI packet callback
            def cli_packet_callback(packet):
                global packet_counter
                packet_counter += 1
                
                if network_monitor:
                    result = network_monitor.process_packet(packet)
                    if result:
                        risk_color = {
                            "HIGH": Fore.RED,
                            "MEDIUM": Fore.YELLOW,
                            "LOW": Fore.BLUE
                        }.get(result.risk_level, Fore.WHITE)
                        
                        print(f"{risk_color}🚨 ALERT: {result.attack_type} detected{Style.RESET_ALL}")
                        print(f"   Source: {result.source_ip} → Destination: {result.dest_ip}")
                        print(f"   Confidence: {result.confidence:.2f} | Risk: {result.risk_level}")
                        print(f"   Time: {result.timestamp.strftime('%H:%M:%S')}")
                        print("-" * 60)
                        
                        # Log to file if specified
                        if args.output:
                            with open(args.output, 'a') as f:
                                f.write(f"{result.timestamp},{result.attack_type},{result.source_ip},"
                                       f"{result.dest_ip},{result.confidence},{result.risk_level}\n")
                
                # Print status every 1000 packets
                if packet_counter % 1000 == 0:
                    print(f"{Fore.GREEN}📊 Processed {packet_counter:,} packets{Style.RESET_ALL}")
            
            # Start packet capture
            if args.interface:
                sniff(iface=args.interface, prn=cli_packet_callback, store=0)
            else:
                sniff(prn=cli_packet_callback, store=0)
                
        except KeyboardInterrupt:
            print(f"\n{Fore.YELLOW}🛑 Monitoring stopped by user{Style.RESET_ALL}")
            print(f"{Fore.CYAN}Total packets processed: {packet_counter:,}{Style.RESET_ALL}")
        except Exception as e:
            print(f"{Fore.RED}❌ Error: {e}{Style.RESET_ALL}")
    else:
        # Run GUI mode
        try:
            app = CyberSecurityApp()
            app.mainloop()
        except Exception as e:
            print(f"GUI Error: {e}")
            logger.error(f"GUI startup error: {e}")

# ====================== ENTRY POINT ======================
if __name__ == "__main__":
    try:
        # Print startup banner
        print("=" * 80)
        print("🛡️  ADVANCED CYBER SECURITY MONITOR")
        print("=" * 80)
        print(f"📅 Started: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"🔧 Models Status: {'✅ Loaded' if network_monitor else '❌ Not Loaded'}")
        print("=" * 80)
        
        # Run the application
        run_cli()
        
    except KeyboardInterrupt:
        print("\n🛑 Application stopped by user")
    except Exception as e:
        print(f"❌ Fatal error: {e}")
        logger.error(f"Fatal error: {e}")
        logger.error(f"Traceback: {traceback.format_exc()}")
    finally:
        print("👋 Goodbye!")