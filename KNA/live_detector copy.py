# Live Network Packet Cyber Attack Detection System - FIXED
import pandas as pd
import numpy as np
import joblib
import time
import json
from datetime import datetime
import threading
import queue
import argparse
import os
from pathlib import Path
import warnings
import socket
import struct
import logging
from collections import defaultdict, deque
import psutil

# Network packet capture imports
try:
    from scapy.all import sniff, IP, TCP, UDP, ICMP, ARP, get_if_list
    SCAPY_AVAILABLE = True
except ImportError:
    print("⚠️  Scapy not available. Install with: pip install scapy")
    SCAPY_AVAILABLE = False

warnings.filterwarnings('ignore')

# Setup logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

class NetworkPacketExtractor:
    """Extract features from network packets for ML model"""
    
    def __init__(self):
        # Connection tracking
        self.connections = defaultdict(lambda: {
            'start_time': time.time(),
            'packet_count': 0,
            'total_bytes': 0,
            'src_bytes': 0,
            'dst_bytes': 0,
            'flags': set(),
            'protocols': set(),
            'state': 'INT',  # connection state
            'last_activity': time.time()
        })
        
        # Flow statistics
        self.flow_stats = defaultdict(lambda: {
            'duration': 0,
            'protocol': '',
            'service': '',
            'state': 'INT',
            'src_bytes': 0,
            'dst_bytes': 0,
            'count': 0,
            'srv_count': 0,
            'serror_rate': 0,
            'srv_serror_rate': 0,
            'rerror_rate': 0,
            'srv_rerror_rate': 0,
            'same_srv_rate': 0,
            'diff_srv_rate': 0,
            'srv_diff_host_rate': 0,
            'dst_host_count': 0,
            'dst_host_srv_count': 0,
            'dst_host_same_srv_rate': 0,
            'dst_host_diff_srv_rate': 0,
            'dst_host_same_src_port_rate': 0,
            'dst_host_srv_diff_host_rate': 0,
            'dst_host_serror_rate': 0,
            'dst_host_srv_serror_rate': 0,
            'dst_host_rerror_rate': 0,
            'dst_host_srv_rerror_rate': 0
        })
        
        # Time windows for statistical calculations
        self.time_window = 100  # last 100 connections
        self.recent_connections = deque(maxlen=self.time_window)
        
        # Service and state mappings
        self.service_map = {
            20: 'ftp_data', 21: 'ftp', 22: 'ssh', 23: 'telnet', 25: 'smtp',
            53: 'domain', 67: 'dhcp', 68: 'dhcp', 69: 'tftp_u', 80: 'http',
            110: 'pop_3', 111: 'sunrpc', 119: 'nntp', 123: 'ntp_u', 135: 'loc_srv',
            137: 'netbios_ns', 138: 'netbios_dgm', 139: 'netbios_ssn', 143: 'imap4',
            161: 'snmp', 179: 'bgp', 389: 'ldap', 443: 'https', 445: 'microsoft_ds',
            993: 'imaps', 995: 'pop_3s', 1433: 'ms_sql_s', 1521: 'oracle',
            3306: 'mysql', 3389: 'ms_wbt_server', 5432: 'postgresql', 5060: 'sip',
            5061: 'sips', 6379: 'redis', 8080: 'http_8080', 9200: 'elasticsearch'
        }
        
        # Connection states based on TCP flags and flow patterns
        self.state_map = {
            'SYN': 'S0',       # Connection attempt seen, no reply
            'SYN_ACK': 'S1',   # Connection established, not terminated
            'ESTABLISHED': 'SF', # Normal establishment and termination
            'FIN': 'SF',       # Normal establishment and termination  
            'RST': 'REJ',      # Connection attempt rejected
            'TIMEOUT': 'S0',   # Connection attempt seen, no reply
            'OTHER': 'INT'     # Intermediate state
        }
        
    def extract_packet_features(self, packet):
        """Extract comprehensive features from a single packet to match trained model"""
        try:
            if not packet.haslayer(IP):
                return None
                
            ip_layer = packet[IP]
            current_time = time.time()
            
            # Initialize feature dictionary with all expected features
            features = self._initialize_feature_template()
            
            # Basic packet information
            features['srcip'] = ip_layer.src
            features['dstip'] = ip_layer.dst
            features['proto'] = ip_layer.proto
            features['ttl'] = ip_layer.ttl if hasattr(ip_layer, 'ttl') else 64
            
            # Packet size features
            packet_len = len(packet)
            features['sbytes'] = packet_len
            features['dbytes'] = 0  # We'll estimate this in flow analysis
            features['rate'] = 0.0  # Will be calculated in flow analysis
            
            # Protocol specific features
            if packet.haslayer(TCP):
                tcp_layer = packet[TCP]
                features['sport'] = tcp_layer.sport
                features['dport'] = tcp_layer.dport
                features['proto_tcp'] = 1
                features['proto_udp'] = 0
                features['proto_icmp'] = 0
                
                # Connection state based on TCP flags
                features['state'] = self._determine_tcp_state(tcp_layer.flags)
                
            elif packet.haslayer(UDP):
                udp_layer = packet[UDP]
                features['sport'] = udp_layer.sport
                features['dport'] = udp_layer.dport
                features['proto_tcp'] = 0
                features['proto_udp'] = 1
                features['proto_icmp'] = 0
                features['state'] = 'INT'  # UDP is connectionless
                
            elif packet.haslayer(ICMP):
                features['sport'] = 0
                features['dport'] = 0
                features['proto_tcp'] = 0
                features['proto_udp'] = 0
                features['proto_icmp'] = 1
                features['state'] = 'INT'
                
            else:
                features['sport'] = 0
                features['dport'] = 0
                features['proto_tcp'] = 0
                features['proto_udp'] = 0
                features['proto_icmp'] = 0
                features['state'] = 'INT'
            
            # Service detection
            service = self._detect_service(features['dport'])
            features['service'] = service
            self._set_service_features(features, service)
            
            # Flow key for tracking connections
            flow_key = (features['srcip'], features['dstip'], 
                       features['sport'], features['dport'], features['proto'])
            
            # Calculate flow-based features
            flow_features = self._calculate_comprehensive_flow_features(flow_key, features, packet, current_time)
            features.update(flow_features)
            
            # Set state-based features
            self._set_state_features(features, features['state'])
            
            # Clean up feature values
            features = self._finalize_features(features)
            
            return features
            
        except Exception as e:
            logger.error(f"Error extracting packet features: {e}")
            return None
    
    def _initialize_feature_template(self):
        """Initialize feature template with all expected features set to defaults"""
        features = {
            # Basic network features
            'srcip': '', 'dstip': '', 'sport': 0, 'dport': 0, 'proto': 0,
            'state': 'INT', 'service': 'other', 'sbytes': 0, 'dbytes': 0,
            'rate': 0.0, 'ttl': 64,
            
            # Protocol indicators
            'proto_tcp': 0, 'proto_udp': 0, 'proto_icmp': 0,
            
            # Flow statistics
            'duration': 0.0, 'spkts': 1, 'dpkts': 0, 'sload': 0.0, 'dload': 0.0,
            'sloss': 0, 'dloss': 0, 'sinpkt': 0.0, 'dinpkt': 0.0,
            'sjit': 0.0, 'djit': 0.0, 'swin': 0, 'stcpb': 0, 'dtcpb': 0,
            'dwin': 0, 'tcprtt': 0.0, 'synack': 0.0, 'ackdat': 0.0,
            'smean': 0.0, 'dmean': 0.0, 'trans_depth': 1, 'response_body_len': 0,
            'ct_srv_src': 0, 'ct_state_ttl': 0, 'ct_dst_ltm': 0,
            'ct_src_dport_ltm': 0, 'ct_dst_sport_ltm': 0, 'ct_dst_src_ltm': 0,
            'is_ftp_login': 0, 'ct_ftp_cmd': 0, 'ct_flw_http_mthd': 0,
            'ct_src_ltm': 0, 'ct_srv_dst': 0, 'is_sm_ips_ports': 0,
            
            # Service features (will be set to 1 for detected service, 0 for others)
            'service_-': 0, 'service_dhcp': 0, 'service_dns': 0, 'service_ftp': 0,
            'service_ftp_data': 0, 'service_http': 0, 'service_irc': 0,
            'service_pop_3': 0, 'service_radius': 0, 'service_smtp': 0,
            'service_snmp': 0, 'service_ssh': 0, 'service_ssl': 0,
            
            # State features (will be set to 1 for detected state, 0 for others)
            'state_CON': 0, 'state_ECO': 0, 'state_FIN': 0, 'state_INT': 0,
            'state_PAR': 0, 'state_REQ': 0, 'state_RST': 0, 'state_URN': 0
        }
        return features
    
    def _determine_tcp_state(self, flags):
        """Determine connection state from TCP flags"""
        if flags & 0x02:  # SYN
            if flags & 0x10:  # SYN+ACK
                return 'CON'
            else:
                return 'REQ'
        elif flags & 0x04:  # RST
            return 'RST'
        elif flags & 0x01:  # FIN
            return 'FIN'
        elif flags & 0x10:  # ACK
            return 'CON'
        else:
            return 'INT'
    
    def _detect_service(self, port):
        """Detect service based on port number"""
        return self.service_map.get(port, 'other')
    
    def _set_service_features(self, features, service):
        """Set service-specific binary features"""
        # Reset all service features
        service_features = ['service_-', 'service_dhcp', 'service_dns', 'service_ftp',
                           'service_ftp_data', 'service_http', 'service_irc', 'service_pop_3',
                           'service_radius', 'service_smtp', 'service_snmp', 'service_ssh', 'service_ssl']
        
        for sf in service_features:
            features[sf] = 0
        
        # Set the detected service feature
        service_feature_map = {
            'http': 'service_http', 'https': 'service_ssl', 'ftp': 'service_ftp',
            'ftp_data': 'service_ftp_data', 'ssh': 'service_ssh', 'smtp': 'service_smtp',
            'pop_3': 'service_pop_3', 'domain': 'service_dns', 'dhcp': 'service_dhcp',
            'snmp': 'service_snmp', 'radius': 'service_radius', 'irc': 'service_irc'
        }
        
        if service in service_feature_map:
            features[service_feature_map[service]] = 1
        else:
            features['service_-'] = 1
    
    def _set_state_features(self, features, state):
        """Set state-specific binary features"""
        # Reset all state features
        state_features = ['state_CON', 'state_ECO', 'state_FIN', 'state_INT',
                         'state_PAR', 'state_REQ', 'state_RST', 'state_URN']
        
        for sf in state_features:
            features[sf] = 0
        
        # Set the detected state feature
        state_feature_map = {
            'CON': 'state_CON', 'ECO': 'state_ECO', 'FIN': 'state_FIN',
            'INT': 'state_INT', 'PAR': 'state_PAR', 'REQ': 'state_REQ',
            'RST': 'state_RST', 'URN': 'state_URN'
        }
        
        if state in state_feature_map:
            features[state_feature_map[state]] = 1
        else:
            features['state_INT'] = 1  # Default to intermediate state
    
    def _calculate_comprehensive_flow_features(self, flow_key, features, packet, current_time):
        """Calculate comprehensive flow-based features matching the trained model"""
        flow_info = self.connections[flow_key]
        packet_len = len(packet)
        
        # Update flow information
        flow_info['packet_count'] += 1
        flow_info['total_bytes'] += packet_len
        flow_info['src_bytes'] += packet_len
        flow_info['last_activity'] = current_time
        
        if flow_info['packet_count'] == 1:
            flow_info['start_time'] = current_time
        
        # Calculate duration
        duration = current_time - flow_info['start_time']
        
        # Calculate flow statistics
        flow_features = {
            'duration': duration,
            'spkts': flow_info['packet_count'],
            'dpkts': 0,  # Simplified - we're seeing one direction
            'sbytes': flow_info['src_bytes'],
            'dbytes': flow_info.get('dst_bytes', 0),
            
            # Rate calculations
            'sload': flow_info['src_bytes'] / max(duration, 0.001),
            'dload': 0.0,
            'rate': flow_info['packet_count'] / max(duration, 0.001),
            
            # Packet timing (simplified)
            'sinpkt': duration / max(flow_info['packet_count'], 1),
            'dinpkt': 0.0,
            'sjit': 0.0,  # Jitter calculation would need packet timestamps
            'djit': 0.0,
            
            # Window sizes (estimated)
            'swin': 8192,  # Default TCP window size
            'dwin': 8192,
            'stcpb': 0,    # TCP base sequence number
            'dtcpb': 0,
            
            # Round trip time estimates
            'tcprtt': 0.01,  # Estimated 10ms RTT
            'synack': 0.01,
            'ackdat': 0.01,
            
            # Mean packet sizes
            'smean': flow_info['src_bytes'] / max(flow_info['packet_count'], 1),
            'dmean': 0.0,
            
            # Additional flow features
            'trans_depth': 1,
            'response_body_len': 0,
            'sloss': 0,
            'dloss': 0,
        }
        
        # Connection count features (based on recent connections)
        conn_stats = self._calculate_connection_count_features(features['dstip'], features['service'], current_time)
        flow_features.update(conn_stats)
        
        # Update recent connections for statistics
        self.recent_connections.append({
            'src': features['srcip'],
            'dst': features['dstip'],
            'service': features['service'],
            'state': features['state'],
            'time': current_time,
            'bytes': packet_len,
            'sport': features['sport'],
            'dport': features['dport']
        })
        
        return flow_features
    
    def _calculate_connection_count_features(self, dst_ip, service, current_time):
        """Calculate connection count features for the model"""
        # Filter recent connections (last 2 seconds)
        recent_window = [conn for conn in self.recent_connections 
                        if current_time - conn['time'] <= 2.0]
        
        if not recent_window:
            return {
                'ct_srv_src': 0, 'ct_state_ttl': 0, 'ct_dst_ltm': 0,
                'ct_src_dport_ltm': 0, 'ct_dst_sport_ltm': 0, 'ct_dst_src_ltm': 0,
                'ct_ftp_cmd': 0, 'ct_flw_http_mthd': 0, 'ct_src_ltm': 0,
                'ct_srv_dst': 0, 'is_ftp_login': 0, 'is_sm_ips_ports': 0
            }
        
        # Count connections with same service and source
        ct_srv_src = len([c for c in recent_window if c['service'] == service])
        
        # Count connections to same destination
        ct_dst_ltm = len([c for c in recent_window if c['dst'] == dst_ip])
        
        # Count connections with same service to destination
        ct_srv_dst = len([c for c in recent_window 
                         if c['dst'] == dst_ip and c['service'] == service])
        
        # Count connections from same source
        ct_src_ltm = len(recent_window)
        
        # Simplified counts for other features
        ct_features = {
            'ct_srv_src': ct_srv_src,
            'ct_state_ttl': len(recent_window),
            'ct_dst_ltm': ct_dst_ltm,
            'ct_src_dport_ltm': 0,
            'ct_dst_sport_ltm': 0,
            'ct_dst_src_ltm': 0,
            'ct_ftp_cmd': 1 if service == 'ftp' else 0,
            'ct_flw_http_mthd': 1 if service == 'http' else 0,
            'ct_src_ltm': ct_src_ltm,
            'ct_srv_dst': ct_srv_dst,
            'is_ftp_login': 1 if service == 'ftp' else 0,
            'is_sm_ips_ports': 0  # Simplified
        }
        
        return ct_features
    
    def _finalize_features(self, features):
        """Clean up and finalize feature values"""
        # Calculate destination host features before removing string features
        dst_host_count = len(set(conn['dst'] for conn in self.recent_connections))
        dst_host_srv_count = len(set((conn['dst'], conn['service']) for conn in self.recent_connections))
        
        total_conns = len(self.recent_connections)
        if total_conns > 0:
            dst_host_same_srv_rate = dst_host_srv_count / total_conns
            dst_host_diff_srv_rate = 1.0 - dst_host_same_srv_rate
        else:
            dst_host_same_srv_rate = 0.0
            dst_host_diff_srv_rate = 0.0
        
        # Add destination host features
        features.update({
            'dst_host_count': dst_host_count,
            'dst_host_srv_count': dst_host_srv_count,
            'dst_host_same_srv_rate': dst_host_same_srv_rate,
            'dst_host_diff_srv_rate': dst_host_diff_srv_rate
        })
        
        # Remove string features that shouldn't be in final feature set
        features_to_remove = ['srcip', 'dstip', 'service', 'state']
        for feature in features_to_remove:
            if feature in features:
                del features[feature]

        # Ensure all numeric values are proper float types
        for key in features:
            try:
                features[key] = float(features[key])
            except (ValueError, TypeError):
                features[key] = 0.0

        return features


class LiveNetworkDetector:
    def __init__(self, model_path="./", interface=None):
        """Initialize the live network cyber attack detector"""
        self.model_path = Path(model_path)
        self.interface = interface
        self.model = None
        self.encoder = None
        self.scaler = None
        self.feature_selector = None
        self.selected_features = None
        self.dtype_mapping = None
        self.metadata = None
        
        # Network packet extractor
        self.packet_extractor = NetworkPacketExtractor()
        
        # Detection statistics
        self.total_packets = 0
        self.total_processed = 0
        self.threats_detected = 0
        self.start_time = time.time()
        
        # Queues for packet processing
        self.packet_queue = queue.Queue(maxsize=10000)
        self.results_queue = queue.Queue(maxsize=1000)
        
        # Threading control
        self.running = False
        self.processing_thread = None
        
        # Load model components
        self.load_model_components()
        
        # Get available network interfaces
        self.available_interfaces = self.get_network_interfaces()
        
        print("🛡️  Live Network Cyber Attack Detection System Initialized")
        print("=" * 70)
        print(f"🤖 Model: {self.metadata.get('model_name', 'Unknown') if self.metadata else 'Unknown'}")
        print(f"🎯 Accuracy: {self.metadata.get('accuracy', 0):.4f}" if self.metadata else "🎯 Accuracy: Unknown")
        print(f"📊 Features: {self.metadata.get('features', 0) if self.metadata else 'Unknown'}")
        print(f"🏷️  Classes: {len(self.metadata.get('classes', [])) if self.metadata else 'Unknown'}")
        print(f"🌐 Available Interfaces: {', '.join(self.available_interfaces)}")
        print(f"🔍 Selected Interface: {self.interface or 'Auto-detect'}")
        print("=" * 70)
    
    def get_network_interfaces(self):
        """Get available network interfaces"""
        if SCAPY_AVAILABLE:
            try:
                return get_if_list()
            except Exception as e:
                logger.warning(f"Error getting interfaces from scapy: {e}")
        
        # Fallback to psutil
        interfaces = []
        try:
            for interface, addrs in psutil.net_if_addrs().items():
                interfaces.append(interface)
        except Exception as e:
            logger.warning(f"Error getting interfaces from psutil: {e}")
            interfaces = ['lo', 'eth0', 'wlan0']  # Common defaults
        
        return interfaces
    
    def load_model_components(self):
        """Load all model components"""
        try:
            print("📁 Loading model components...")
            
            # Ensure model_path is a Path object
            if isinstance(self.model_path, str):
                self.model_path = Path(self.model_path)
            
            # Load main model
            model_file = self.model_path / "cyber_defense_optimized.pkl"
            if model_file.exists():
                self.model = joblib.load(str(model_file))
                print("✅ Model loaded successfully")
            else:
                raise FileNotFoundError(f"Model file not found: {model_file}")
            
            # Load preprocessing components
            components = {
                'encoder': 'attack_encoder_optimized.pkl',
                'scaler': 'feature_scaler_optimized.pkl',
                'feature_selector': 'feature_selector_optimized.pkl',
                'selected_features': 'selected_features_optimized.pkl',
                'dtype_mapping': 'dtype_mapping_optimized.pkl',
                'metadata': 'model_metadata_optimized.pkl'
            }
            
            for attr, filename in components.items():
                filepath = self.model_path / filename
                if filepath.exists():
                    setattr(self, attr, joblib.load(str(filepath)))
                    print(f"✅ {attr} loaded")
                else:
                    print(f"⚠️  {filename} not found - some features may not work")
                    
        except Exception as e:
            print(f"❌ Error loading model components: {e}")
            raise
    
    def packet_handler(self, packet):
        """Handle captured packets"""
        try:
            self.total_packets += 1
            
            # Extract features from packet
            features = self.packet_extractor.extract_packet_features(packet)
            
            if features:
                # Add to processing queue
                if not self.packet_queue.full():
                    self.packet_queue.put(features)
                else:
                    logger.warning("Packet queue full, dropping packet")
            
        except Exception as e:
            logger.error(f"Error handling packet: {e}")
    
    def process_packets_worker(self):
        """Worker thread to process packets from queue"""
        while self.running:
            try:
                # Get packet features from queue with timeout
                features = self.packet_queue.get(timeout=1.0)
                
                # Process the packet
                result = self.detect_single_sample(features)
                
                if result:
                    self.total_processed += 1
                    
                    if result['is_threat']:
                        self.threats_detected += 1
                        
                        # Add to results queue
                        if not self.results_queue.full():
                            self.results_queue.put(result)
                        
                        # Print threat alert
                        self.print_threat_alert(result, features)
                
                self.packet_queue.task_done()
                
            except queue.Empty:
                continue
            except Exception as e:
                logger.error(f"Error processing packet: {e}")
    
    def print_threat_alert(self, result, features):
        """Print threat detection alert"""
        timestamp = datetime.now().strftime('%H:%M:%S')
        src_ip = features.get('srcip', 'Unknown')
        dst_ip = features.get('dstip', 'Unknown')
        src_port = features.get('sport', 'Unknown')
        dst_port = features.get('dport', 'Unknown')
        protocol = features.get('proto', 'Unknown')
        
        print(f"🚨 {timestamp} | THREAT DETECTED!")
        print(f"   Attack Type: {result['class_name']}")
        print(f"   Confidence: {result['confidence']:.3f}")
        print(f"   Flow: {src_ip}:{src_port} -> {dst_ip}:{dst_port} (Protocol: {protocol})")
        print(f"   Service: {features.get('service', 'Unknown')}")
        print("-" * 60)
    
    def preprocess_sample(self, sample_data):
        """Preprocess a single data sample for prediction"""
        try:
            # Convert to DataFrame
            if isinstance(sample_data, dict):
                df = pd.DataFrame([sample_data])
            else:
                df = sample_data.copy()
            
            # Remove target columns if present
            target_cols = ['label', 'attack_cat', 'attack_cat_encoded', 'id']
            for col in target_cols:
                if col in df.columns:
                    df = df.drop(columns=[col])
            
            # Handle missing values
            numeric_cols = df.select_dtypes(include=[np.number]).columns
            for col in numeric_cols:
                if col in df.columns and df[col].isna().any():
                    df[col] = df[col].fillna(df[col].median() if not df[col].empty else 0)
            
            categorical_cols = df.select_dtypes(include=['object']).columns
            for col in categorical_cols:
                if col in df.columns and df[col].isna().any():
                    df[col] = df[col].fillna('Unknown')
            
            # Apply categorical encoding
            for col in categorical_cols:
                if col in df.columns:
                    df[col] = df[col].astype(str)
            
            # One-hot encode categorical variables
            try:
                df_encoded = pd.get_dummies(df, drop_first=True)
            except Exception as e:
                logger.warning(f"Error in one-hot encoding: {e}")
                df_encoded = df
            
            # Ensure all training features are present
            if self.selected_features:
                # Add missing columns with zeros
                for feature in self.selected_features:
                    if feature not in df_encoded.columns:
                        df_encoded[feature] = 0
                
                # Select only the features used in training and maintain order
                try:
                    df_encoded = df_encoded[self.selected_features]
                except KeyError as e:
                    logger.warning(f"Some selected features missing: {e}")
                    # Use available features only
                    available_features = [f for f in self.selected_features if f in df_encoded.columns]
                    df_encoded = df_encoded[available_features]
            
            # Scale features
            if self.scaler:
                try:
                    df_scaled = self.scaler.transform(df_encoded)
                    df_scaled = pd.DataFrame(df_scaled, columns=df_encoded.columns)
                except Exception as e:
                    logger.warning(f"Error in feature scaling: {e}")
                    df_scaled = df_encoded
            else:
                df_scaled = df_encoded
            
            return df_scaled
            
        except Exception as e:
            logger.error(f"Error in preprocessing: {e}")
            return None
    
    def detect_single_sample(self, sample_data):
        """Detect if a single sample is a cyber attack"""
        try:
            # Preprocess the sample
            processed_data = self.preprocess_sample(sample_data)
            
            if processed_data is None or processed_data.empty:
                return None
            
            # Make prediction
            prediction = self.model.predict(processed_data)[0]
            prediction_proba = self.model.predict_proba(processed_data)[0]
            
            # Get class names
            if self.encoder and hasattr(self.encoder, 'classes_'):
                class_names = self.encoder.classes_
                class_name = class_names[prediction]
            else:
                class_name = f"Class_{prediction}"
            
            # Determine if it's a threat
            is_threat = prediction != 0 and class_name.lower() != 'normal'
            
            # Get confidence
            confidence = np.max(prediction_proba)
            
            result = {
                'prediction': int(prediction),
                'class_name': class_name,
                'confidence': confidence,
                'is_threat': is_threat,
                'probabilities': prediction_proba.tolist(),
                'timestamp': datetime.now().isoformat()
            }
            
            return result
            
        except Exception as e:
            logger.error(f"Error in detection: {e}")
            return None
    
    def start_live_detection(self, duration=None):
        """Start live packet capture and detection"""
        if not SCAPY_AVAILABLE:
            print("❌ Scapy is required for live packet capture")
            print("Install with: pip install scapy")
            return
        
        if not self.model:
            print("❌ Model not loaded")
            return
        
        print("🚀 Starting live network detection...")
        print(f"🎯 Interface: {self.interface or 'Auto-detect'}")
        print("🛑 Press Ctrl+C to stop")
        print("=" * 70)
        
        self.running = True
        
        # Start processing thread
        self.processing_thread = threading.Thread(target=self.process_packets_worker)
        self.processing_thread.daemon = True
        self.processing_thread.start()
        
        # Start statistics thread
        stats_thread = threading.Thread(target=self.print_statistics)
        stats_thread.daemon = True
        stats_thread.start()
        
        try:
            # Start packet capture
            sniff(
                iface=self.interface,
                prn=self.packet_handler,
                store=0,
                timeout=duration,
                filter="ip"  # Only capture IP packets
            )
        except KeyboardInterrupt:
            print("\n🛑 Detection stopped by user")
        except Exception as e:
            print(f"❌ Error during packet capture: {e}")
        finally:
            self.stop_detection()
    
    def stop_detection(self):
        """Stop the detection system"""
        self.running = False
        if self.processing_thread and self.processing_thread.is_alive():
            self.processing_thread.join(timeout=2)
        print("\n📊 Final Statistics:")
        self.print_final_stats()
    
    def print_statistics(self):
        """Print periodic statistics"""
        last_packets = 0
        last_processed = 0
        
        while self.running:
            time.sleep(10)  # Update every 10 seconds
            
            current_time = time.time()
            elapsed = current_time - self.start_time
            
            packets_per_sec = (self.total_packets - last_packets) / 10
            processed_per_sec = (self.total_processed - last_processed) / 10
            
            print(f"📈 [{datetime.now().strftime('%H:%M:%S')}] "
                  f"Packets: {self.total_packets} ({packets_per_sec:.1f}/s) | "
                  f"Processed: {self.total_processed} ({processed_per_sec:.1f}/s) | "
                  f"Threats: {self.threats_detected} | "
                  f"Queue: {self.packet_queue.qsize()}")
            
            last_packets = self.total_packets
            last_processed = self.total_processed
    
    def print_final_stats(self):
        """Print final statistics"""
        elapsed = time.time() - self.start_time
        print(f"⏱️  Total Runtime: {elapsed:.2f} seconds")
        print(f"📦 Total Packets Captured: {self.total_packets}")
        print(f"🔍 Total Packets Processed: {self.total_processed}")
        print(f"🚨 Threats Detected: {self.threats_detected}")
        if self.total_processed > 0:
            print(f"📊 Threat Rate: {self.threats_detected/self.total_processed*100:.2f}%")
        print(f"⚡ Processing Rate: {self.total_packets/elapsed:.2f} packets/second")
    
    def analyze_pcap_file(self, pcap_file):
        """Analyze a PCAP file for cyber attacks"""
        if not SCAPY_AVAILABLE:
            print("❌ Scapy is required for PCAP analysis")
            return
        
        from scapy.all import rdpcap
        
        try:
            print(f"📁 Loading PCAP file: {pcap_file}")
            packets = rdpcap(pcap_file)
            print(f"📦 Loaded {len(packets)} packets")
            
            results = []
            threats_found = 0
            
            print("🔍 Analyzing packets...")
            for i, packet in enumerate(packets):
                if i % 1000 == 0:
                    print(f"Progress: {i}/{len(packets)} packets processed")
                
                features = self.packet_extractor.extract_packet_features(packet)
                if features:
                    result = self.detect_single_sample(features)
                    if result:
                        results.append(result)
                        if result['is_threat']:
                            threats_found += 1
                            print(f"🚨 Threat #{threats_found}: {result['class_name']} "
                                  f"(Confidence: {result['confidence']:.3f})")
            
            print(f"\n📊 Analysis Complete:")
            print(f"   Total packets analyzed: {len(results)}")
            print(f"   Threats detected: {threats_found}")
            print(f"   Threat rate: {threats_found/len(results)*100:.2f}%" if results else "0%")
            
            return results
            
        except Exception as e:
            print(f"❌ Error analyzing PCAP file: {e}")
            return []
    
    def export_results(self, filename="detection_results.json"):
        """Export detection results to JSON file"""
        results = []
        
        # Get all results from queue
        while not self.results_queue.empty():
            try:
                result = self.results_queue.get_nowait()
                results.append(result)
            except queue.Empty:
                break
        
        if results:
            with open(filename, 'w') as f:
                json.dump(results, f, indent=2)
            print(f"📄 Results exported to {filename}")
        else:
            print("📄 No results to export")


def main():
    """Main function to run the live detection system"""
    parser = argparse.ArgumentParser(description='Live Network Cyber Attack Detection System')
    parser.add_argument('--model-path', '-m', default='./', 
                       help='Path to model files directory')
    parser.add_argument('--interface', '-i', default=None,
                       help='Network interface to monitor (e.g., eth0, wlan0)')
    parser.add_argument('--duration', '-d', type=int, default=None,
                       help='Duration to run detection (seconds)')
    parser.add_argument('--pcap', '-p', default=None,
                       help='Analyze PCAP file instead of live capture')
    parser.add_argument('--export', '-e', default=None,
                       help='Export results to JSON file')
    parser.add_argument('--list-interfaces', action='store_true',
                       help='List available network interfaces')
    
    args = parser.parse_args()
    
    try:
        # Initialize detector
        detector = LiveNetworkDetector(
            model_path=args.model_path,
            interface=args.interface
        )
        
        if args.list_interfaces:
            print("🌐 Available Network Interfaces:")
            for i, interface in enumerate(detector.available_interfaces, 1):
                print(f"   {i}. {interface}")
            return
        
        if args.pcap:
            # Analyze PCAP file
            results = detector.analyze_pcap_file(args.pcap)
            if args.export:
                with open(args.export, 'w') as f:
                    json.dump(results, f, indent=2)
                print(f"📄 Results exported to {args.export}")
        else:
            # Start live detection
            detector.start_live_detection(duration=args.duration)
            
            if args.export:
                detector.export_results(args.export)
    
    except KeyboardInterrupt:
        print("\n🛑 Detection stopped by user")
    except Exception as e:
        print(f"❌ Error: {e}")
        logger.exception("Full error details:")


if __name__ == "__main__":
    main()

# Example usage functions for integration
def quick_start_detection():
    """Quick start function for basic detection"""
    detector = LiveNetworkDetector()
    detector.start_live_detection(duration=60)  # Run for 1 minute

def detect_from_pcap(pcap_file):
    """Quick function to analyze a PCAP file"""
    detector = LiveNetworkDetector()
    return detector.analyze_pcap_file(pcap_file)

def custom_detection(interface=None, duration=None, model_path="./"):
    """Custom detection with parameters"""
    detector = LiveNetworkDetector(model_path=model_path, interface=interface)
    detector.start_live_detection(duration=duration)

# CLI Help
def print_help():
    """Print usage help"""
    help_text = """
🛡️  Live Network Cyber Attack Detection System
=============================================

INSTALLATION:
    pip install scapy pandas numpy scikit-learn joblib psutil

USAGE:
    python cyber_detection.py [OPTIONS]

OPTIONS:
    -m, --model-path PATH    Path to model files directory (default: ./)
    -i, --interface NAME     Network interface (e.g., eth0, wlan0)
    -d, --duration SECONDS   Duration to run detection
    -p, --pcap FILE         Analyze PCAP file instead of live capture
    -e, --export FILE       Export results to JSON file
    --list-interfaces       List available network interfaces

EXAMPLES:
    # Live detection on default interface
    python cyber_detection.py
    
    # Live detection on specific interface for 5 minutes
    python cyber_detection.py -i eth0 -d 300
    
    # Analyze PCAP file
    python cyber_detection.py -p capture.pcap -e results.json
    
    # List available interfaces
    python cyber_detection.py --list-interfaces

REQUIREMENTS:
    - Trained ML model files in specified directory
    - Root/admin privileges for packet capture
    - Network interface with traffic
    """
    print(help_text)

# Performance monitoring
class PerformanceMonitor:
    """Monitor system performance during detection"""
    
    def __init__(self):
        self.start_time = time.time()
        self.cpu_samples = []
        self.memory_samples = []
        
    def sample_performance(self):
        """Sample current performance metrics"""
        try:
            cpu_percent = psutil.cpu_percent()
            memory_info = psutil.virtual_memory()
            
            self.cpu_samples.append(cpu_percent)
            self.memory_samples.append(memory_info.percent)
            
            return {
                'cpu_percent': cpu_percent,
                'memory_percent': memory_info.percent,
                'memory_used_gb': memory_info.used / (1024**3),
                'timestamp': time.time()
            }
        except Exception as e:
            logger.error(f"Error sampling performance: {e}")
            return None
    
    def get_performance_summary(self):
        """Get performance summary"""
        if not self.cpu_samples:
            return None
        
        return {
            'avg_cpu_percent': np.mean(self.cpu_samples),
            'max_cpu_percent': np.max(self.cpu_samples),
            'avg_memory_percent': np.mean(self.memory_samples),
            'max_memory_percent': np.max(self.memory_samples),
            'runtime_seconds': time.time() - self.start_time
        }