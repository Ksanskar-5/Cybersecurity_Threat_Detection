# Real-Time Cyber Attack Detection System
import pandas as pd
import numpy as np
import joblib
import time
import threading
import queue
import socket
import struct
import psutil
import warnings
from datetime import datetime, timedelta
from collections import deque, defaultdict
import json
import logging
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple
import asyncio
import aiofiles
from scapy.all import sniff, IP, TCP, UDP, ICMP
from colorama import init, Fore, Back, Style
import argparse

# Initialize colorama for colored output
init(autoreset=True)

warnings.filterwarnings('ignore')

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

class NetworkFeatureExtractor:
    """Extract features from network packets for ML model"""
    
    def __init__(self):
        self.connection_states = defaultdict(dict)
        self.flow_cache = defaultdict(lambda: defaultdict(list))
        self.time_window = 60  # seconds
        
    def extract_packet_features(self, packet) -> Dict:
        """Extract features from a single packet"""
        features = {}
        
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
                features['urgptr'] = tcp_layer.urgptr
                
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
        
        return features
    
    def _update_connection_state(self, conn_key: str, tcp_layer, features: Dict):
        """Update connection state tracking"""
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
        
        # Clean old connections
        if current_time - conn_state['start_time'] > self.time_window:
            del self.connection_states[conn_key]
    
    def calculate_flow_features(self, packet_features: Dict) -> Dict:
        """Calculate flow-based features"""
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
        
        return packet_features

class RealTimeCyberDetector:
    """Real-time cyber attack detection system"""
    
    def __init__(self, model_path: str = "/Users/ksanskar/Work/ASEP_2/KNA/cyber_defense_ultra_optimized.pkl"):
        self.model_path = model_path
        self.load_model_artifacts()
        self.setup_logging()
        
        # Detection components
        self.feature_extractor = NetworkFeatureExtractor()
        self.packet_queue = queue.Queue(maxsize=10000)
        self.detection_queue = queue.Queue(maxsize=1000)
        
        # Statistics and monitoring
        self.stats = {
            'packets_processed': 0,
            'attacks_detected': 0,
            'start_time': time.time(),
            'last_alert_time': 0
        }
        
        # Alert thresholds - ADJUSTED for better filtering
        self.alert_cooldown = 5  # seconds between similar alerts
        self.high_risk_threshold = 0.7  # Lowered from 0.8 for more alerts
        self.medium_risk_threshold = 0.5  # Lowered from 0.6 for more alerts
        self.min_alert_threshold = 0.5  # MODIFIED: Only print when confidence > 50%
        
        self.running = False
        
    def load_model_artifacts(self):
        """Load trained model and preprocessing artifacts"""
        try:
            print(f"{Fore.YELLOW}Loading model artifacts...")
            
            self.model = joblib.load(self.model_path)
            self.label_encoder = joblib.load("/Users/ksanskar/Work/ASEP_2/KNA/attack_encoder_ultra.pkl")
            self.scaler = joblib.load("/Users/ksanskar/Work/ASEP_2/KNA/feature_scaler_ultra.pkl")
            self.selected_features = joblib.load("/Users/ksanskar/Work/ASEP_2/KNA/selected_features_ultra.pkl")
            self.metadata = joblib.load("/Users/ksanskar/Work/ASEP_2/KNA/model_metadata_ultra.pkl")

            print(f"{Fore.GREEN}✅ Model loaded successfully!")
            print(f"   Model: {self.metadata['best_model_name']}")
            print(f"   Accuracy: {self.metadata['validation_accuracy']:.4f}")
            print(f"   Classes: {len(self.metadata['classes'])}")
            print(f"   Features: {self.metadata['features_count']}")
            
        except Exception as e:
            print(f"{Fore.RED}❌ Error loading model: {e}")
            print(f"{Fore.YELLOW}Please ensure model files are in the current directory")
            raise
    
    def setup_logging(self):
        """Setup logging for detection events"""
        logging.basicConfig(
            level=logging.INFO,
            format='%(asctime)s - %(levelname)s - %(message)s',
            handlers=[
                logging.FileHandler('cyber_detection.log'),
                logging.StreamHandler()
            ]
        )
        self.logger = logging.getLogger(__name__)
    
    def packet_to_model_features(self, packet_features: Dict) -> np.ndarray:
        """Convert packet features to model input format"""
        try:
            # Create feature vector with exact same structure as training
            feature_vector = {}
            
            # Get basic packet info
            packet_len = packet_features.get('len', 0)
            conn_duration = packet_features.get('conn_duration', 0)
            conn_packets = packet_features.get('conn_packets', 1)
            conn_bytes = packet_features.get('conn_bytes', packet_len)
            flow_rate = packet_features.get('flow_rate', 0)
            
            # Core features - using exact names from training
            feature_vector = {
                'dur': conn_duration,
                'spkts': max(conn_packets, 1),
                'dpkts': 1,
                'sbytes': max(conn_bytes, packet_len),
                'dbytes': 0,
                'rate': flow_rate,
                'sttl': packet_features.get('ttl', 64),
                'dttl': 64,
                'sload': flow_rate * packet_len if flow_rate > 0 else packet_len,
                'dload': 0,
                'sloss': 0,
                'dloss': 0,
                'sinpkt': packet_features.get('inter_arrival_mean', 0),
                'dinpkt': 0,
                'sjit': packet_features.get('inter_arrival_std', 0),
                'djit': 0,
                'swin': packet_features.get('window', 0),
                'stcpb': packet_features.get('seq', 0),
                'dtcpb': packet_features.get('ack', 0),
                'dwin': 0,
                'tcprtt': 0,
                'synack': 1 if (packet_features.get('flags', 0) & 0x12) == 0x12 else 0,
                'ackdat': 1 if (packet_features.get('flags', 0) & 0x10) == 0x10 else 0,
                'smean': packet_features.get('packet_size_mean', packet_len),
                'dmean': 0,
                'trans_depth': 1,
                'response_body_len': 0,
                'ct_srv_src': 1,
                'ct_state_ttl': 1,
                'ct_dst_ltm': 1,
                'ct_src_dport_ltm': 1,
                'ct_dst_sport_ltm': 1,
                'ct_dst_src_ltm': 1,
                'is_ftp_login': 1 if packet_features.get('dport') == 21 else 0,
                'ct_ftp_cmd': 0,
                'ct_flw_http_mthd': 1 if packet_features.get('dport') in [80, 443, 8080] else 0,
                'ct_src_ltm': 1,
                'ct_srv_dst': 1,
                'is_sm_ips_ports': 1 if packet_features.get('sport', 0) == packet_features.get('dport', 1) else 0
            }
            
            # Add derived features
            feature_vector['bytes_ratio'] = feature_vector['sbytes'] / max(feature_vector['dbytes'], 1)
            feature_vector['packets_ratio'] = feature_vector['spkts'] / max(feature_vector['dpkts'], 1)
            feature_vector['load_ratio'] = feature_vector['sload'] / max(feature_vector['dload'], 1)
            feature_vector['jitter_ratio'] = feature_vector['sjit'] / max(feature_vector['djit'], 1)
            feature_vector['ttl_diff'] = feature_vector['sttl'] - feature_vector['dttl']
            feature_vector['loss_rate'] = (feature_vector['sloss'] + feature_vector['dloss']) / max(feature_vector['spkts'] + feature_vector['dpkts'], 1)
            
            # Ensure we have all required features
            required_features = list(self.selected_features)
            
            # Fill missing features with defaults
            for feature in required_features:
                if feature not in feature_vector:
                    feature_vector[feature] = 0
            
            # Create array in exact order of selected features
            feature_array = np.array([[feature_vector.get(feat, 0) for feat in required_features]])
            
            # Scale features
            scaled_features = self.scaler.transform(feature_array)
            
            return scaled_features
            
        except Exception as e:
            self.logger.error(f"Error converting packet to features: {e}")
            # Return zeros array with correct shape
            return np.zeros((1, len(self.selected_features)))
    
    def detect_attack(self, packet_features: Dict) -> DetectionResult:
        """Perform attack detection on packet features"""
        try:
            # Convert to model features
            model_input = self.packet_to_model_features(packet_features)
            
            # Get prediction and confidence
            prediction_proba = self.model.predict_proba(model_input)[0]
            predicted_class = np.argmax(prediction_proba)
            confidence = prediction_proba[predicted_class]
            
            # Decode attack type
            attack_type = self.label_encoder.inverse_transform([predicted_class])[0]
            
            # Determine risk level - ONLY for actual attacks (not Normal traffic)
            if attack_type == 'Normal':
                return None  # Don't alert for normal traffic
            
            # For attacks, determine risk level based on attack type AND confidence
            attack_severity = {
                'DoS': 'HIGH', 'DDoS': 'HIGH', 'Backdoor': 'HIGH', 'Shellcode': 'HIGH',
                'Worm': 'HIGH', 'U2R': 'HIGH', 'R2L': 'MEDIUM', 'Probe': 'MEDIUM',
                'Analysis': 'MEDIUM', 'Fuzzer': 'LOW', 'Generic': 'LOW'
            }
            
            base_risk = attack_severity.get(attack_type, 'MEDIUM')
            
            # Adjust risk based on confidence
            if confidence >= self.high_risk_threshold:
                if base_risk == 'LOW':
                    risk_level = "MEDIUM"  # Upgrade low attacks with high confidence
                else:
                    risk_level = base_risk
            elif confidence >= self.medium_risk_threshold:
                risk_level = base_risk
            else:
                # Low confidence attacks - only alert if originally HIGH risk
                if base_risk == 'HIGH':
                    risk_level = "MEDIUM"  # Downgrade to medium
                else:
                    return None  # Don't alert for low confidence, low severity attacks
            
            # Create detection result
            result = DetectionResult(
                timestamp=datetime.now(),
                attack_type=attack_type,
                confidence=confidence,
                source_ip=packet_features.get('src_ip', 'Unknown'),
                dest_ip=packet_features.get('dst_ip', 'Unknown'),
                protocol=packet_features.get('proto', 'Unknown'),
                packet_features=packet_features,
                risk_level=risk_level
            )
            
            return result
            
        except Exception as e:
            self.logger.error(f"Error in attack detection: {e}")
            return None
    
    def packet_handler(self, packet):
        """Handle captured packets"""
        try:
            if not self.packet_queue.full():
                self.packet_queue.put(packet)
            else:
                self.logger.warning("Packet queue full, dropping packet")
        except Exception as e:
            self.logger.error(f"Error handling packet: {e}")
    
    def process_packets(self):
        """Process packets from queue"""
        while self.running:
            try:
                packet = self.packet_queue.get(timeout=1)
                
                # Extract features
                packet_features = self.feature_extractor.extract_packet_features(packet)
                packet_features = self.feature_extractor.calculate_flow_features(packet_features)
                
                # Perform detection
                detection_result = self.detect_attack(packet_features)
                
                # Only process non-None results (attacks, not normal traffic)
                if detection_result:
                    self.detection_queue.put(detection_result)
                    self.stats['attacks_detected'] += 1
                    
                    # MODIFIED: Only print detection info if confidence > 50%
                    if detection_result.confidence > 0.7:  # Changed from >= to > and using 0.5 directly
                        print(f"{Fore.CYAN}🔍 Attack detected: {detection_result.attack_type} "
                              f"({detection_result.confidence:.1%} confidence, {detection_result.risk_level} risk)")
                
                self.stats['packets_processed'] += 1
                
            except queue.Empty:
                continue
            except Exception as e:
                self.logger.error(f"Error processing packet: {e}")
    
    def handle_alerts(self):
        """Handle detection alerts"""
        recent_alerts = defaultdict(float)
        
        while self.running:
            try:
                detection = self.detection_queue.get(timeout=1)
                current_time = time.time()
                
                # Check alert cooldown
                alert_key = f"{detection.source_ip}_{detection.attack_type}"
                
                # MODIFIED: Only handle alerts if confidence > 50%
                if (current_time - recent_alerts[alert_key] > self.alert_cooldown and 
                    detection.confidence > 0.5):
                    self.display_alert(detection)
                    self.log_detection(detection)
                    recent_alerts[alert_key] = current_time
                
            except queue.Empty:
                continue
            except Exception as e:
                self.logger.error(f"Error handling alert: {e}")
    
    def display_alert(self, detection: DetectionResult):
        """Display alert in console"""
        color_map = {
            "HIGH": Fore.RED + Back.WHITE,
            "MEDIUM": Fore.YELLOW,
            "LOW": Fore.CYAN
        }
        
        color = color_map.get(detection.risk_level, Fore.WHITE)
        
        print(f"\n{color}{'='*80}")
        print(f"🚨 CYBER ATTACK DETECTED - {detection.risk_level} RISK")
        print(f"{'='*80}")
        print(f"Timestamp:    {detection.timestamp.strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"Attack Type:  {detection.attack_type}")
        print(f"Confidence:   {detection.confidence:.2%}")
        print(f"Source IP:    {detection.source_ip}")
        print(f"Dest IP:      {detection.dest_ip}")
        print(f"Protocol:     {detection.protocol}")
        print(f"Risk Level:   {detection.risk_level}")
        print(f"{'='*80}{Style.RESET_ALL}")
        
        # Beep for high-risk alerts
        if detection.risk_level == "HIGH":
            print("\a")  # System beep
    
    def log_detection(self, detection: DetectionResult):
        """Log detection to file"""
        log_entry = {
            'timestamp': detection.timestamp.isoformat(),
            'attack_type': detection.attack_type,
            'confidence': detection.confidence,
            'source_ip': detection.source_ip,
            'dest_ip': detection.dest_ip,
            'protocol': detection.protocol,
            'risk_level': detection.risk_level
        }
        
        self.logger.info(f"ATTACK_DETECTED: {json.dumps(log_entry)}")
    
    def display_stats(self):
        """Display system statistics"""
        while self.running:
            try:
                time.sleep(10)  # Update every 10 seconds
                
                current_time = time.time()
                uptime = current_time - self.stats['start_time']
                packets_per_sec = self.stats['packets_processed'] / uptime if uptime > 0 else 0
                
                print(f"\n{Fore.GREEN}📊 Detection System Statistics:")
                print(f"   Uptime: {uptime/60:.1f} minutes")
                print(f"   Packets processed: {self.stats['packets_processed']:,}")
                print(f"   Processing rate: {packets_per_sec:.1f} packets/sec")
                print(f"   Attacks detected: {self.stats['attacks_detected']}")
                print(f"   Queue sizes: Packets={self.packet_queue.qsize()}, Alerts={self.detection_queue.qsize()}")
                
            except Exception as e:
                self.logger.error(f"Error displaying stats: {e}")
                time.sleep(10)
    
    def start_detection(self, interface: str = None, filter_str: str = None):
        """Start real-time detection"""
        try:
            print(f"{Fore.CYAN}🚀 Starting Real-Time Cyber Attack Detection System")
            print(f"   Model: {self.metadata['best_model_name']}")
            print(f"   Interface: {interface or 'default'}")
            print(f"   Filter: {filter_str or 'none'}")
            print(f"   Minimum confidence for alerts: 50%")  # Added info about confidence threshold
            print(f"   Press Ctrl+C to stop\n")
            
            self.running = True
            
            # Start processing threads
            processing_thread = threading.Thread(target=self.process_packets, daemon=True)
            alert_thread = threading.Thread(target=self.handle_alerts, daemon=True)
            stats_thread = threading.Thread(target=self.display_stats, daemon=True)
            
            processing_thread.start()
            alert_thread.start()
            stats_thread.start()
            
            # Start packet capture
            print(f"{Fore.GREEN}✅ Detection system started - monitoring network traffic...")
            
            sniff(
                iface=interface,
                filter=filter_str,
                prn=self.packet_handler,
                store=False
            )
            
        except KeyboardInterrupt:
            print(f"\n{Fore.YELLOW}🛑 Stopping detection system...")
            self.stop_detection()
        except Exception as e:
            self.logger.error(f"Error in detection system: {e}")
            print(f"{Fore.RED}❌ Detection system error: {e}")
    
    def stop_detection(self):
        """Stop detection system"""
        self.running = False
        print(f"{Fore.GREEN}✅ Detection system stopped")
        
        # Display final statistics
        uptime = time.time() - self.stats['start_time']
        print(f"\n{Fore.CYAN}📈 Final Statistics:")
        print(f"   Total runtime: {uptime/60:.1f} minutes")
        print(f"   Packets processed: {self.stats['packets_processed']:,}")
        print(f"   Attacks detected: {self.stats['attacks_detected']}")
        print(f"   Detection rate: {self.stats['attacks_detected']/uptime*60:.2f} attacks/minute")

def main():
    """Main function"""
    parser = argparse.ArgumentParser(description="Real-Time Cyber Attack Detection System")
    parser.add_argument("--interface", "-i", help="Network interface to monitor")
    parser.add_argument("--filter", "-f", help="BPF filter for packet capture")
    parser.add_argument("--model", "-m", default="cyber_defense_ultra_optimized.pkl", 
                       help="Path to trained model file")
    
    args = parser.parse_args()
    
    try:
        # Create detector
        detector = RealTimeCyberDetector(model_path=args.model)
        
        # Start detection
        detector.start_detection(interface=args.interface, filter_str=args.filter)
        
    except FileNotFoundError as e:
        print(f"{Fore.RED}❌ Model files not found. Please ensure you have:")
        print("   - cyber_defense_ultra_optimized.pkl")
        print("   - attack_encoder_ultra.pkl")
        print("   - feature_scaler_ultra.pkl")
        print("   - selected_features_ultra.pkl")
        print("   - model_metadata_ultra.pkl")
        print("\nRun the training script first to generate these files.")
    except PermissionError:
        print(f"{Fore.RED}❌ Permission denied. Please run with administrator/root privileges for packet capture.")
    except Exception as e:
        print(f"{Fore.RED}❌ Error: {e}")

if __name__ == "__main__":
    main()