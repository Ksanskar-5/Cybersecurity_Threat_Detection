#!/usr/bin/env python3
"""
Network Security Model Testing Suite
Generates various network attack patterns to test your security monitoring system
"""

import socket
import time
import threading
import requests
import random
from scapy.all import *
import subprocess
import os

class NetworkAttackSimulator:
    def __init__(self, target_ip="127.0.0.1"):
        self.target_ip = target_ip
        self.running = False
        
    def simulate_port_scan(self, ports=None):
        """Simulate a port scanning attack (Reconnaissance)"""
        if ports is None:
            ports = [21, 22, 23, 25, 53, 80, 135, 139, 443, 445, 993, 995, 1433, 3306, 3389, 5432]
        
        print(f"🔍 Starting port scan simulation on {self.target_ip}")
        
        for port in ports:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(0.1)
                result = sock.connect_ex((self.target_ip, port))
                sock.close()
                
                # Add small delay to simulate scanning behavior
                time.sleep(0.05)
                
            except Exception as e:
                continue
                
        print("✅ Port scan simulation completed")

    def simulate_syn_flood(self, target_port=80, duration=30):
        """Simulate SYN flood DoS attack"""
        print(f"💥 Starting SYN flood simulation on {self.target_ip}:{target_port}")
        
        def send_syn_packets():
            end_time = time.time() + duration
            while time.time() < end_time and self.running:
                try:
                    # Create SYN packet with random source IP and port
                    src_ip = f"192.168.1.{random.randint(1, 254)}"
                    src_port = random.randint(1024, 65535)
                    
                    packet = IP(src=src_ip, dst=self.target_ip) / \
                            TCP(sport=src_port, dport=target_port, flags="S")
                    
                    send(packet, verbose=0)
                    time.sleep(0.01)  # Small delay to avoid overwhelming
                    
                except Exception as e:
                    continue
        
        self.running = True
        thread = threading.Thread(target=send_syn_packets)
        thread.daemon = True
        thread.start()
        
        return thread

    def simulate_suspicious_dns_queries(self, duration=20):
        """Simulate suspicious DNS queries that might indicate malware"""
        suspicious_domains = [
            "evil-malware-site.com",
            "botnet-command.net", 
            "phishing-bank-site.org",
            "malicious-payload.biz",
            "trojan-downloader.info"
        ]
        
        print("🔍 Starting suspicious DNS query simulation")
        
        def send_dns_queries():
            end_time = time.time() + duration
            while time.time() < end_time and self.running:
                try:
                    domain = random.choice(suspicious_domains)
                    # Create DNS query packet
                    packet = IP(dst="8.8.8.8") / UDP(dport=53) / \
                            DNS(rd=1, qd=DNSQR(qname=domain))
                    
                    send(packet, verbose=0)
                    time.sleep(1)
                    
                except Exception as e:
                    continue
        
        self.running = True
        thread = threading.Thread(target=send_dns_queries)
        thread.daemon = True
        thread.start()
        
        return thread

    def simulate_http_flood(self, target_port=80, duration=20):
        """Simulate HTTP flood attack"""
        print(f"🌊 Starting HTTP flood simulation on {self.target_ip}:{target_port}")
        
        def send_http_requests():
            end_time = time.time() + duration
            request_count = 0
            
            while time.time() < end_time and self.running:
                try:
                    # Create HTTP GET request packets
                    user_agents = [
                        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
                        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36",
                        "AttackBot/1.0",
                        "FloodTool/2.1"
                    ]
                    
                    paths = ["/", "/index.html", "/admin", "/login", "/api/data"]
                    
                    http_request = f"GET {random.choice(paths)} HTTP/1.1\r\n" + \
                                 f"Host: {self.target_ip}\r\n" + \
                                 f"User-Agent: {random.choice(user_agents)}\r\n" + \
                                 "Connection: keep-alive\r\n\r\n"
                    
                    packet = IP(dst=self.target_ip) / TCP(dport=target_port, flags="PA") / \
                            Raw(load=http_request)
                    
                    send(packet, verbose=0)
                    request_count += 1
                    
                    time.sleep(0.1)
                    
                except Exception as e:
                    continue
            
            print(f"✅ HTTP flood completed - {request_count} requests sent")
        
        self.running = True
        thread = threading.Thread(target=send_http_requests)
        thread.daemon = True
        thread.start()
        
        return thread

    def simulate_brute_force_ssh(self, target_port=22, duration=15):
        """Simulate SSH brute force attack"""
        print(f"🔓 Starting SSH brute force simulation on {self.target_ip}:{target_port}")
        
        usernames = ["admin", "root", "user", "test", "guest", "administrator"]
        passwords = ["password", "123456", "admin", "root", "test", "password123"]
        
        def attempt_connections():
            end_time = time.time() + duration
            attempts = 0
            
            while time.time() < end_time and self.running:
                try:
                    username = random.choice(usernames)
                    password = random.choice(passwords)
                    
                    # Simulate SSH connection attempt
                    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    sock.settimeout(1)
                    sock.connect((self.target_ip, target_port))
                    
                    # Send SSH banner
                    sock.send(b"SSH-2.0-AttackClient\r\n")
                    sock.close()
                    
                    attempts += 1
                    time.sleep(0.5)  # Delay between attempts
                    
                except Exception:
                    attempts += 1
                    time.sleep(0.5)
                    continue
            
            print(f"✅ SSH brute force completed - {attempts} attempts")
        
        self.running = True
        thread = threading.Thread(target=attempt_connections)
        thread.daemon = True
        thread.start()
        
        return thread

    def simulate_phishing_traffic(self, duration=10):
        """Generate HTTP traffic to suspicious/phishing-like URLs"""
        print("🎣 Starting phishing traffic simulation")
        
        suspicious_urls = [
            "http://secure-bank-login.evil.com/login",
            "http://paypal-verification.malicious.net/verify",
            "http://microsoft-security-alert.bad.org/update",
            "http://amazon-suspended-account.fake.biz/restore",
            "http://urgent-tax-refund.scam.info/claim"
        ]
        
        def generate_phishing_requests():
            end_time = time.time() + duration
            
            while time.time() < end_time and self.running:
                try:
                    url = random.choice(suspicious_urls)
                    # Parse URL to create HTTP packet
                    from urllib.parse import urlparse
                    parsed = urlparse(url)
                    
                    http_request = f"GET {parsed.path} HTTP/1.1\r\n" + \
                                 f"Host: {parsed.netloc}\r\n" + \
                                 "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64)\r\n" + \
                                 "Accept: text/html,application/xhtml+xml\r\n" + \
                                 "Connection: close\r\n\r\n"
                    
                    # Create packet targeting local host for testing
                    packet = IP(dst=self.target_ip) / TCP(dport=80, flags="PA") / \
                            Raw(load=http_request)
                    
                    send(packet, verbose=0)
                    time.sleep(2)
                    
                except Exception as e:
                    continue
        
        self.running = True
        thread = threading.Thread(target=generate_phishing_requests)
        thread.daemon = True
        thread.start()
        
        return thread

    def stop_all_attacks(self):
        """Stop all running attack simulations"""
        self.running = False
        print("🛑 Stopping all attack simulations")

class TestSuite:
    def __init__(self):
        self.simulator = NetworkAttackSimulator()
        
    def run_comprehensive_test(self):
        """Run a comprehensive test of various attack types"""
        print("🧪 Starting Comprehensive Security Test Suite")
        print("=" * 60)
        
        tests = [
            ("Port Scan", self.test_port_scan),
            ("SYN Flood DoS", self.test_syn_flood),
            ("HTTP Flood", self.test_http_flood),
            ("SSH Brute Force", self.test_ssh_brute_force),
            ("Suspicious DNS", self.test_suspicious_dns),
            ("Phishing Traffic", self.test_phishing_traffic)
        ]
        
        for test_name, test_func in tests:
            print(f"\n🔍 Running {test_name} test...")
            try:
                test_func()
                print(f"✅ {test_name} test completed")
            except Exception as e:
                print(f"❌ {test_name} test failed: {e}")
            
            time.sleep(5)  # Wait between tests
        
        print("\n" + "=" * 60)
        print("🏁 All tests completed!")
        print("Check your security monitor for detected attacks.")

    def test_port_scan(self):
        """Test port scanning detection"""
        self.simulator.simulate_port_scan()

    def test_syn_flood(self):
        """Test SYN flood detection"""
        thread = self.simulator.simulate_syn_flood(duration=20)
        time.sleep(20)
        self.simulator.stop_all_attacks()

    def test_http_flood(self):
        """Test HTTP flood detection"""
        thread = self.simulator.simulate_http_flood(duration=15)
        time.sleep(15)
        self.simulator.stop_all_attacks()

    def test_ssh_brute_force(self):
        """Test SSH brute force detection"""
        thread = self.simulator.simulate_brute_force_ssh(duration=10)
        time.sleep(10)
        self.simulator.stop_all_attacks()

    def test_suspicious_dns(self):
        """Test suspicious DNS query detection"""
        thread = self.simulator.simulate_suspicious_dns_queries(duration=15)
        time.sleep(15)
        self.simulator.stop_all_attacks()

    def test_phishing_traffic(self):
        """Test phishing URL detection"""
        thread = self.simulator.simulate_phishing_traffic(duration=10)
        time.sleep(10)
        self.simulator.stop_all_attacks()

    def test_individual_attack(self, attack_type):
        """Test a specific attack type"""
        attack_map = {
            "portscan": self.test_port_scan,
            "synflood": self.test_syn_flood,
            "httpflood": self.test_http_flood,
            "sshbrute": self.test_ssh_brute_force,
            "suspiciousdns": self.test_suspicious_dns,
            "phishing": self.test_phishing_traffic
        }
        
        if attack_type.lower() in attack_map:
            print(f"🎯 Running {attack_type} test...")
            attack_map[attack_type.lower()]()
        else:
            print(f"❌ Unknown attack type: {attack_type}")
            print(f"Available types: {', '.join(attack_map.keys())}")

def main():
    """Main function to run tests"""
    print("🛠️ Network Security Model Testing Suite")
    print("=" * 50)
    print("⚠️  WARNING: Only run this on your own network or test environment!")
    print("⚠️  These tests generate simulated attack traffic.")
    print("=" * 50)
    
    # Verify user wants to proceed
    response = input("\nProceed with testing? (yes/no): ").lower().strip()
    if response not in ['yes', 'y']:
        print("❌ Testing cancelled.")
        return
    
    # Check if running as root/admin (required for packet injection)
    if os.geteuid() != 0:
        print("⚠️  Warning: Some tests may require root/administrator privileges")
        print("   For full functionality, consider running with sudo/admin rights")
    
    test_suite = TestSuite()
    
    print("\nSelect test mode:")
    print("1. Run all tests (comprehensive)")
    print("2. Run specific test")
    print("3. Interactive mode")
    
    choice = input("\nEnter choice (1-3): ").strip()
    
    if choice == "1":
        test_suite.run_comprehensive_test()
    elif choice == "2":
        print("\nAvailable tests:")
        tests = ["portscan", "synflood", "httpflood", "sshbrute", "suspiciousdns", "phishing"]
        for i, test in enumerate(tests, 1):
            print(f"{i}. {test}")
        
        test_choice = input("\nEnter test name: ").strip().lower()
        test_suite.test_individual_attack(test_choice)
    elif choice == "3":
        print("\n🔄 Interactive mode - Enter commands:")
        print("Commands: portscan, synflood, httpflood, sshbrute, suspiciousdns, phishing, quit")
        
        while True:
            cmd = input("\n> ").strip().lower()
            if cmd == "quit":
                break
            elif cmd == "help":
                print("Available commands: portscan, synflood, httpflood, sshbrute, suspiciousdns, phishing, quit")
            else:
                test_suite.test_individual_attack(cmd)
    else:
        print("❌ Invalid choice")

if __name__ == "__main__":
    main()