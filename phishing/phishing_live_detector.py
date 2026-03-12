from scapy.all import sniff
from scapy.layers.http import HTTPRequest
import threading
import joblib
import re
import socket
import whois
import pandas as pd
from urllib.parse import urlparse
import tkinter as tk
import requests
from bs4 import BeautifulSoup
import tldextract

# === FEATURE EXTRACTION ===
def extract_features(url):
    parsed = urlparse(url)
    hostname = parsed.hostname or ""
    ext = tldextract.extract(url)
    domain = f"{ext.domain}.{ext.suffix}"

    def having_IP_Address():
        return 1 if re.match(r"\d+\.\d+\.\d+\.\d+", hostname) else -1

    def URL_Length():
        l = len(url)
        return -1 if l < 54 else (0 if l <= 75 else 1)

    def Shortining_Service():
        return 1 if any(x in url for x in ['bit.ly', 'tinyurl', 'goo.gl', 'ow.ly']) else -1

    def having_At_Symbol():
        return 1 if '@' in url else -1

    def double_slash_redirecting():
        return 1 if url.rfind('//') > 7 else -1

    def Prefix_Suffix():
        return 1 if '-' in ext.domain else -1

    def having_Sub_Domain():
        dots = hostname.count('.')
        return -1 if dots <= 1 else (0 if dots == 2 else 1)

    def SSLfinal_State():
        return 1 if url.startswith("https") else -1

    def Domain_registeration_length():
        try:
            info = whois.whois(domain)
            exp = info.expiration_date
            if isinstance(exp, list): exp = exp[0]
            creation = info.creation_date
            if isinstance(creation, list): creation = creation[0]
            length = (exp - creation).days
            return -1 if length <= 365 else 1
        except:
            return -1

    def Favicon():
        try:
            html = requests.get(url, timeout=3).text
            soup = BeautifulSoup(html, 'html.parser')
            for link in soup.find_all('link', rel='shortcut icon'):
                href = link.get('href')
                if href and domain not in href:
                    return 1
        except:
            pass
        return -1

    def port():
        try:
            socket.create_connection((hostname, 80), timeout=1)
            return -1
        except:
            return 1

    def HTTPS_token():
        return 1 if 'https' in hostname else -1

    def dummy():
        return 0  # Placeholder

    return [
        having_IP_Address(), URL_Length(), Shortining_Service(), having_At_Symbol(),
        double_slash_redirecting(), Prefix_Suffix(), having_Sub_Domain(), SSLfinal_State(),
        Domain_registeration_length(), Favicon(), port(), HTTPS_token(),
        dummy(), dummy(), dummy(), dummy(), dummy(), dummy(),
        dummy(), dummy(), dummy(), dummy(), dummy(), dummy(),
        dummy(), dummy(), dummy(), dummy(), dummy(), dummy()
    ]

# === FEATURE COLUMN NAMES ===
feature_columns = [
    'having_IP_Address', 'URL_Length', 'Shortining_Service', 'having_At_Symbol',
    'double_slash_redirecting', 'Prefix_Suffix', 'having_Sub_Domain', 'SSLfinal_State',
    'Domain_registeration_length', 'Favicon', 'port', 'HTTPS_token',
    'Request_URL', 'URL_of_Anchor', 'Links_in_tags', 'SFH', 'Submitting_to_email',
    'Abnormal_URL', 'Redirect', 'on_mouseover', 'RightClick', 'popUpWidnow',
    'Iframe', 'age_of_domain', 'DNSRecord', 'web_traffic', 'Page_Rank',
    'Google_Index', 'Links_pointing_to_page', 'Statistical_report'
]

# === LOAD MODEL ===
model = joblib.load('phishing/phishing_model.pkl')

def check_url(url):
    try:
        features = extract_features(url)
        df = pd.DataFrame([features], columns=feature_columns)
        prediction = model.predict(df)[0]
        return "Phishing" if prediction == 1 else "Safe"
    except Exception as e:
        return f"Error: {e}"

# === ALERT POPUP ===
def show_phishing_alert(url):
    def block():
        print(f"❌ Blocked: {url}")
        root.destroy()

    def ignore():
        print("⚠️ Ignored")
        root.destroy()

    root = tk.Tk()
    root.title("⚠️ Phishing Alert")
    tk.Label(root, text=f"Phishing detected:\n{url}", fg="red", font=("Arial", 12)).pack(pady=10)
    tk.Button(root, text="Block", command=block, bg="red", fg="white").pack(side="left", padx=20, pady=10)
    tk.Button(root, text="Ignore", command=ignore, bg="gray", fg="white").pack(side="right", padx=20, pady=10)
    root.mainloop()

# === PACKET SNIFFER ===
def process_packet(packet):
    if packet.haslayer(HTTPRequest):
        try:
            host = packet[HTTPRequest].Host.decode()
            path = packet[HTTPRequest].Path.decode()
            url = f"http://{host}{path}"
            print(f"\n🌐 Detected URL: {url}")
            result = check_url(url)
            print(f"🔎 Prediction: {result}")
            if result == "Phishing":
                threading.Thread(target=show_phishing_alert, args=(url,)).start()
        except Exception as e:
            print("⚠️ Packet processing error:", e)

def monitor_network():
    print("🌐 Sniffing HTTP traffic on en0... (sudo may be required)")
    try:
        sniff(filter="tcp port 80", prn=process_packet, store=False, iface="en0")
    except Exception as e:
        print(f"❌ Sniffing failed: {e}")
        print("📌 Try running with sudo or check the network interface.")


# === MAIN ===
if __name__ == "__main__":
    print("=== Phishing URL Detection Sniffer ===")
    monitor_network()
