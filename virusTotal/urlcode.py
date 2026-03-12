import requests

def check_virustotal(domain_or_ip, api_key):
    """
    Checks the reputation of a domain or IP using the VirusTotal API.
    
    Parameters:
    - domain_or_ip: str - the domain name or IP address to check
    - api_key: str - your VirusTotal API key
    """
    
    # Determine URL based on whether it's a domain or IP
    if domain_or_ip.replace('.', '').isdigit():
        url = f"https://www.virustotal.com/api/v3/ip_addresses/{domain_or_ip}"
    else:
        url = f"https://www.virustotal.com/api/v3/domains/{domain_or_ip}"

    headers = {
        "x-apikey": api_key
    }

    print(f"\n🔍 Querying VirusTotal for: {domain_or_ip}")
    print(f"➡ URL: {url}")

    try:
        response = requests.get(url, headers=headers)
        print(f"➡ Response Status Code: {response.status_code}")
    except requests.exceptions.RequestException as e:
        print(f"❌ Request failed: {e}")
        return

    if response.status_code == 200:
        data = response.json()
        
        # Extract and display the last analysis stats
        last_analysis = data['data']['attributes']['last_analysis_stats']
        total = sum(last_analysis.values())

        print("\n✅ Analysis Summary:")
        print(f"  🟢 Harmless   : {last_analysis.get('harmless', 0)}")
        print(f"  🟡 Suspicious : {last_analysis.get('suspicious', 0)}")
        print(f"  🔴 Malicious  : {last_analysis.get('malicious', 0)}")
        print(f"  ⚪ Undetected : {last_analysis.get('undetected', 0)}")
        print(f"  📊 Total Engines Checked: {total}\n")

    elif response.status_code == 401:
        print("❌ Unauthorized: API key is missing or incorrect.")
    elif response.status_code == 404:
        print("❌ Not Found: No information available for this domain/IP.")
    else:
        print(f"❌ Unexpected error. Status code: {response.status_code}")
        print("➡ Response content:", response.text)


# ===============================
# ✅ USER SECTION: Set up below
# ===============================

# 🔐 Replace this with your real API key from VirusTotal
API_KEY = "deead0ff7baa51f93e527310e32ae747aee4a3000dfc4437050fdf7c10ac971d"
user_input = input("Enter a domain or IP address to check: ").strip()
check_virustotal(user_input, API_KEY)

# ✅ Example queries (you can change these)
#check_virustotal("example.com", API_KEY)
check_virustotal("8.8.8.8", API_KEY)
