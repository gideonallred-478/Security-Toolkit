import socket
import ssl
import whois
import dns.resolver
import requests
from datetime import datetime

GREEN  = "\033[92m"
RED    = "\033[91m"
YELLOW = "\033[93m"
CYAN   = "\033[96m"
RESET  = "\033[0m"

def get_ip(domain):
    try:
        ip = socket.gethostbyname(domain)
        return ip
    except socket.gaierror:
        return None

def get_whois(domain):
    try:
        w = whois.whois(domain)
        return {
            "registrar":    w.registrar,
            "created":      str(w.creation_date),
            "expires":      str(w.expiration_date),
            "organization": w.org
        }
    except Exception:
        return None

def get_dns(domain):
    records = {}
    for record_type in ["A", "MX", "NS", "TXT"]:
        try:
            answers = dns.resolver.resolve(domain, record_type)
            records[record_type] = [str(r) for r in answers]
        except Exception:
            records[record_type] = ["Not found"]
    return records

def get_ssl(domain):
    try:
        context = ssl.create_default_context()
        with socket.create_connection((domain, 443), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
                issued_by = cert["issuer"][1][0][1]
                expires   = cert["notAfter"]
                return {
                    "issued_by": issued_by,
                    "expires":   expires,
                    "valid":     True
                }
    except Exception:
        return {
            "issued_by": "Unknown",
            "expires":   "Unknown",
            "valid":     False
        }

def get_ip_info(ip):
    try:
        response = requests.get(f"http://ip-api.com/json/{ip}", timeout=5)
        data = response.json()
        if data.get("status") == "success":
            return {
                "country": data.get("country", "Unknown"),
                "isp":     data.get("isp", "Unknown"),
                "city":    data.get("city", "Unknown")
            }
        return None
    except Exception:
        return None

def run_recon(domain):
    print("\n" + "=" * 52)
    print(f"   {CYAN}OSINT Recon Report — {domain}{RESET}")
    print("=" * 52)

    print(f"\n  {YELLOW}Resolving IP...{RESET}")
    ip = get_ip(domain)
    if ip:
        print(f"  IP Address   —  {GREEN}{ip}{RESET}")
    else:
        print(f"  IP Address   —  {RED}Could not resolve{RESET}")

    if ip:
        print(f"\n  {YELLOW}Getting location and ISP...{RESET}")
        ip_info = get_ip_info(ip)
        if ip_info:
            print(f"  Country      —  {ip_info['country']}")
            print(f"  City         —  {ip_info['city']}")
            print(f"  ISP          —  {ip_info['isp']}")
        else:
            print(f"  {RED}Location data unavailable{RESET}")

    print(f"\n  {YELLOW}Running WHOIS lookup...{RESET}")
    whois_data = get_whois(domain)
    if whois_data:
        print(f"  Registrar    —  {whois_data['registrar']}")
        print(f"  Registered   —  {whois_data['created']}")
        print(f"  Expires      —  {whois_data['expires']}")
        print(f"  Organization —  {whois_data['organization']}")
    else:
        print(f"  {RED}WHOIS data unavailable{RESET}")

    print(f"\n  {YELLOW}Fetching DNS records...{RESET}")
    dns_data = get_dns(domain)
    for record_type, values in dns_data.items():
        for value in values:
            print(f"  {record_type} Record     —  {value}")

    print(f"\n  {YELLOW}Checking SSL certificate...{RESET}")
    ssl_data = get_ssl(domain)
    if ssl_data["valid"]:
        print(f"  Issued By    —  {GREEN}{ssl_data['issued_by']}{RESET}")
        print(f"  Expires      —  {ssl_data['expires']}")
        print(f"  Valid        —  {GREEN}YES{RESET}")
    else:
        print(f"  Valid        —  {RED}NO or unreachable{RESET}")

    print("\n" + "=" * 52)
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    print(f"  Scan complete — {timestamp}")
    print("=" * 52 + "\n")

if __name__ == "__main__":
    print("=" * 52)
    print("   OSINT Recon Tool")
    print("=" * 52)
    domain = input("\n  Enter a domain to investigate: ")
    run_recon(domain)