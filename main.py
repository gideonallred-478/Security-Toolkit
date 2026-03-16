import sys
import os

# Add module folders to path
sys.path.append(os.path.join(os.path.dirname(__file__), "header_scanner"))
sys.path.append(os.path.join(os.path.dirname(__file__), "osint_recon"))

from scanner import scan_site, scan_from_file
from recon import run_recon

GREEN  = "\033[92m"
CYAN   = "\033[96m"
YELLOW = "\033[93m"
RED    = "\033[91m"
RESET  = "\033[0m"

def main():
    while True:
        print("\n" + "=" * 52)
        print(f"   {CYAN}Security Toolkit{RESET}")
        print("=" * 52)
        print(f"\n  {YELLOW}1.{RESET}  Security Header Scanner")
        print(f"  {YELLOW}2.{RESET}  OSINT Recon")
        print(f"  {YELLOW}3.{RESET}  Exit")
        print()

        choice = input("  Choose a module: ")

        if choice == "1":
            print("\n  1. Scan a single site")
            print("  2. Scan from sites.txt")
            sub = input("\n  Choose 1 or 2: ")
            if sub == "1":
                url = input("  Enter a website to scan: ")
                scan_site(url)
            elif sub == "2":
                filepath = os.path.join(os.path.dirname(__file__), "header_scanner", "sites.txt")
                scan_from_file(filepath)
            else:
                print(f"  {RED}Invalid choice{RESET}")

        elif choice == "2":
            domain = input("\n  Enter a domain to investigate: ")
            run_recon(domain)

        elif choice == "3":
            print(f"\n  {GREEN}Goodbye sir.{RESET}\n")
            break

        else:
            print(f"  {RED}Invalid choice{RESET}")

if __name__ == "__main__":
    main()