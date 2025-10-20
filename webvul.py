import requests
from bs4 import BeautifulSoup
import urllib.parse as urlparse
from urllib.parse import urljoin
import argparse
import sys

class VulnerabilityScanner:
    """A simple web vulnerability scanner to detect basic XSS and SQL Injection."""

    def __init__(self, target_url):
        """
        Initializes the scanner.
        Args:
            target_url (str): The base URL of the web application to scan.
        """
        if not target_url.startswith('http'):
            print("[-] Error: URL must start with http:// or https://")
            sys.exit(1)
        
        self.target_url = target_url
        self.session = requests.Session()
        self.crawled_links = set()
        self.vulnerabilities_found = []

    def login(self, username, password):
        """
        Logs into the web application by handling login forms and CSRF tokens.
        Args:
            username (str): The username for authentication.
            password (str): The password for authentication.
        Returns:
            bool: True if login is successful, False otherwise.
        """
        print("[*] Attempting to log in...")
        login_url = urljoin(self.target_url, 'login.php')
        
        try:
            response = self.session.get(login_url)
            parsed_html = BeautifulSoup(response.content, 'html.parser')
            user_token = parsed_html.find('input', {'name': 'user_token'}).get('value')

            login_payload = {
                'username': username,
                'password': password,
                'Login': 'Login',
                'user_token': user_token
            }

            login_response = self.session.post(login_url, data=login_payload)

            if "logout.php" in login_response.text:
                print("[+] Login successful.")
                return True
            else:
                print("[-] Login failed. Check credentials or CSRF token handling.")
                return False

        except requests.exceptions.RequestException as e:
            print(f"[-] Error during login: {e}")
            return False
        except AttributeError:
             print("[-] Login failed. Could not find CSRF token on the login page.")
             return False

    def crawl(self, url=None):
        """
        Recursively crawls a web application to find all unique links.
        Args:
            url (str, optional): The URL to start crawling from. Defaults to the target_url.
        """
        if url is None:
            url = self.target_url

        if url in self.crawled_links:
            return

        print(f"[+] Crawling: {url}")
        self.crawled_links.add(url)

        try:
            response = self.session.get(url, timeout=5)
            parsed_html = BeautifulSoup(response.content, 'html.parser')
            links = parsed_html.find_all('a', href=True)

            for link in links:
                href = link['href']
                full_url = urljoin(self.target_url, href)

                if '#' in full_url:
                    full_url = full_url.split('#')[0]

                if urlparse.urlparse(full_url).netloc == urlparse.urlparse(self.target_url).netloc:
                    self.crawl(full_url)
        except requests.exceptions.RequestException as e:
            print(f"[-] Error during crawling {url}: {e}")

    def scan_forms(self, url):
        """
        Scans all forms on a given URL for XSS and SQL Injection vulnerabilities.
        Args:
            url (str): The URL containing forms to be scanned.
        """
        print(f"[+] Scanning forms on: {url}")
        try:
            response = self.session.get(url, timeout=5)
            parsed_html = BeautifulSoup(response.content, 'html.parser')
            forms = parsed_html.find_all('form')

            for form in forms:
                action = form.get('action')
                post_url = urljoin(url, action)
                method = form.get('method', 'get').lower()

                form_details = {"action": post_url, "method": method, "inputs": []}
                
                # *** NEW: Find the CSRF token for each specific form ***
                token_tag = form.find('input', {'name': 'user_token'})
                if token_tag:
                    form_details['token'] = token_tag.get('value')

                for input_tag in form.find_all(['input', 'textarea']):
                    input_name = input_tag.get('name')
                    input_type = input_tag.get('type', 'text')
                    form_details['inputs'].append({'name': input_name, 'type': input_type})

                self.test_form_for_xss(form_details)
                self.test_form_for_sql_injection(form_details)

        except requests.exceptions.RequestException as e:
            print(f"[-] Error scanning forms on {url}: {e}")


    def test_form_for_xss(self, form_details):
        """Tests a single form for Cross-Site Scripting (XSS)."""
        xss_payload = "<script>alert('xss')</script>"
        data = {}
        
        # *** NEW: Add CSRF token to the payload if it exists ***
        if form_details.get('token'):
            data['user_token'] = form_details['token']

        for input_detail in form_details['inputs']:
            if input_detail['type'] != 'submit' and input_detail['name']:
                # Do not overwrite the token we just added
                if input_detail['name'] != 'user_token':
                    data[input_detail['name']] = xss_payload

        try:
            if form_details['method'] == 'post':
                response = self.session.post(form_details['action'], data=data, timeout=5)
            else:
                response = self.session.get(form_details['action'], params=data, timeout=5)

            if xss_payload in response.text:
                vulnerability = {
                    "type": "XSS",
                    "url": form_details['action'],
                    "details": f"Reflected XSS found in form. Payload: {xss_payload}"
                }
                if vulnerability not in self.vulnerabilities_found:
                    print(f"[!] Vulnerability Found: {vulnerability}")
                    self.vulnerabilities_found.append(vulnerability)
        except requests.exceptions.RequestException:
            pass

    def test_form_for_sql_injection(self, form_details):
        """Tests a single form for error-based SQL Injection."""
        sql_payload = "' OR 1=1--"
        data = {}

        # *** NEW: Add CSRF token to the payload if it exists ***
        if form_details.get('token'):
            data['user_token'] = form_details['token']

        for input_detail in form_details['inputs']:
            if input_detail['type'] != 'submit' and input_detail['name']:
                # Do not overwrite the token we just added
                if input_detail['name'] != 'user_token':
                    data[input_detail['name']] = sql_payload
        
        try:
            if form_details['method'] == 'post':
                response = self.session.post(form_details['action'], data=data, timeout=5)
            else:
                response = self.session.get(form_details['action'], params=data, timeout=5)
            
            sql_errors = [
                "you have an error in your sql syntax;",
                "warning: mysql",
                "unclosed quotation mark after the character string",
                "quoted string not properly terminated"
            ]

            for error in sql_errors:
                if error in response.text.lower():
                    vulnerability = {
                        "type": "SQL Injection",
                        "url": form_details['action'],
                        "details": f"Error-based SQL Injection found. Payload: {sql_payload}"
                    }
                    if vulnerability not in self.vulnerabilities_found:
                        print(f"[!] Vulnerability Found: {vulnerability}")
                        self.vulnerabilities_found.append(vulnerability)
                    break 
        except requests.exceptions.RequestException:
            pass

    def run_scanner(self, username=None, password=None):
        """Starts the crawling and scanning process."""
        print(f"[*] Starting scan on {self.target_url}")
        
        if username and password:
            if not self.login(username, password):
                print("[-] Exiting scan due to login failure.")
                return

        self.crawl()
        
        for link in self.crawled_links:
            self.scan_forms(link)

        print("\n[*] Scan Complete.")
        if self.vulnerabilities_found:
            print("[*] Summary of Vulnerabilities Found:")
            for vuln in self.vulnerabilities_found:
                print(f"  - Type: {vuln['type']}, URL: {vuln['url']}")
        else:
            print("[*] No basic vulnerabilities found.")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Web Application Vulnerability Scanner.")
    parser.add_argument("url", help="The target URL to scan (e.g., http://127.0.0.1/)")
    parser.add_argument("-u", "--username", help="Username for login.")
    parser.add_argument("-p", "--password", help="Password for login.")
    
    args = parser.parse_args()
    
    scanner = VulnerabilityScanner(args.url)
    scanner.run_scanner(args.username, args.password)
