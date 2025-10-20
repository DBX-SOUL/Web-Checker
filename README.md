# Web Vulnerability Scanner

**A simple, educational web vulnerability scanner** that crawls a target site, discovers forms, and performs basic tests for reflected **XSS** and error-based **SQL Injection**. Intended for learning and authorized testing only.

## Overview

This project demonstrates core concepts of automated web application scanning: session handling, crawling same-origin links, form discovery, per-form CSRF token handling (simple cases), and basic form-based payload testing. It is **not** a production-grade scanner.

## Features

* Recursive same-origin crawling
* Form detection and input extraction (including textareas)
* Basic CSRF token capture for forms named `user_token`
* Simple tests for:

  * Reflected Cross‑Site Scripting (XSS)
  * Error‑based SQL Injection
* Optional login handling to scan authenticated areas

## Requirements (high level)

* Python 3.8+ environment
* HTTP client and HTML parsing libraries installed (typical for Python projects)

## Usage (conceptual)

* Provide a target base URL.
* Optionally supply login credentials to scan authenticated pages.
* The scanner will crawl the site, submit test payloads to discovered forms, and report any basic vulnerabilities it detects.

## Output

The scanner prints progress and a summary of discovered vulnerabilities including type and vulnerable URL. Results are intended for manual verification — automatic checks can produce false positives.

## Limitations

* Educational tool only; not comprehensive.
* Does not execute JavaScript — will miss JS-driven navigation and dynamic forms.
* Minimal CSRF handling; expects specific token naming and placement.
* Detects only reflected XSS and simple error-based SQLi (no blind SQLi, stored XSS, or advanced vectors).
* No rate-limiting or advanced evasion; aggressive use may trigger security defenses.

## Responsible Use & Ethics

Only use this tool against systems you own or where you have explicit, written permission to test. Unauthorized scanning and exploitation is illegal and unethical. Always obtain permission and follow applicable laws and responsible disclosure practices.

## Suggestions for Improvement

* Support configurable payload lists and token names.
* Respect `robots.txt` and add request throttling.
* Add JSON/CSV output for automated analysis.
* Integrate browser automation for sites requiring JavaScript (e.g., Selenium or Playwright).
* Add tests and CI for reliability.

## Contributing

Contributions are welcome. Please open issues for bugs or feature requests and submit pull requests with clear descriptions and tests where appropriate.

## License

This repository is provided for educational purposes. Include your preferred license (e.g., MIT) in the repository if you intend to make it open source.

