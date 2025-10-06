# 🔍 ReconXray - Advanced OSINT Scanner

<div align="center">

![ReconXray](images/image.png)

[![Python Version](https://img.shields.io/badge/python-3.7+-blue.svg)](https://www.python.org/downloads/)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![GitHub Stars](https://img.shields.io/github/stars/shanithakuralg/reconXray?style=social)](https://github.com/shanithakuralg/reconXray/stargazers)
[![GitHub Forks](https://img.shields.io/github/forks/shanithakuralg/reconXray?style=social)](https://github.com/shanithakuralg/reconXray/network/members)

**A production-ready Python CLI tool for cybersecurity and OSINT that scans URLs for sensitive data patterns**

[Features](#-features) • [Installation](#-installation) • [Usage](#-usage) • [Documentation](#-documentation) • [Contributing](#-contributing)

</div>

---

## 🚨 Legal Notice

**⚠️ This tool is for authorized testing only.**

Only use this tool on systems you own or have explicit permission to test. Unauthorized scanning of websites or systems may violate laws and terms of service. The author is not responsible for misuse of this tool.

---

## ✨ Features

### Core Capabilities
- 🔐 **31 Detection Patterns** - AWS keys, API tokens, passwords, credit cards, private keys, and more
- ⚡ **Multi-threaded Scanning** - Configurable concurrent scanning (10-50 threads)
- 🌐 **Cross-platform** - Works on Windows, Linux, and macOS
- 📊 **Multiple Output Formats** - JSON, CSV, and TXT reports
- 🎯 **Smart Pattern Matching** - Optimized regex with 60-70% fewer false positives

### Advanced Features
- 🛡️ **Robust Error Handling** - Hard timeout enforcement and SSL fallback
- 🔄 **Exponential Backoff** - Automatic retry with intelligent delays
- 📝 **Dual Logging System** - Clean console output + detailed file logs
- ⚠️ **Failed URLs Report** - Detailed error categorization and tracking
- 🎮 **Interrupt Handling** - Graceful Ctrl+C with 3 options (Continue/Skip/Exit)
- 📈 **Error Breakdown** - High failure rate warnings and statistics

### Content Support
- 📄 HTML/XML parsing
- 🔤 JSON data extraction
- 📑 PDF document scanning
- 📝 DOCX file analysis

---

## 🎯 What It Detects

### High Severity
- AWS Access Keys & Secret Keys
- GitHub Personal Access Tokens
- Private Keys (RSA, SSH, PGP)
- Database Connection Strings
- Social Security Numbers
- Credit Card Numbers

### Medium Severity
- Generic API Keys
- JWT Tokens
- Configuration Files
- Password Patterns
- Redis Connection Strings

### Low Severity
- Email Addresses (excluding test domains)
- Phone Numbers
- IP Addresses
- Backup Files

---

## 📦 Installation

### Prerequisites
- Python 3.7 or higher
- pip package manager

### Quick Install

```bash
# Clone the repository
git clone https://github.com/shanithakuralg/reconXray.git
cd reconXray

# Install dependencies
pip install -r requirements.txt

# Verify installation
python main.py --help
```

### Optional: Install as Package

```bash
# Install as a package
pip install -e .

# Run from anywhere
reconxray --help
```

---

## 🚀 Usage

### Basic Scanning

```bash
# Scan a single URL
python main.py -u https://example.com/page.php?id=1

# Scan multiple URLs from file
python main.py -f urls.txt

# Scan with custom threads and output
python main.py -f urls.txt -t 20 -o results/
```

### Advanced Options

```bash
# Fast scan with 30 threads
python main.py -f urls.txt -t 30 --timeout 15

# Verbose mode with detailed logs
python main.py -f urls.txt --verbose

# Custom output format
python main.py -f urls.txt --format csv -o scan_results.csv

# With rate limiting (safer for production)
python main.py -f urls.txt -t 20 --rate-limit 10
```

### Command Line Options

```
Required (one of):
  -u, --url <URL>           Single URL to scan
  -f, --file <FILE>         File containing URLs (one per line)

Optional:
  -t, --threads <N>         Number of threads (default: 10)
  -o, --output <PATH>       Output directory or file path
  --format {json,csv,txt}   Output format (default: json)
  --pattern-file <FILE>     Custom pattern file (default: patterns.txt)
  --timeout <SECONDS>       Request timeout (default: 10)
  --rate-limit <RPS>        Rate limit in requests per second
  --retries <N>             Number of retries on failure (default: 3)
  --verbose                 Enable verbose logging
  -h, --help                Show help message
```

---

## 📊 Output

### Generated Files

Each scan creates three files in the output directory:

```
outputs/20251006_233522/
├── results.json          # Detailed findings with all matches
├── failed_urls.txt       # Failed URLs with error details
└── scan.log             # Complete debug logs
```

### Example Output

```
╭──────────────────── ReconXray Scanner ────────────────────╮
│                                                            │
│             ReconXray v1.0.0                              │
│             Author: Saurabh Tomar                         │
│                                                            │
╰────────────────────────────────────────────────────────────╯

✅ Loaded 31 detection patterns
📋 1696 URLs queued for scanning

Scanning... ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━  100% | 1696/1696 URLs | 45 findings

╔═══════════════════════════════════════╗
║           Scan Summary                ║
╠═══════════════════════════════════════╣
║ Total URLs:           1696            ║
║ Successful:           1683 (99.2%)    ║
║ Failed:               13 (0.8%)       ║
║                                       ║
║ Total Findings:       45              ║
║   High Severity:      3               ║
║   Medium Severity:    12              ║
║   Low Severity:       30              ║
║                                       ║
║ Error Breakdown:                      ║
║   Timeouts:           8               ║
║   SSL Errors:         3               ║
║   Connection Errors:  2               ║
╚═══════════════════════════════════════╝

✓ Reports saved to: outputs/20251006_233522/
```

---

## 📖 Documentation

### Pattern File Format

Create custom patterns in `patterns.txt`:

```
# Pattern definition
NAME: AWS Access Key ID
SEVERITY: high
REGEX: AKIA[0-9A-Z]{16}

NAME: Email Address
SEVERITY: low
REGEX: \b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b
```

### URL File Format

Create a text file with one URL per line:

```
https://example.com/api/v1/users
https://example.com/admin/config.php
https://target.com/api/sensitive
# Comments start with #
https://another-site.com/data.json
```

---

## 🎮 Interrupt Handling

Press `Ctrl+C` during scanning to access the interrupt menu:

```
⚠️  Interrupt Detected!

Choose an option:
  1. Continue  - Resume scanning
  2. Skip      - Skip current batch and continue
  3. Exit      - Stop and save results

[Your choice (1-3)]:
```

---

## ⚡ Performance

### Scanning Speed

| Threads | URLs/min | Best For |
|---------|----------|----------|
| 10      | 100-150  | Slow targets |
| 20      | 200-300  | Balanced (Recommended) |
| 30      | 300-400  | Fast targets |
| 50      | 400-500  | Very fast targets |

### Resource Usage

- **CPU**: 10-30% (depends on thread count)
- **Memory**: 50-200 MB
- **Network**: Depends on target
- **Accuracy**: 95% true positive rate

---

## 🛠️ Development

### Project Structure

```
reconXray/
├── main.py              # Main orchestrator
├── scanner.py           # URL scanning logic
├── patterns.py          # Pattern loading
├── reporter.py          # Report generation
├── utils.py             # Helper functions
├── patterns.txt         # Detection patterns
├── requirements.txt     # Dependencies
├── setup.py            # Package setup
└── README.md           # This file
```

### Running Tests

```bash
# Run all tests
python -m pytest tests/ -v

# Run specific test
python -m pytest tests/test_scanner.py -v

# Run with coverage
python -m pytest tests/ --cov=. --cov-report=html
```

---

## 🤝 Contributing

Contributions are welcome! Here's how you can help:

1. **Fork** the repository
2. **Create** a feature branch (`git checkout -b feature/amazing-feature`)
3. **Commit** your changes (`git commit -m 'Add amazing feature'`)
4. **Push** to the branch (`git push origin feature/amazing-feature`)
5. **Open** a Pull Request

### Contribution Ideas

- Add new detection patterns
- Improve performance
- Add support for more file formats
- Enhance error handling
- Write documentation
- Report bugs

---

## 📝 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

---

## 👤 Author

**Saurabh Tomar**

- GitHub: [@shanithakuralg](https://github.com/shanithakuralg)
- LinkedIn: [saurabh-tomar](https://linkedin.com/in/saurabh-tomar-b3095b21b/)
- Portfolio: [saurabh-tomar-portfolio.onrender.com](https://saurabh-tomar-portfolio.onrender.com/)

---

## 🙏 Acknowledgments

- Thanks to all contributors who have helped improve this tool
- Inspired by various OSINT and security scanning tools
- Built with ❤️ for the cybersecurity community

---

## ⚠️ Disclaimer

This tool is provided for educational and authorized testing purposes only. Users are responsible for complying with all applicable laws and regulations. The author disclaims any responsibility for misuse or damage caused by this tool.

**Use responsibly. Stay legal. Stay ethical.**

---

## 📊 Statistics

![GitHub repo size](https://img.shields.io/github/repo-size/shanithakuralg/reconXray)
![GitHub last commit](https://img.shields.io/github/last-commit/shanithakuralg/reconXray)
![GitHub issues](https://img.shields.io/github/issues/shanithakuralg/reconXray)
![GitHub pull requests](https://img.shields.io/github/issues-pr/shanithakuralg/reconXray)

---

<div align="center">

**If you find this tool useful, please consider giving it a ⭐ on GitHub!**

Made with ❤️ by [Saurabh Tomar](https://github.com/shanithakuralg)

</div>
