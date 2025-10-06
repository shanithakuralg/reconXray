"""
URL Scanner module - Handles individual URL scanning and response processing
Supports: HTML, JSON, PDF, DOCX, and other text formats
"""

import requests
import time
import logging
from datetime import datetime
from typing import Dict, List, Any
from urllib.parse import urljoin, urlparse
import re
import io
import threading

# PDF and Document parsing imports
try:
    from PyPDF2 import PdfReader
    PDF_SUPPORT = True
except ImportError:
    PDF_SUPPORT = False
    logging.warning("PyPDF2 not installed. PDF parsing disabled.")

try:
    import docx
    DOCX_SUPPORT = True
except ImportError:
    DOCX_SUPPORT = False
    logging.warning("python-docx not installed. DOCX parsing disabled.")

class URLScanner:
    """Handles scanning of individual URLs"""

    def __init__(self, args):
        self.args = args
        self.timeout = args.timeout
        self.hard_timeout = args.timeout * 2  # Hard limit is 2x configured timeout
        self.max_retries = args.retries
        
        # Create session with larger connection pool
        # Pool size should be at least equal to thread count
        pool_size = max(args.threads, 50)  # Minimum 50, or thread count if higher
        
        adapter = requests.adapters.HTTPAdapter(
            pool_connections=pool_size,
            pool_maxsize=pool_size,
            max_retries=0  # We handle retries manually
        )
        
        self.session = requests.Session()
        self.session.mount('http://', adapter)
        self.session.mount('https://', adapter)
        self.session.headers.update({
            'User-Agent': 'CyberSec-OSINT-Scanner/1.0 (+https://github.com/saurabhtomar)'
        })

    def scan_url(self, url: str, patterns: List[Dict]) -> Dict[str, Any]:
        """Scan a single URL and return results with hard timeout enforcement"""
        start_time = time.time()
        
        # Use hard timeout wrapper
        try:
            result = self._scan_with_hard_timeout(url, patterns, start_time)
        except Exception as e:
            # Fallback if hard timeout mechanism fails
            logging.error(f"Hard timeout mechanism failed for {url}: {e}")
            result = self._create_timeout_result(url, start_time)
        
        return result

    def _scan_with_hard_timeout(self, url: str, patterns: List[Dict], start_time: float) -> Dict[str, Any]:
        """Enforce hard timeout using threading"""
        result_container = {'result': None, 'completed': False}
        
        def scan_worker():
            try:
                result_container['result'] = self._do_scan(url, patterns, start_time)
                result_container['completed'] = True
            except Exception as e:
                logging.error(f"Error in scan worker for {url}: {e}")
                result_container['result'] = self._create_error_result(url, start_time, str(e))
                result_container['completed'] = True
        
        thread = threading.Thread(target=scan_worker, daemon=True)
        thread.start()
        thread.join(timeout=self.hard_timeout)
        
        if not result_container['completed'] or thread.is_alive():
            # Thread still running, hard timeout exceeded
            logging.warning(f"Hard timeout ({self.hard_timeout}s) exceeded for {url}")
            return self._create_timeout_result(url, start_time, hard_timeout=True)
        
        return result_container['result']

    def _do_scan(self, url: str, patterns: List[Dict], start_time: float) -> Dict[str, Any]:
        """Perform the actual scan operation"""
        result = {
            'url': url,
            'timestamp': datetime.now().isoformat(),
            'status': 'unknown',
            'response_time': 0,
            'status_code': None,
            'content_type': None,
            'content_length': None,
            'findings': [],
            'error': None,
            'error_type': None,
            'retry_count': 0
        }

        try:
            # Rate limiting
            if self.args.rate_limit > 0:
                time.sleep(1 / self.args.rate_limit)

            # Make request with retries
            response, retry_count = self._make_request_with_retries(url)
            result['retry_count'] = retry_count

            result['response_time'] = round(time.time() - start_time, 2)
            result['status_code'] = response.status_code
            result['content_type'] = response.headers.get('Content-Type', '').lower()
            result['content_length'] = len(response.content)

            if response.status_code == 200:
                result['status'] = 'success'

                # Extract text based on content type
                extracted_text = self._extract_text_from_response(response, result['content_type'])

                if extracted_text:
                    # Scan for sensitive data
                    findings = self._scan_content(extracted_text, patterns, url)
                    result['findings'] = findings
                else:
                    logging.debug(f"No text extracted from {url}")

            else:
                result['status'] = 'error'
                result['error'] = f"HTTP {response.status_code}"
                result['error_type'] = 'http_error'

        except requests.exceptions.Timeout:
            result['status'] = 'timeout'
            result['error'] = 'Request timeout'
            result['error_type'] = 'timeout'
            result['response_time'] = round(time.time() - start_time, 2)

        except requests.exceptions.ConnectionError as e:
            result['status'] = 'connection_error'
            result['error'] = f'Connection error: {str(e)[:100]}'
            result['error_type'] = 'connection_error'
            result['response_time'] = round(time.time() - start_time, 2)

        except requests.exceptions.SSLError as e:
            result['status'] = 'ssl_error'
            result['error'] = f'SSL error: {str(e)[:100]}'
            result['error_type'] = 'ssl_error'
            result['response_time'] = round(time.time() - start_time, 2)

        except Exception as e:
            result['status'] = 'error'
            result['error'] = f'Unexpected error: {str(e)[:100]}'
            result['error_type'] = 'other'
            result['response_time'] = round(time.time() - start_time, 2)
            logging.error(f"Error scanning {url}: {e}")

        return result

    def _create_timeout_result(self, url: str, start_time: float, hard_timeout: bool = False) -> Dict[str, Any]:
        """Create a result object for timeout scenarios"""
        timeout_msg = 'Hard timeout exceeded' if hard_timeout else 'Request timeout'
        return {
            'url': url,
            'timestamp': datetime.now().isoformat(),
            'status': 'timeout',
            'response_time': round(time.time() - start_time, 2),
            'status_code': None,
            'content_type': None,
            'content_length': None,
            'findings': [],
            'error': timeout_msg,
            'error_type': 'timeout',
            'retry_count': self.max_retries if not hard_timeout else 0
        }

    def _create_error_result(self, url: str, start_time: float, error_msg: str) -> Dict[str, Any]:
        """Create a result object for error scenarios"""
        return {
            'url': url,
            'timestamp': datetime.now().isoformat(),
            'status': 'error',
            'response_time': round(time.time() - start_time, 2),
            'status_code': None,
            'content_type': None,
            'content_length': None,
            'findings': [],
            'error': error_msg[:100],
            'error_type': 'other',
            'retry_count': 0
        }

    def _extract_text_from_response(self, response, content_type: str) -> str:
        """Extract text from different file types"""

        # Check for PDF
        if 'application/pdf' in content_type or response.url.lower().endswith('.pdf'):
            return self._extract_text_from_pdf(response.content)

        # Check for DOCX
        elif 'application/vnd.openxmlformats-officedocument.wordprocessingml.document' in content_type or response.url.lower().endswith('.docx'):
            return self._extract_text_from_docx(response.content)

        # Check for DOC (old format - limited support)
        elif 'application/msword' in content_type or response.url.lower().endswith('.doc'):
            logging.warning("Old DOC format detected. Limited text extraction available.")
            return response.text  # Try as plain text

        # Default: treat as text/html/json
        else:
            try:
                return response.text
            except Exception as e:
                logging.error(f"Error decoding text: {e}")
                return ""

    def _extract_text_from_pdf(self, pdf_content: bytes) -> str:
        """Extract text from PDF content"""
        if not PDF_SUPPORT:
            logging.warning("PDF parsing not available. Install PyPDF2: pip install PyPDF2")
            return ""

        try:
            pdf_file = io.BytesIO(pdf_content)
            pdf_reader = PdfReader(pdf_file)

            text = ""
            for page_num, page in enumerate(pdf_reader.pages):
                try:
                    page_text = page.extract_text()
                    if page_text:
                        text += page_text + "\n"
                except Exception as e:
                    logging.error(f"Error extracting text from PDF page {page_num}: {e}")

            return text

        except Exception as e:
            logging.error(f"Error parsing PDF: {e}")
            return ""

    def _extract_text_from_docx(self, docx_content: bytes) -> str:
        """Extract text from DOCX content"""
        if not DOCX_SUPPORT:
            logging.warning("DOCX parsing not available. Install python-docx: pip install python-docx")
            return ""

        try:
            docx_file = io.BytesIO(docx_content)
            doc = docx.Document(docx_file)

            text = ""
            for paragraph in doc.paragraphs:
                text += paragraph.text + "\n"

            # Also extract text from tables
            for table in doc.tables:
                for row in table.rows:
                    for cell in row.cells:
                        text += cell.text + " "
                    text += "\n"

            return text

        except Exception as e:
            logging.error(f"Error parsing DOCX: {e}")
            return ""

    def _make_request_with_retries(self, url: str) -> tuple[requests.Response, int]:
        """Make HTTP request with enhanced retry logic, SSL fallback, and exponential backoff
        
        Returns:
            tuple: (response, retry_count)
        """
        ssl_verify = True
        retry_count = 0
        
        for attempt in range(self.max_retries + 1):
            try:
                response = self.session.get(
                    url,
                    timeout=self.timeout,
                    verify=ssl_verify,
                    allow_redirects=True
                )
                return response, retry_count

            except requests.exceptions.SSLError as e:
                retry_count += 1
                if ssl_verify:
                    # First SSL error: retry without SSL verification
                    logging.warning(f"SSL error for {url}, retrying without verification")
                    ssl_verify = False
                    # Don't count this as a regular retry attempt, try immediately
                    continue
                else:
                    # SSL error even without verification
                    if attempt == self.max_retries:
                        raise
                    wait_time = 2 ** attempt
                    logging.debug(f"SSL error on {url}, retry {attempt + 1}/{self.max_retries} in {wait_time}s")
                    time.sleep(wait_time)

            except requests.exceptions.Timeout as e:
                retry_count += 1
                if attempt == self.max_retries:
                    raise
                wait_time = 2 ** attempt  # Exponential backoff: 1s, 2s, 4s, 8s...
                logging.debug(f"Timeout on {url}, retry {attempt + 1}/{self.max_retries} in {wait_time}s")
                time.sleep(wait_time)

            except requests.exceptions.ConnectionError as e:
                retry_count += 1
                if attempt == self.max_retries:
                    raise
                wait_time = 2 ** attempt  # Exponential backoff
                logging.debug(f"Connection error on {url}, retry {attempt + 1}/{self.max_retries} in {wait_time}s")
                time.sleep(wait_time)

        # Should not reach here, but return last response if somehow we do
        return response, retry_count

    def _scan_content(self, content: str, patterns: List[Dict], url: str) -> List[Dict]:
        """Scan content for sensitive data patterns"""
        findings = []

        for pattern_config in patterns:
            pattern = pattern_config['regex']
            severity = pattern_config.get('severity', 'medium')
            description = pattern_config.get('description', 'Sensitive data detected')

            matches = pattern.finditer(content)

            for match in matches:
                # Get context around the match (50 chars before and after)
                start = max(0, match.start() - 50)
                end = min(len(content), match.end() + 50)
                context = content[start:end]

                finding = {
                    'pattern': description,
                    'severity': severity,
                    'match': match.group(),
                    'context': context.replace('\n', ' ').replace('\t', ' '),
                    'position': {
                        'start': match.start(),
                        'end': match.end(),
                        'line': content[:match.start()].count('\n') + 1
                    },
                    'url': url
                }

                findings.append(finding)

        return findings
