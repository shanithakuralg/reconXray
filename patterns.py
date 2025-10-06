"""
Pattern Loader module - Handles loading and managing detection patterns
"""

import re
import logging
from typing import List, Dict, Optional
from pathlib import Path

class PatternLoader:
    """Loads and manages regex patterns for sensitive data detection"""

    def __init__(self, pattern_file: str):
        self.pattern_file = pattern_file

    def load_patterns(self) -> List[Dict]:
        """Load patterns from file"""
        patterns = []

        # Try to load from file first
        if Path(self.pattern_file).exists():
            try:
                patterns = self._load_patterns_from_file()
                logging.info(f"Loaded {len(patterns)} patterns from {self.pattern_file}")
            except Exception as e:
                logging.error(f"Error loading patterns from file: {e}")
                patterns = []

        # If no patterns loaded, use defaults
        if not patterns:
            patterns = self._get_default_patterns()
            logging.info(f"Using {len(patterns)} default patterns")

        return patterns

    def _load_patterns_from_file(self) -> List[Dict]:
        """Load patterns from text file"""
        patterns = []

        with open(self.pattern_file, 'r', encoding='utf-8') as f:
            current_pattern = {}

            for line_num, line in enumerate(f, 1):
                line = line.strip()

                # Skip empty lines and comments
                if not line or line.startswith('#'):
                    continue

                # Parse pattern definitions
                if line.startswith('NAME:'):
                    current_pattern = {'description': line[5:].strip()}
                elif line.startswith('SEVERITY:'):
                    current_pattern['severity'] = line[9:].strip().lower()
                elif line.startswith('REGEX:'):
                    regex_pattern = line[6:].strip()
                    try:
                        current_pattern['regex'] = re.compile(regex_pattern, re.IGNORECASE | re.MULTILINE)
                        patterns.append(current_pattern.copy())
                    except re.error as e:
                        logging.error(f"Invalid regex on line {line_num}: {e}")

        return patterns

    def _get_default_patterns(self) -> List[Dict]:
        """Get default detection patterns"""
        patterns = []

        # API Keys and Tokens
        api_patterns = [
            {
                'description': 'AWS Access Key ID',
                'severity': 'high',
                'regex': re.compile(r'AKIA[0-9A-Z]{16}', re.IGNORECASE)
            },
            {
                'description': 'AWS Secret Access Key',
                'severity': 'high',
                'regex': re.compile(r'[A-Za-z0-9/+=]{40}', re.IGNORECASE)
            },
            {
                'description': 'GitHub Token',
                'severity': 'high',
                'regex': re.compile(r'ghp_[a-zA-Z0-9]{36}', re.IGNORECASE)
            },
            {
                'description': 'Generic API Key',
                'severity': 'medium',
                'regex': re.compile(r'(?i)(api[_-]?key|apikey|access[_-]?token)\s*[:=]\s*['"]?([a-z0-9_-]{16,})["']?', re.IGNORECASE)
            }
        ]

        # Personal Information
        personal_patterns = [
            {
                'description': 'Email Address',
                'severity': 'low',
                'regex': re.compile(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b')
            },
            {
                'description': 'US Social Security Number',
                'severity': 'high',
                'regex': re.compile(r'\b(?!000|666)[0-8][0-9]{2}-?(?!00)[0-9]{2}-?(?!0000)[0-9]{4}\b')
            },
            {
                'description': 'Credit Card Number',
                'severity': 'high',
                'regex': re.compile(r'\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|3[0-9]{13}|6(?:011|5[0-9]{2})[0-9]{12})\b')
            },
            {
                'description': 'Phone Number',
                'severity': 'low',
                'regex': re.compile(r'\b(?:\+?1[-.]?)?(?:\(?[0-9]{3}\)?[-.]?[0-9]{3}[-.]?[0-9]{4})\b')
            }
        ]

        # Technical Patterns
        tech_patterns = [
            {
                'description': 'Private Key',
                'severity': 'high',
                'regex': re.compile(r'-----BEGIN\s+(?:RSA\s+)?PRIVATE\s+KEY-----', re.IGNORECASE)
            },
            {
                'description': 'Database Connection String',
                'severity': 'high',
                'regex': re.compile(r'(?i)(mysql|postgresql|mongodb|redis)://[^\s]+', re.IGNORECASE)
            },
            {
                'description': 'JWT Token',
                'severity': 'medium',
                'regex': re.compile(r'eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9._-]*\.[A-Za-z0-9._-]*')
            },
            {
                'description': 'IP Address',
                'severity': 'low',
                'regex': re.compile(r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b')
            }
        ]

        # File Patterns
        file_patterns = [
            {
                'description': 'Sensitive File Extensions',
                'severity': 'medium',
                'regex': re.compile(r'\.(config|conf|cfg|ini|env|key|pem|p12|pfx|jks)\b', re.IGNORECASE)
            },
            {
                'description': 'Backup Files',
                'severity': 'low',
                'regex': re.compile(r'\.(bak|backup|old|tmp|temp)\b', re.IGNORECASE)
            }
        ]

        # Combine all patterns
        patterns.extend(api_patterns)
        patterns.extend(personal_patterns)
        patterns.extend(tech_patterns)
        patterns.extend(file_patterns)

        return patterns
