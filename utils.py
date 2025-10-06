"""
Utility functions for the scanner
"""

import logging
from datetime import datetime
from pathlib import Path
from rich.logging import RichHandler

def setup_logging(verbose: bool = False, log_file: str = None):
    """Setup dual logging configuration (console + file)
    
    Args:
        verbose: Enable verbose logging (DEBUG level)
        log_file: Path to log file for detailed logs
    """
    # Remove any existing handlers
    root_logger = logging.getLogger()
    root_logger.handlers.clear()
    
    # Console handler - clean output (INFO level by default, DEBUG if verbose)
    console_handler = RichHandler(rich_tracebacks=True, show_path=False)
    console_level = logging.DEBUG if verbose else logging.INFO
    console_handler.setLevel(console_level)
    console_handler.setFormatter(logging.Formatter("%(message)s"))
    
    handlers = [console_handler]
    
    # File handler - detailed logs (always DEBUG level)
    if log_file:
        file_handler = logging.FileHandler(log_file, mode='w', encoding='utf-8')
        file_handler.setLevel(logging.DEBUG)
        file_handler.setFormatter(
            logging.Formatter(
                '%(asctime)s - %(name)s - %(levelname)s - %(message)s',
                datefmt='%Y-%m-%d %H:%M:%S'
            )
        )
        handlers.append(file_handler)
    
    # Configure root logger
    logging.basicConfig(
        level=logging.DEBUG,  # Set to DEBUG to capture all logs
        handlers=handlers
    )
    
    # Suppress urllib3 connection pool warnings (they go to file only)
    urllib3_logger = logging.getLogger('urllib3.connectionpool')
    if not verbose:
        # In non-verbose mode, only log urllib3 warnings to file
        urllib3_logger.setLevel(logging.ERROR)
    else:
        # In verbose mode, show warnings but at WARNING level
        urllib3_logger.setLevel(logging.WARNING)

def create_output_directory(output_path: str = None) -> Path:
    """Create output directory with timestamp"""
    if output_path:
        output_dir = Path(output_path)
    else:
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        output_dir = Path("outputs") / timestamp

    output_dir.mkdir(parents=True, exist_ok=True)
    return output_dir

def validate_url(url: str) -> bool:
    """Basic URL validation"""
    import re
    url_pattern = re.compile(
        r'^https?://'  # http:// or https://
        r'(?:(?:[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?\.)+'  # domain...
        r'(?:[A-Z]{2,6}\.?|[A-Z0-9-]{2,}\.?)|'  # host...
        r'localhost|'  # localhost...
        r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})'  # ...or ip
        r'(?::\d+)?'  # optional port
        r'(?:/?|[/?]\S+)$', re.IGNORECASE)
    return url_pattern.match(url) is not None
