#!/usr/bin/env python3
"""
CyberSec OSINT Scanner - A production-ready CLI tool for cybersecurity and OSINT use
Author: Saurabh Tomar
"""

import argparse
import asyncio
import concurrent.futures
import json
import os
import re
import signal
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Any
import csv
import logging

# Third-party imports
try:
    import requests
    from rich.console import Console
    from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TimeElapsedColumn
    from rich.table import Table
    from rich.panel import Panel
    from rich import print as rprint
    from rich.text import Text
    from rich.logging import RichHandler
    import urllib3

    # Disable urllib3 warnings
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
except ImportError as e:
    print(f"Missing required dependency: {e}")
    print("Install with: pip install -r requirements.txt")
    sys.exit(1)

# Import our modules
from scanner import URLScanner
from patterns import PatternLoader
from reporter import Reporter
from utils import setup_logging, create_output_directory

class CybersecScanner:
    """Main scanner class that coordinates all operations"""

    def __init__(self, args):
        self.args = args
        self.console = Console()
        self.scanner = URLScanner(args)
        self.pattern_loader = PatternLoader(args.pattern_file)
        self.reporter = Reporter(args.output, args.format)
        self.interrupted = False
        self.skip_current = False
        self.output_dir = None

        # Setup signal handlers
        signal.signal(signal.SIGINT, self._signal_handler)

        # Setup logging (will be reconfigured with log file after output dir is created)
        setup_logging(args.verbose)

    def _signal_handler(self, signum, frame):
        """Handle Ctrl+C interrupt with 3 options"""
        # Prevent multiple interrupts
        if hasattr(self, '_handling_interrupt') and self._handling_interrupt:
            return
        
        self._handling_interrupt = True
        
        # Clear the line and show interrupt message
        print("\n")  # New line for clean display
        self.console.print("[bold yellow]⚠️  Interrupt Detected![/bold yellow]")
        self.console.print("\n[cyan]Choose an option:[/cyan]")
        
        # Show options with better formatting
        self.console.print("  [bold green]1.[/bold green] Continue  - Resume scanning")
        self.console.print("  [bold yellow]2.[/bold yellow] Skip     - Skip current batch and continue")
        self.console.print("  [bold red]3.[/bold red] Exit     - Stop and save results")
        
        # Get user choice with timeout handling
        while True:
            try:
                # Use raw input to avoid Rich interference
                choice = input("\n[Your choice (1-3)]: ").strip()
                
                if choice == "1":
                    self.console.print("\n[green]✓ Continuing scan...[/green]\n")
                    self._handling_interrupt = False
                    return
                elif choice == "2":
                    self.skip_current = True
                    self.console.print("\n[yellow]⏭️  Skipping current batch...[/yellow]\n")
                    self._handling_interrupt = False
                    return
                elif choice == "3":
                    self.interrupted = True
                    self.console.print("\n[red]🛑 Stopping scan and saving results...[/red]\n")
                    self._handling_interrupt = False
                    # Raise KeyboardInterrupt to break out of executor
                    raise KeyboardInterrupt
                else:
                    self.console.print("[red]Invalid choice. Please enter 1, 2, or 3.[/red]")
            except (EOFError, KeyboardInterrupt):
                # Force exit on second Ctrl+C or EOF
                self.interrupted = True
                self.console.print("\n[bold red]🛑 Force exit - saving results...[/bold red]\n")
                self._handling_interrupt = False
                raise KeyboardInterrupt

    def _supports_unicode(self) -> bool:
        """Check if terminal supports Unicode characters"""
        try:
            # Check if we're on Windows CMD (which has poor Unicode support)
            if sys.platform == 'win32':
                # Check if running in Windows Terminal, PowerShell, VSCode, or Kiro (better Unicode support)
                term_program = os.environ.get('TERM_PROGRAM', '').lower()
                if os.environ.get('WT_SESSION') or term_program in ['vscode', 'kiro']:
                    return True
                # Default Windows CMD has poor Unicode support
                return False
            
            # Check terminal encoding
            encoding = sys.stdout.encoding
            if encoding and encoding.lower() in ['utf-8', 'utf8']:
                return True
            
            return False
        except Exception:
            return False

    def _display_unicode_banner(self):
        """Display Unicode banner with box drawing characters"""
        banner_text = """
================================================================
                                                               
            CyberSec OSINT Scanner v1.0.0                     
            Author: Saurabh Tomar                             
                                                               
  GitHub: https://github.com/shanithakuralgit                 
  LinkedIn: https://www.linkedin.com/in/saurabh-tomar-b3095b21b/
  Portfolio: https://saurabh-tomar-portfolio.onrender.com/    
                                                               
================================================================
"""
        panel = Panel(
            banner_text,
            style="bold cyan",
            border_style="bright_blue",
            title="CyberSec OSINT Scanner"
        )
        self.console.print(panel)

    def _display_ascii_banner(self):
        """Display ASCII-only banner for maximum compatibility"""
        banner_text = """
================================================================
                                                               
            CyberSec OSINT Scanner v1.0.0                     
            Author: Saurabh Tomar                             
                                                               
  GitHub: https://github.com/shanithakuralgit                 
  LinkedIn: https://www.linkedin.com/in/saurabh-tomar-b3095b21b/
  Portfolio: https://saurabh-tomar-portfolio.onrender.com/    
                                                               
================================================================
"""
        panel = Panel(
            banner_text,
            style="bold cyan",
            border_style="bright_blue",
            title="[CyberSec OSINT Scanner]"
        )
        self.console.print(panel)

    def display_banner(self):
        """Display banner with Unicode detection and fallback"""
        try:
            if self._supports_unicode():
                self._display_unicode_banner()
            else:
                self._display_ascii_banner()
        except Exception as e:
            # If anything goes wrong, fall back to ASCII
            logging.debug(f"Banner display error, using ASCII fallback: {e}")
            self._display_ascii_banner()

    def run(self):
        """Main execution method"""
        self.display_banner()

        # Load patterns
        patterns = self.pattern_loader.load_patterns()
        if not patterns:
            self.console.print("[red]X No patterns loaded. Check pattern file.[/red]")
            return 1

        self.console.print(f"[green]OK Loaded {len(patterns)} detection patterns[/green]")

        # Get URLs to scan
        urls = self._get_urls()
        if not urls:
            self.console.print("[red]X No URLs to scan.[/red]")
            return 1

        self.console.print(f"[green]>> {len(urls)} URLs queued for scanning[/green]")

        # Create output directory
        output_dir = create_output_directory(self.args.output)
        self.output_dir = output_dir
        self.reporter.set_output_dir(output_dir)
        
        # Reconfigure logging with log file in output directory
        log_file = output_dir / "scan.log"
        setup_logging(self.args.verbose, str(log_file))
        logging.info(f"Logging to file: {log_file}")

        # Start scanning
        import time
        scan_start_time = time.time()
        results = self._scan_urls(urls, patterns)

        # Generate reports (even if interrupted)
        if results:
            self.reporter.generate_reports(results, urls, scan_start_time)
            if self.interrupted:
                self.console.print(f"\n[yellow]⚠️  Partial results saved to: {output_dir}[/yellow]")
            else:
                self.console.print(f"\n[green]✓ Reports saved to: {output_dir}[/green]")
        elif self.interrupted:
            self.console.print(f"\n[yellow]⚠️  Scan interrupted - no results to save[/yellow]")

        return 0

    def _get_urls(self) -> List[str]:
        """Get URLs from single URL or file"""
        urls = []

        if self.args.url:
            urls.append(self.args.url)
        elif self.args.file:
            try:
                with open(self.args.file, 'r') as f:
                    urls = [line.strip() for line in f if line.strip() and not line.startswith('#')]
            except FileNotFoundError:
                self.console.print(f"[red]X File not found: {self.args.file}[/red]")
                return []
            except Exception as e:
                self.console.print(f"[red]X Error reading file: {e}[/red]")
                return []

        return urls

    def _scan_urls(self, urls: List[str], patterns: List[Dict]) -> List[Dict]:
        """Scan URLs with threading and progress bar"""
        results = []
        total_findings = 0
        
        # Suppress progress bar refresh during logging
        import logging
        progress_logger = logging.getLogger('rich.progress')
        progress_logger.setLevel(logging.ERROR)

        try:
            with Progress(
                TextColumn("[progress.description]{task.description}"),
                BarColumn(),
                TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
                TextColumn("| {task.completed}/{task.total} URLs"),
                TextColumn("| {task.fields[findings]} findings"),
                console=self.console,
                refresh_per_second=2  # Reduce refresh rate to minimize interference
            ) as progress:

                task = progress.add_task("Scanning...", total=len(urls), findings=0)

                with concurrent.futures.ThreadPoolExecutor(max_workers=self.args.threads) as executor:
                    # Submit all tasks
                    future_to_url = {
                        executor.submit(self.scanner.scan_url, url, patterns): url 
                        for url in urls
                    }

                    try:
                        for future in concurrent.futures.as_completed(future_to_url):
                            # Check if interrupted
                            if self.interrupted:
                                self.console.print("\n[yellow]⏸️  Cancelling remaining tasks...[/yellow]")
                                # Cancel remaining futures
                                for f in future_to_url:
                                    f.cancel()
                                break

                            if self.skip_current:
                                self.skip_current = False
                                progress.update(task, advance=1)
                                continue

                            url = future_to_url[future]
                            try:
                                result = future.result(timeout=1)
                                results.append(result)

                                # Update progress with simplified display
                                status_icon = "✓" if result['status'] == 'success' else "✗"
                                findings = len(result.get('findings', []))
                                total_findings += findings
                                
                                # Truncate URL to 50 characters
                                truncated_url = url if len(url) <= 50 else url[:47] + "..."
                                
                                # Show only essential info
                                desc = f"{status_icon} {truncated_url}"
                                if findings > 0:
                                    desc += f" ({findings})"

                                progress.update(task, advance=1, description=desc, findings=total_findings)

                            except concurrent.futures.TimeoutError:
                                # Result not ready yet, will be processed later
                                pass
                            except Exception as e:
                                logging.error(f"Error processing {url}: {e}")
                                results.append({
                                    'url': url,
                                    'status': 'error',
                                    'error': str(e),
                                    'timestamp': datetime.now().isoformat(),
                                    'findings': []
                                })
                                progress.update(task, advance=1, findings=total_findings)

                    except KeyboardInterrupt:
                        self.interrupted = True
                        self.console.print("\n[yellow]⏸️  Interrupt received, stopping scan...[/yellow]")
                        # Cancel all pending futures
                        for f in future_to_url:
                            f.cancel()

        except KeyboardInterrupt:
            self.interrupted = True
            self.console.print("\n[red]🛑 Scan interrupted by user[/red]")

        return results


def create_argument_parser():
    """Create and configure argument parser"""
    parser = argparse.ArgumentParser(
        description="CyberSec OSINT Scanner - Production-ready CLI tool for cybersecurity scanning",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog='''
Examples:
  %(prog)s -u https://example.com/page.php?id=1
  %(prog)s -f urls.txt -t 20 -o results/
  %(prog)s -u https://api.example.com --timeout 30 --format json
  %(prog)s -f large_urls.txt --rate-limit 5 --verbose
        '''
    )

    # Input options
    input_group = parser.add_mutually_exclusive_group(required=True)
    input_group.add_argument('-u', '--url', help='Single URL to scan')
    input_group.add_argument('-f', '--file', help='File containing URLs (one per line)')

    # Threading and performance
    parser.add_argument('-t', '--threads', type=int, default=10,
                       help='Number of threads for concurrent scanning (default: 10)')

    # Output options
    parser.add_argument('-o', '--output', default=None,
                       help='Output directory or file path (default: ./outputs/timestamp/)')
    parser.add_argument('--format', choices=['json', 'csv', 'txt'], default='json',
                       help='Output format (default: json)')

    # Pattern options
    parser.add_argument('--pattern-file', default='patterns.txt',
                       help='Path to pattern file (default: patterns.txt)')

    # Request options
    parser.add_argument('--timeout', type=int, default=10,
                       help='Request timeout in seconds (default: 10)')
    parser.add_argument('--rate-limit', type=float, default=0,
                       help='Rate limit in requests per second (default: no limit)')
    parser.add_argument('--retries', type=int, default=3,
                       help='Number of retries on failure (default: 3)')

    # Logging options
    parser.add_argument('--verbose', action='store_true',
                       help='Enable verbose logging')

    return parser


def main():
    """Main entry point"""
    parser = create_argument_parser()
    args = parser.parse_args()

    try:
        scanner = CybersecScanner(args)
        return scanner.run()
    except KeyboardInterrupt:
        print("\nX Interrupted by user")
        return 1
    except Exception as e:
        print(f"X Unexpected error: {e}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
