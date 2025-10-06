"""
Reporter module - Handles output generation and formatting
"""

import json
import csv
from datetime import datetime
from pathlib import Path
from typing import List, Dict, Any
from rich.console import Console
from rich.table import Table

class Reporter:
    """Handles report generation in multiple formats"""

    def __init__(self, output_path: str, format_type: str):
        self.output_path = output_path
        self.format_type = format_type
        self.console = Console()
        self.output_dir = None

    def set_output_dir(self, output_dir: Path):
        """Set the output directory"""
        self.output_dir = output_dir

    def generate_reports(self, results: List[Dict], urls: List[str], scan_start_time: float = None):
        """Generate all reports"""
        # Filter results: only those having findings
        filtered_results = [r for r in results if r.get('findings') and len(r['findings']) > 0]
        urls_with_findings = sorted(list(set([r['url'] for r in filtered_results])))

        # Generate summary using ALL results (not just filtered) to get accurate error counts
        summary = self._generate_summary(results, urls, scan_start_time)
        
        # Display console output
        self._display_console_summary(summary, results)
        self._display_findings_preview(filtered_results)
        self._display_urls_with_findings(urls_with_findings, filtered_results)

        # Save URLs with findings as simple text file, grouped by severity
        self._save_urls_with_findings(urls_with_findings, filtered_results)

        # Save reports only for filtered results
        self._save_detailed_results(filtered_results)
        self._save_summary(summary)
        self._save_findings_report(filtered_results)
        
        # Generate failed URLs report
        self._save_failed_urls_report(results)

    def _save_urls_with_findings(self, urls_with_findings, results: List[Dict] = None):
        """Save URLs with findings as a text file, grouped by severity"""
        output_file = self.output_dir / "urls_with_findings.txt"
        with open(output_file, 'w', encoding='utf-8') as f:
            if urls_with_findings:
                # Group URLs by highest severity finding
                urls_by_severity = {
                    'high': [],
                    'medium': [],
                    'low': []
                }
                
                if results:
                    # Create a mapping of URL to highest severity
                    for result in results:
                        if result.get('findings') and len(result['findings']) > 0:
                            url = result['url']
                            # Find highest severity in this URL's findings
                            severities = [f.get('severity', 'low') for f in result['findings']]
                            if 'high' in severities:
                                urls_by_severity['high'].append(url)
                            elif 'medium' in severities:
                                urls_by_severity['medium'].append(url)
                            else:
                                urls_by_severity['low'].append(url)
                
                # Write grouped by severity
                f.write("# URLs with Findings - Grouped by Severity\n")
                f.write(f"# Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
                f.write(f"# Total URLs with findings: {len(urls_with_findings)}\n\n")
                
                if urls_by_severity['high']:
                    f.write(f"[HIGH SEVERITY] - {len(urls_by_severity['high'])} URLs\n")
                    f.write("=" * 70 + "\n")
                    for url in urls_by_severity['high']:
                        f.write(url + "\n")
                    f.write("\n")
                
                if urls_by_severity['medium']:
                    f.write(f"[MEDIUM SEVERITY] - {len(urls_by_severity['medium'])} URLs\n")
                    f.write("=" * 70 + "\n")
                    for url in urls_by_severity['medium']:
                        f.write(url + "\n")
                    f.write("\n")
                
                if urls_by_severity['low']:
                    f.write(f"[LOW SEVERITY] - {len(urls_by_severity['low'])} URLs\n")
                    f.write("=" * 70 + "\n")
                    for url in urls_by_severity['low']:
                        f.write(url + "\n")
                    f.write("\n")
            else:
                f.write("No URLs with findings.\n")

    def _generate_summary(self, results: List[Dict], urls: List[str], scan_start_time: float = None) -> Dict:
        """Generate scanning summary statistics"""
        total_urls = len(urls)
        successful = len([r for r in results if r['status'] == 'success'])
        failed = total_urls - successful

        total_findings = sum(len(r.get('findings', [])) for r in results)
        response_times = [r['response_time'] for r in results if r.get('response_time', 0) > 0]
        avg_response_time = sum(response_times) / len(response_times) if response_times else 0

        severity_counts = {'high': 0, 'medium': 0, 'low': 0}
        for result in results:
            for finding in result.get('findings', []):
                severity = finding.get('severity', 'medium')
                severity_counts[severity] = severity_counts.get(severity, 0) + 1

        status_counts = {}
        for result in results:
            status = result['status']
            status_counts[status] = status_counts.get(status, 0) + 1

        # Categorize errors by type
        error_breakdown = {
            'timeout': 0,
            'ssl_error': 0,
            'connection_error': 0,
            'http_error': 0,
            'other': 0
        }
        
        timeout_count = 0
        ssl_error_count = 0
        
        for result in results:
            if result['status'] != 'success':
                error_type = result.get('error_type', 'other')
                if error_type in error_breakdown:
                    error_breakdown[error_type] += 1
                else:
                    error_breakdown['other'] += 1
                
                # Track specific error counts
                if error_type == 'timeout':
                    timeout_count += 1
                elif error_type == 'ssl_error':
                    ssl_error_count += 1

        # Calculate total scan time
        total_scan_time = 0
        if scan_start_time is not None:
            import time
            total_scan_time = round(time.time() - scan_start_time, 2)

        return {
            'scan_info': {
                'timestamp': datetime.now().isoformat(),
                'total_urls': total_urls,
                'successful_scans': successful,
                'failed_scans': failed,
                'timeout_count': timeout_count,
                'ssl_error_count': ssl_error_count,
                'success_rate': round((successful / total_urls) * 100, 2) if total_urls > 0 else 0
            },
            'performance': {
                'total_findings': total_findings,
                'average_response_time': round(avg_response_time, 2),
                'findings_per_url': round(total_findings / total_urls, 2) if total_urls > 0 else 0,
                'total_scan_time': total_scan_time
            },
            'findings_by_severity': severity_counts,
            'status_breakdown': status_counts,
            'error_breakdown': error_breakdown
        }

    def _display_failure_rate_warning(self, scan_info: Dict):
        """Display warning if failure rate exceeds 20%"""
        total_urls = scan_info['total_urls']
        failed_scans = scan_info['failed_scans']
        
        if total_urls == 0:
            return
        
        failure_rate = (failed_scans / total_urls) * 100
        
        # Display warning if more than 20% URLs failed
        if failure_rate > 20:
            self.console.print("[bold yellow]⚠ WARNING: High Failure Rate Detected![/bold yellow]")
            self.console.print(f"[yellow]{failure_rate:.1f}% of URLs failed to scan ({failed_scans}/{total_urls})[/yellow]")
            self.console.print("[yellow]Suggestions:[/yellow]")
            self.console.print("  • Check your network connectivity")
            self.console.print("  • Verify target URLs are accessible")
            self.console.print("  • Consider increasing timeout value (--timeout)")
            self.console.print("  • Review failed_urls.txt for detailed error information")
            self.console.print("")

    def _display_console_summary(self, summary: Dict, results: List[Dict]):
        """Display simplified summary table in console"""
        
        self.console.print("\n")
        
        # Create simplified summary table with key metrics only
        summary_table = Table(title="Scan Summary", show_header=False, box=None, padding=(0, 2))
        summary_table.add_column("Metric", style="cyan", no_wrap=True)
        summary_table.add_column("Value", style="white bold")

        scan_info = summary['scan_info']
        perf_info = summary['performance']

        # Key metrics only
        summary_table.add_row("Total URLs:", str(scan_info['total_urls']))
        summary_table.add_row("Successful:", f"{scan_info['successful_scans']} ({scan_info['success_rate']}%)")
        summary_table.add_row("Failed:", str(scan_info['failed_scans']))
        
        # Add scan time if available
        if perf_info.get('total_scan_time', 0) > 0:
            scan_time = perf_info['total_scan_time']
            if scan_time >= 60:
                minutes = int(scan_time // 60)
                seconds = int(scan_time % 60)
                summary_table.add_row("Scan Time:", f"{minutes}m {seconds}s")
            else:
                summary_table.add_row("Scan Time:", f"{scan_time:.1f}s")
        
        summary_table.add_row("", "")  # Spacer
        summary_table.add_row("Total Findings:", str(perf_info['total_findings']))
        
        # Group findings by severity in summary
        if perf_info['total_findings'] > 0:
            severity_counts = summary['findings_by_severity']
            if severity_counts.get('high', 0) > 0:
                summary_table.add_row("  High Severity:", f"[red bold]{severity_counts['high']}[/red bold]")
            if severity_counts.get('medium', 0) > 0:
                summary_table.add_row("  Medium Severity:", f"[yellow]{severity_counts['medium']}[/yellow]")
            if severity_counts.get('low', 0) > 0:
                summary_table.add_row("  Low Severity:", f"[blue]{severity_counts['low']}[/blue]")

        # Display error breakdown if there are failures
        if scan_info['failed_scans'] > 0:
            error_breakdown = summary.get('error_breakdown', {})
            
            # Get top 3 error types by count
            sorted_errors = sorted(
                [(error_type, count) for error_type, count in error_breakdown.items() if count > 0],
                key=lambda x: x[1],
                reverse=True
            )[:3]
            
            if sorted_errors:
                summary_table.add_row("", "")  # Spacer
                summary_table.add_row("[bold]Error Breakdown:[/bold]", "")
                
                for error_type, count in sorted_errors:
                    # Format error type for display
                    display_name = error_type.replace('_', ' ').title()
                    summary_table.add_row(f"  {display_name}:", f"[red]{count}[/red]")

        self.console.print(summary_table)
        self.console.print("")
        
        # Display warning for high failure rate (>20%)
        self._display_failure_rate_warning(scan_info)

    def _display_findings_preview(self, results: List[Dict]):
        """Show only high-severity findings in console (top 5)"""
        # Collect high severity findings
        high_severity_findings = []
        for result in results:
            for finding in result.get('findings', []):
                if finding.get('severity') == 'high':
                    high_severity_findings.append((result['url'], finding))

        if high_severity_findings:
            self.console.print("[bold red]High Severity Findings (Top 5):[/bold red]")
            
            findings_table = Table(show_header=True, header_style="bold red", box=None)
            findings_table.add_column("URL", style="blue", width=45, no_wrap=False)
            findings_table.add_column("Pattern", style="yellow", width=25)
            findings_table.add_column("Match", style="red", width=30)

            # Show top 5 high severity findings
            for url, finding in high_severity_findings[:5]:
                url_display = url[:42] + "..." if len(url) > 45 else url
                pattern_display = finding['pattern'][:22] + "..." if len(finding['pattern']) > 25 else finding['pattern']
                match_display = finding['match'][:27] + "..." if len(finding['match']) > 30 else finding['match']
                findings_table.add_row(url_display, pattern_display, match_display)

            self.console.print(findings_table)
            self.console.print("")

    def _display_urls_with_findings(self, urls_with_findings, results: List[Dict] = None):
        """Display URLs with findings grouped by severity"""
        if not urls_with_findings:
            # Improve "no findings" message display
            self.console.print("[green bold]✓ No sensitive data found in any URL.[/green bold]")
            self.console.print("")
        else:
            # Group URLs by highest severity finding
            urls_by_severity = {
                'high': [],
                'medium': [],
                'low': []
            }
            
            if results:
                # Create a mapping of URL to highest severity
                for result in results:
                    if result.get('findings') and len(result['findings']) > 0:
                        url = result['url']
                        # Find highest severity in this URL's findings
                        severities = [f.get('severity', 'low') for f in result['findings']]
                        if 'high' in severities:
                            urls_by_severity['high'].append(url)
                        elif 'medium' in severities:
                            urls_by_severity['medium'].append(url)
                        else:
                            urls_by_severity['low'].append(url)
            
            # Display grouped by severity
            self.console.print(f"[bold]URLs with Findings: {len(urls_with_findings)}[/bold]")
            self.console.print("")
            
            # Display in order: high, medium, low
            if urls_by_severity['high']:
                self.console.print(f"[red bold]High Severity ({len(urls_by_severity['high'])} URLs):[/red bold]")
                for url in urls_by_severity['high'][:5]:  # Show top 5
                    self.console.print(f"  • {url}")
                if len(urls_by_severity['high']) > 5:
                    self.console.print(f"  [dim]... and {len(urls_by_severity['high']) - 5} more[/dim]")
                self.console.print("")
            
            if urls_by_severity['medium']:
                self.console.print(f"[yellow bold]Medium Severity ({len(urls_by_severity['medium'])} URLs):[/yellow bold]")
                for url in urls_by_severity['medium'][:5]:  # Show top 5
                    self.console.print(f"  • {url}")
                if len(urls_by_severity['medium']) > 5:
                    self.console.print(f"  [dim]... and {len(urls_by_severity['medium']) - 5} more[/dim]")
                self.console.print("")
            
            if urls_by_severity['low']:
                self.console.print(f"[blue bold]Low Severity ({len(urls_by_severity['low'])} URLs):[/blue bold]")
                for url in urls_by_severity['low'][:5]:  # Show top 5
                    self.console.print(f"  • {url}")
                if len(urls_by_severity['low']) > 5:
                    self.console.print(f"  [dim]... and {len(urls_by_severity['low']) - 5} more[/dim]")
                self.console.print("")
            
            self.console.print("[dim]Full details available in output files[/dim]")
            self.console.print("")

    def _save_detailed_results(self, results: List[Dict]):
        """Save detailed results in specified format"""
        if self.format_type == 'json':
            self._save_json_results(results)
        elif self.format_type == 'csv':
            self._save_csv_results(results)
        elif self.format_type == 'txt':
            self._save_txt_results(results)

    def _save_json_results(self, results: List[Dict]):
        """Save results as JSON"""
        output_file = self.output_dir / "detailed_results.json"
        with open(output_file, 'w', encoding='utf-8') as f:
            json.dump(results, f, indent=2, ensure_ascii=False)

    def _save_csv_results(self, results: List[Dict]):
        """Save results as CSV"""
        output_file = self.output_dir / "detailed_results.csv"

        if not results:
            return

        fieldnames = ['url', 'status', 'status_code', 'response_time', 'content_type',
                      'content_length', 'findings_count', 'error', 'timestamp']

        with open(output_file, 'w', newline='', encoding='utf-8') as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()

            for result in results:
                row = {
                    'url': result['url'],
                    'status': result['status'],
                    'status_code': result.get('status_code', ''),
                    'response_time': result.get('response_time', 0),
                    'content_type': result.get('content_type', ''),
                    'content_length': result.get('content_length', 0),
                    'findings_count': len(result.get('findings', [])),
                    'error': result.get('error', ''),
                    'timestamp': result['timestamp']
                }
                writer.writerow(row)

    def _save_txt_results(self, results: List[Dict]):
        """Save results as plain text"""
        output_file = self.output_dir / "detailed_results.txt"

        with open(output_file, 'w', encoding='utf-8') as f:
            f.write("CyberSec OSINT Scanner - Detailed Results\n")
            f.write("=" * 50 + "\n\n")

            for result in results:
                f.write(f"URL: {result['url']}\n")
                f.write(f"Status: {result['status']}\n")
                f.write(f"Status Code: {result.get('status_code', 'N/A')}\n")
                f.write(f"Response Time: {result.get('response_time', 0)}s\n")
                f.write(f"Findings: {len(result.get('findings', []))}\n")

                if result.get('error'):
                    f.write(f"Error: {result['error']}\n")

                if result.get('findings'):
                    f.write("\nFindings:\n")
                    for finding in result['findings']:
                        f.write(f"  - {finding['pattern']} ({finding['severity']})\n")
                        f.write(f"    Match: {finding['match']}\n")
                        context_preview = finding['context'][:100]
                        f.write(f"    Context: {context_preview}...\n")

                f.write("\n" + "-" * 30 + "\n\n")

    def _save_summary(self, summary: Dict):
        """Save summary report"""
        output_file = self.output_dir / "summary.json"
        with open(output_file, 'w', encoding='utf-8') as f:
            json.dump(summary, f, indent=2, ensure_ascii=False)

    def _save_findings_report(self, results: List[Dict]):
        """Save detailed findings report"""
        output_file = self.output_dir / "findings.csv"

        all_findings = []
        for result in results:
            for finding in result.get('findings', []):
                finding_record = {
                    'url': result['url'],
                    'pattern': finding['pattern'],
                    'severity': finding['severity'],
                    'match': finding['match'],
                    'context': finding['context'],
                    'line_number': finding['position']['line'],
                    'position_start': finding['position']['start'],
                    'position_end': finding['position']['end'],
                    'timestamp': result['timestamp']
                }
                all_findings.append(finding_record)

        if all_findings:
            with open(output_file, 'w', newline='', encoding='utf-8') as f:
                writer = csv.DictWriter(f, fieldnames=all_findings[0].keys())
                writer.writeheader()
                writer.writerows(all_findings)

    def _save_failed_urls_report(self, results: List[Dict]):
        """Save failed URLs report with categorized errors"""
        output_file = self.output_dir / "failed_urls.txt"
        
        # Collect failed URLs by error type
        failed_by_type = {
            'timeout': [],
            'ssl_error': [],
            'connection_error': [],
            'http_error': [],
            'other': []
        }
        
        for result in results:
            if result['status'] != 'success':
                error_type = result.get('error_type', 'other')
                retry_count = result.get('retry_count', 0)
                
                failed_info = {
                    'url': result['url'],
                    'error': result.get('error', 'Unknown error'),
                    'retry_count': retry_count,
                    'timestamp': result.get('timestamp', '')
                }
                
                # Categorize by error type
                if error_type in failed_by_type:
                    failed_by_type[error_type].append(failed_info)
                else:
                    failed_by_type['other'].append(failed_info)
        
        # Write the report
        with open(output_file, 'w', encoding='utf-8') as f:
            f.write("# Failed URLs Report\n")
            f.write(f"# Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write("#\n")
            f.write("# This report contains URLs that failed to scan, categorized by error type.\n")
            f.write("# Each entry includes the URL, error reason, and number of retry attempts.\n")
            f.write("\n")
            
            total_failed = sum(len(urls) for urls in failed_by_type.values())
            
            if total_failed == 0:
                f.write("No failed URLs. All scans completed successfully!\n")
            else:
                f.write(f"Total Failed URLs: {total_failed}\n")
                f.write("=" * 70 + "\n\n")
                
                # Write each category
                for error_type, failed_urls in failed_by_type.items():
                    if failed_urls:
                        f.write(f"[{error_type.upper()}] - {len(failed_urls)} URLs\n")
                        f.write("-" * 70 + "\n")
                        
                        for failed in failed_urls:
                            f.write(f"\nURL: {failed['url']}\n")
                            f.write(f"Reason: {failed['error']}\n")
                            f.write(f"Retry Attempts: {failed['retry_count']}\n")
                            f.write(f"Timestamp: {failed['timestamp']}\n")
                        
                        f.write("\n" + "=" * 70 + "\n\n")
