"""
Base exporter classes for result export.
"""

import csv
import json
import os
from abc import ABC, abstractmethod
from dataclasses import asdict
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

import orjson
import pandas as pd

from bugscanx.scanner.base import ScanResult
from bugscanx.config import get_config


class ExporterBase(ABC):
    """Base class for all exporters."""

    def __init__(
        self,
        output_dir: str = "./results",
        include_metadata: bool = True,
        include_timestamp: bool = True,
    ):
        self.output_dir = Path(output_dir)
        self.include_metadata = include_metadata
        self.include_timestamp = include_timestamp
        self.output_dir.mkdir(parents=True, exist_ok=True)

    @abstractmethod
    def export(self, results: List[ScanResult], filename: str, **kwargs) -> Path:
        """Export results to file."""
        pass

    def _get_filename(self, base_name: str, extension: str) -> Path:
        """Generate output filename with optional timestamp."""
        if self.include_timestamp:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            return self.output_dir / f"{base_name}_{timestamp}.{extension}"
        return self.output_dir / f"{base_name}.{extension}"

    def _results_to_dicts(self, results: List[ScanResult]) -> List[Dict[str, Any]]:
        """Convert results to list of dictionaries."""
        return [result.to_dict() for result in results]


class TextExporter(ExporterBase):
    """Export results as plain text (original format)."""

    def export(self, results: List[ScanResult], filename: str = "results", **kwargs) -> Path:
        path = self._get_filename(filename, "txt")

        with open(path, "w", encoding="utf-8") as f:
            if self.include_metadata:
                f.write(f"BugScanX Scan Results\n")
                f.write(f"Generated: {datetime.now().isoformat()}\n")
                f.write(f"Total Results: {len(results)}\n")
                f.write("=" * 80 + "\n\n")

            for result in results:
                parts = [
                    f"{result.method:<6}" if result.method else "      ",
                    f"{result.status_code:<4}" if result.status_code else "    ",
                    f"{result.server:<15}" if result.server else "               ",
                    f"{result.port:<4}",
                    result.target,
                ]
                f.write("  ".join(str(p) for p in parts) + "\n")

        return path


class JSONExporter(ExporterBase):
    """Export results as JSON."""

    def export(
        self,
        results: List[ScanResult],
        filename: str = "results",
        pretty: bool = True,
        **kwargs,
    ) -> Path:
        path = self._get_filename(filename, "json")

        data = {
            "metadata": {
                "generated": datetime.now().isoformat(),
                "total_results": len(results),
                "tool": "BugScanX",
            } if self.include_metadata else {},
            "results": self._results_to_dicts(results),
        }

        if pretty:
            with open(path, "wb") as f:
                f.write(orjson.dumps(data, option=orjson.OPT_INDENT_2))
        else:
            with open(path, "wb") as f:
                f.write(orjson.dumps(data))

        return path


class CSVExporter(ExporterBase):
    """Export results as CSV."""

    def export(
        self,
        results: List[ScanResult],
        filename: str = "results",
        **kwargs,
    ) -> Path:
        path = self._get_filename(filename, "csv")

        if not results:
            # Create empty CSV with headers
            df = pd.DataFrame(columns=[
                "target", "port", "method", "status_code", "server",
                "headers", "body_length", "timestamp", "metadata"
            ])
        else:
            data = self._results_to_dicts(results)
            # Flatten headers and metadata
            for item in data:
                item["headers"] = json.dumps(item["headers"])
                item["metadata"] = json.dumps(item["metadata"])
            df = pd.DataFrame(data)

        df.to_csv(path, index=False, quoting=csv.QUOTE_ALL)
        return path


class XMLExporter(ExporterBase):
    """Export results as XML."""

    def export(
        self,
        results: List[ScanResult],
        filename: str = "results",
        **kwargs,
    ) -> Path:
        path = self._get_filename(filename, "xml")

        from xml.etree import ElementTree as ET
        from xml.dom import minidom

        root = ET.Element("bugscanx_results")

        if self.include_metadata:
            meta = ET.SubElement(root, "metadata")
            ET.SubElement(meta, "generated").text = datetime.now().isoformat()
            ET.SubElement(meta, "total_results").text = str(len(results))
            ET.SubElement(meta, "tool").text = "BugScanX"

        results_elem = ET.SubElement(root, "results")

        for result in results:
            result_elem = ET.SubElement(results_elem, "result")
            ET.SubElement(result_elem, "target").text = result.target
            ET.SubElement(result_elem, "port").text = str(result.port)
            ET.SubElement(result_elem, "method").text = result.method
            ET.SubElement(result_elem, "status_code").text = str(result.status_code)
            ET.SubElement(result_elem, "server").text = result.server
            ET.SubElement(result_elem, "body_length").text = str(len(result.body))
            ET.SubElement(result_elem, "timestamp").text = str(result.timestamp)

            if result.headers:
                headers_elem = ET.SubElement(result_elem, "headers")
                for k, v in result.headers.items():
                    header_elem = ET.SubElement(headers_elem, "header", name=k)
                    header_elem.text = v

            if result.metadata:
                meta_elem = ET.SubElement(result_elem, "metadata")
                for k, v in result.metadata.items():
                    m = ET.SubElement(meta_elem, "field", name=k)
                    m.text = str(v)

        # Pretty print
        rough_string = ET.tostring(root, encoding="unicode")
        reparsed = minidom.parseString(rough_string)
        pretty_xml = reparsed.toprettyxml(indent="  ")

        with open(path, "w", encoding="utf-8") as f:
            f.write(pretty_xml)

        return path


class HTMLExporter(ExporterBase):
    """Export results as interactive HTML report."""

    HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>BugScanX Scan Report</title>
    <style>
        * { box-sizing: border-box; }
        body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; margin: 0; padding: 20px; background: #f5f5f5; }
        .container { max-width: 1400px; margin: 0 auto; background: white; border-radius: 8px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); overflow: hidden; }
        .header { background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); color: white; padding: 30px; }
        .header h1 { margin: 0; font-size: 28px; }
        .header .meta { margin-top: 10px; opacity: 0.9; font-size: 14px; }
        .stats { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 15px; padding: 20px; background: #f8f9fa; border-bottom: 1px solid #eee; }
        .stat { text-align: center; padding: 15px; background: white; border-radius: 6px; box-shadow: 0 1px 3px rgba(0,0,0,0.1); }
        .stat .value { font-size: 24px; font-weight: bold; color: #667eea; }
        .stat .label { font-size: 12px; color: #666; text-transform: uppercase; }
        .table-container { overflow-x: auto; padding: 20px; }
        table { width: 100%; border-collapse: collapse; font-size: 13px; }
        th, td { padding: 10px 12px; text-align: left; border-bottom: 1px solid #eee; }
        th { background: #f8f9fa; font-weight: 600; color: #333; position: sticky; top: 0; }
        tr:hover { background: #f8f9fa; }
        .status-200 { color: #28a745; font-weight: bold; }
        .status-300 { color: #ffc107; font-weight: bold; }
        .status-400 { color: #dc3545; font-weight: bold; }
        .status-500 { color: #6f42c1; font-weight: bold; }
        .server { font-family: monospace; font-size: 12px; color: #666; max-width: 200px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
        .target { font-family: monospace; font-size: 12px; }
        .method { background: #e3f2fd; color: #1565c0; padding: 2px 6px; border-radius: 3px; font-size: 11px; font-weight: bold; }
        .port { color: #666; font-family: monospace; }
        .filters { padding: 15px 20px; background: #f8f9fa; border-bottom: 1px solid #eee; display: flex; gap: 10px; flex-wrap: wrap; align-items: center; }
        .filter-input { padding: 8px 12px; border: 1px solid #ddd; border-radius: 4px; font-size: 13px; }
        .filter-select { padding: 8px 12px; border: 1px solid #ddd; border-radius: 4px; font-size: 13px; }
        .hidden { display: none !important; }
        .expand-btn { cursor: pointer; color: #667eea; text-decoration: none; font-size: 12px; }
        .details { display: none; background: #f8f9fa; padding: 15px; font-size: 12px; }
        .details pre { margin: 0; white-space: pre-wrap; word-break: break-word; max-height: 300px; overflow: auto; }
        .badge { display: inline-block; padding: 2px 6px; border-radius: 3px; font-size: 10px; font-weight: bold; }
        .badge-success { background: #d4edda; color: #155724; }
        .badge-warning { background: #fff3cd; color: #856404; }
        .badge-danger { background: #f8d7da; color: #721c24; }
        .badge-info { background: #d1ecf1; color: #0c5460; }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>BugScanX Scan Report</h1>
            <div class="meta">
                Generated: {{ generated }} | Total Results: {{ total_results }}
            </div>
        </div>

        <div class="stats">
            <div class="stat">
                <div class="value">{{ total_results }}</div>
                <div class="label">Total Results</div>
            </div>
            <div class="stat">
                <div class="value">{{ unique_targets }}</div>
                <div class="label">Unique Targets</div>
            </div>
            <div class="stat">
                <div class="value">{{ unique_ports }}</div>
                <div class="label">Unique Ports</div>
            </div>
            <div class="stat">
                <div class="value">{{ success_rate }}%</div>
                <div class="label">Success Rate</div>
            </div>
        </div>

        <div class="filters">
            <input type="text" class="filter-input" id="searchInput" placeholder="Search targets, servers, methods...">
            <select class="filter-select" id="statusFilter">
                <option value="">All Status Codes</option>
                <option value="2xx">2xx Success</option>
                <option value="3xx">3xx Redirect</option>
                <option value="4xx">4xx Client Error</option>
                <option value="5xx">5xx Server Error</option>
            </select>
            <select class="filter-select" id="methodFilter">
                <option value="">All Methods</option>
            </select>
            <select class="filter-select" id="portFilter">
                <option value="">All Ports</option>
            </select>
        </div>

        <div class="table-container">
            <table id="resultsTable">
                <thead>
                    <tr>
                        <th>Method</th>
                        <th>Status</th>
                        <th>Server</th>
                        <th>Port</th>
                        <th>Target</th>
                        <th>Details</th>
                    </tr>
                </thead>
                <tbody>
                    {{ rows }}
                </tbody>
            </table>
        </div>
    </div>

    <script>
        // Populate filter options
        const methods = new Set();
        const ports = new Set();
        document.querySelectorAll('#resultsTable tbody tr').forEach(row => {
            methods.add(row.cells[0].textContent.trim());
            ports.add(row.cells[3].textContent.trim());
        });
        const methodFilter = document.getElementById('methodFilter');
        const portFilter = document.getElementById('portFilter');
        [...methods].sort().forEach(m => {
            if (m) methodFilter.add(new Option(m, m));
        });
        [...ports].sort((a,b) => parseInt(a) - parseInt(b)).forEach(p => {
            if (p) portFilter.add(new Option(p, p));
        });

        // Filter function
        function applyFilters() {
            const search = document.getElementById('searchInput').value.toLowerCase();
            const statusFilter = document.getElementById('statusFilter').value;
            const methodFilter = document.getElementById('methodFilter').value;
            const portFilter = document.getElementById('portFilter').value;

            document.querySelectorAll('#resultsTable tbody tr').forEach(row => {
                const method = row.cells[0].textContent.trim();
                const status = row.cells[1].textContent.trim();
                const server = row.cells[2].textContent.trim().toLowerCase();
                const port = row.cells[3].textContent.trim();
                const target = row.cells[4].textContent.trim().toLowerCase();

                let show = true;

                if (search && !method.includes(search) && !server.includes(search) && !target.includes(search)) {
                    show = false;
                }
                if (statusFilter) {
                    const statusClass = statusFilter.replace('xx', '00');
                    if (!status.startsWith(statusClass[0])) show = false;
                }
                if (methodFilter && method !== methodFilter) show = false;
                if (portFilter && port !== portFilter) show = false;

                row.classList.toggle('hidden', !show);
            });
        }

        document.getElementById('searchInput').addEventListener('input', applyFilters);
        document.getElementById('statusFilter').addEventListener('change', applyFilters);
        document.getElementById('methodFilter').addEventListener('change', applyFilters);
        document.getElementById('portFilter').addEventListener('change', applyFilters);

        // Expand details
        document.querySelectorAll('.expand-btn').forEach(btn => {
            btn.addEventListener('click', function(e) {
                e.preventDefault();
                const details = this.closest('tr').nextElementSibling;
                details.classList.toggle('hidden');
                this.textContent = details.classList.contains('hidden') ? '▼ Details' : '▲ Hide';
            });
        });
    </script>
</body>
</html>"""

    def export(
        self,
        results: List[ScanResult],
        filename: str = "results",
        **kwargs,
    ) -> Path:
        path = self._get_filename(filename, "html")

        # Calculate stats
        unique_targets = len(set(r.target for r in results))
        unique_ports = len(set(r.port for r in results))
        success_count = sum(1 for r in results if 200 <= r.status_code < 300)
        success_rate = round(success_count / len(results) * 100, 1) if results else 0

        # Generate rows
        rows = []
        for i, result in enumerate(results):
            status_class = ""
            if 200 <= result.status_code < 300:
                status_class = "status-200"
            elif 300 <= result.status_code < 400:
                status_class = "status-300"
            elif 400 <= result.status_code < 500:
                status_class = "status-400"
            elif 500 <= result.status_code < 600:
                status_class = "status-500"

            # Determine badge for status
            if 200 <= result.status_code < 300:
                badge = '<span class="badge badge-success">{{ status }}</span>'
            elif 300 <= result.status_code < 400:
                badge = '<span class="badge badge-warning">{{ status }}</span>'
            elif 400 <= result.status_code < 500:
                badge = '<span class="badge badge-danger">{{ status }}</span>'
            elif 500 <= result.status_code < 600:
                badge = '<span class="badge badge-danger">{{ status }}</span>'
            else:
                badge = '{{ status }}'

            # Details row
            details = {
                "headers": result.headers,
                "metadata": result.metadata,
                "body_length": len(result.body),
            }
            import json
            details_json = json.dumps(details, indent=2)

            row = f"""
            <tr>
                <td><span class="method">{result.method or '-'}</span></td>
                <td class="{status_class}">{result.status_code or '-'}</td>
                <td class="server">{result.server or '-'}</td>
                <td class="port">{result.port}</td>
                <td class="target">{result.target}</td>
                <td><a href="#" class="expand-btn">▼ Details</a></td>
            </tr>
            <tr class="details hidden">
                <td colspan="6"><pre>{details_json}</pre></td>
            </tr>
            """
            rows.append(row)

        html = self.HTML_TEMPLATE.replace("{{ generated }}", datetime.now().isoformat())
        html = html.replace("{{ total_results }}", str(len(results)))
        html = html.replace("{{ unique_targets }}", str(unique_targets))
        html = html.replace("{{ unique_ports }}", str(unique_ports))
        html = html.replace("{{ success_rate }}", str(success_rate))
        html = html.replace("{{ rows }}", "\n".join(rows))

        with open(path, "w", encoding="utf-8") as f:
            f.write(html)

        return path


class MarkdownExporter(ExporterBase):
    """Export results as Markdown table."""

    def export(
        self,
        results: List[ScanResult],
        filename: str = "results",
        **kwargs,
    ) -> Path:
        path = self._get_filename(filename, "md")

        with open(path, "w", encoding="utf-8") as f:
            if self.include_metadata:
                f.write(f"# BugScanX Scan Results\n\n")
                f.write(f"**Generated:** {datetime.now().isoformat()}\n\n")
                f.write(f"**Total Results:** {len(results)}\n\n")
                f.write("---\n\n")

            # Table header
            f.write("| Method | Status | Server | Port | Target |\n")
            f.write("|--------|--------|--------|------|--------|\n")

            for result in results:
                server = result.server or "-"
                method = result.method or "-"
                status = str(result.status_code) if result.status_code else "-"
                f.write(f"| {method} | {status} | {server} | {result.port} | {result.target} |\n")

        return path


class SQLiteExporter(ExporterBase):
    """Export results to SQLite database."""

    def __init__(
        self,
        output_dir: str = "./results",
        db_name: str = "bugscanx.db",
        **kwargs,
    ):
        super().__init__(output_dir, **kwargs)
        self.db_name = db_name
        self.db_path = self.output_dir / db_name
        self._init_db()

    def _init_db(self):
        """Initialize database schema."""
        import sqlite3
        with sqlite3.connect(self.db_path) as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS scans (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    input_file TEXT,
                    cidr_ranges TEXT,
                    total_results INTEGER,
                    scan_duration REAL
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS results (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id INTEGER,
                    target TEXT NOT NULL,
                    port INTEGER NOT NULL,
                    method TEXT,
                    status_code INTEGER,
                    server TEXT,
                    headers TEXT,
                    body_length INTEGER,
                    timestamp REAL,
                    metadata TEXT,
                    FOREIGN KEY (scan_id) REFERENCES scans(id)
                )
            """)
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_results_target ON results(target)
            """)
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_results_status ON results(status_code)
            """)
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_results_scan ON results(scan_id)
            """)
            conn.commit()

    def export(
        self,
        results: List[ScanResult],
        filename: str = "scan",
        input_file: Optional[str] = None,
        cidr_ranges: Optional[List[str]] = None,
        scan_duration: float = 0.0,
        **kwargs,
    ) -> Path:
        import sqlite3
        import json

        with sqlite3.connect(self.db_path) as conn:
            # Insert scan record
            cursor = conn.execute(
                """
                INSERT INTO scans (input_file, cidr_ranges, total_results, scan_duration)
                VALUES (?, ?, ?, ?)
                """,
                (
                    input_file,
                    ",".join(cidr_ranges) if cidr_ranges else None,
                    len(results),
                    scan_duration,
                ),
            )
            scan_id = cursor.lastrowid

            # Insert results
            for result in results:
                conn.execute(
                    """
                    INSERT INTO results
                    (scan_id, target, port, method, status_code, server, headers, body_length, timestamp, metadata)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        scan_id,
                        result.target,
                        result.port,
                        result.method,
                        result.status_code,
                        result.server,
                        json.dumps(result.headers),
                        len(result.body),
                        result.timestamp,
                        json.dumps(result.metadata),
                    ),
                )
            conn.commit()

        return self.db_path

    def query_results(
        self,
        scan_id: Optional[int] = None,
        target: Optional[str] = None,
        status_code: Optional[int] = None,
        limit: int = 1000,
    ) -> List[Dict[str, Any]]:
        """Query results from database."""
        import sqlite3

        query = "SELECT * FROM results WHERE 1=1"
        params = []

        if scan_id:
            query += " AND scan_id = ?"
            params.append(scan_id)
        if target:
            query += " AND target LIKE ?"
            params.append(f"%{target}%")
        if status_code:
            query += " AND status_code = ?"
            params.append(status_code)

        query += " ORDER BY timestamp DESC LIMIT ?"
        params.append(limit)

        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            cursor = conn.execute(query, params)
            return [dict(row) for row in cursor.fetchall()]

    def get_scans(self) -> List[Dict[str, Any]]:
        """Get all scan records."""
        import sqlite3
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            cursor = conn.execute("SELECT * FROM scans ORDER BY scan_time DESC")
            return [dict(row) for row in cursor.fetchall()]


# Exporter registry
EXPORTERS = {
    "txt": TextExporter,
    "text": TextExporter,
    "json": JSONExporter,
    "csv": CSVExporter,
    "xml": XMLExporter,
    "html": HTMLExporter,
    "md": MarkdownExporter,
    "markdown": MarkdownExporter,
    "sqlite": SQLiteExporter,
    "db": SQLiteExporter,
}


def get_exporter(format_name: str, **kwargs) -> ExporterBase:
    """Get exporter instance by format name."""
    exporter_class = EXPORTERS.get(format_name.lower())
    if not exporter_class:
        raise ValueError(f"Unknown export format: {format_name}")
    return exporter_class(**kwargs)


def export_results(
    results: List[ScanResult],
    format_name: str,
    output_dir: str = "./results",
    filename: str = "results",
    **kwargs,
) -> Path:
    """Convenience function to export results."""
    exporter = get_exporter(format_name, output_dir=output_dir)
    return exporter.export(results, filename, **kwargs)
