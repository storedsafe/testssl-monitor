#!/usr/bin/env python
"""
TestSSL Monitor monitors changes in output from testssl.sh and notify concerned
parties when subscribed changes occur.
"""

import sys
import ssl
import json
import argparse
import logging
import sqlite3
import datetime
import re
import subprocess
import shutil
from dataclasses import asdict, dataclass, fields
from pathlib import Path
from smtplib import SMTP, SMTP_SSL
from email.mime.text import MIMEText
from typing import Any, Union, Literal
from types import TracebackType

__author__ = "Oscar Mattsson"
__version__ = "0.0.1"
__email__ = "oscar@xpd.se"
__status__ = "Development"

###
# Constants
##

SCRIPT_NAME = "testssl-monitor"

TESTSSL_NAMES = ["testssl.sh", "testssl"]

# Arguments to be filtered out from provided arguments for testssl.sh
RESERVED_TESTSSL_ARGS = [
    # --jsonfile=<output_dir> is applied by this script
    # The json output is used to pass findings to the database
    r"^--jsonfile[= ]?",
    # --json conflicts with --jsonfile=<output_dir>
    r"^--json$",
    # -oj <output_dir> is an alias for --jsonfile
    r"^-oj[= ]?",
]

LOG_LEVELS_MAP = {
    "CRITICAL": logging.CRITICAL,
    "ERROR": logging.ERROR,
    "WARNING": logging.WARNING,
    "INFO": logging.INFO,
    "DEBUG": logging.DEBUG,
}

# Conversion table for testssl JSON output keys to SQL table fields
KEY_TO_SQL = {
    "id": "test_id",
    "ip": "ip",
    "port": "port",
    "severity": "severity",
    "finding": "finding",
    "cve": "cve",
    "cwe": "cwe",
}

# Fields from a finding that should be displayed in logs and notifications
FINDING_DISPLAY_FIELDS = ["ip", "port", "severity", "test_id", "finding", "cve", "cwe"]

# List of testssl.sh test ids that should be ignored when scanning for changes.
# Put items that are likely to change every time here.
IGNORED_CHANGES = [
    "scanTime",  # Time taken for scan
    "cert_expirationStatus",  # Time until certificate expires
    "HTTP_headerTime",
    "HTTP_clock_skew",
]

###
# SQL templates
##

# These fields identify a unique finding:
# - test_id, the type of test
# - host, the host the test was run against
# - port, the host port the test was run against
# - severity, some tests have duplicate test id with different severity
# - timestamp, when testssl.sh was run (not when the database entry was created)
UNIQUE_FIELDS = "test_id,host,port,severity,timestamp"

CREATE_FINDINGS_TABLE = f"""
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    test_id TEXT NOT NULL,
    host TEST NOT NULL,
    ip TEXT NOT NULL,
    port INTEGER NOT NULL,
    severity TEXT NOT NULL,
    finding TEXT NOT NULL,
    cve TEXT DEFAULT NULL,
    cwe TEXT DEFAULT NULL,
    timestamp DATETIME NOT NULL,
    UNIQUE({UNIQUE_FIELDS})
);
"""

###
# Email templates
##

HTML_MESSAGE_TEMPLATE = """
<html>
    <head>
        <style>
            table, td, th {{
                border: 1px solid black;
            }}

            td, th {{
                padding: 4px;
                text-align: center;
                max-width: 400px;
            }}
        </style>
    </head>
    <body>
        <table>
            <tr>
                <th>HOST</th>
                <th>ID</th>
                <th>STATE</th>
                <th>SEVERITY</th>
                <th>OLD VALUE</th>
                <th>NEW VALUE</th>
            </tr>
            {diffs}
        </table>
    </body>
</html>
"""

HTML_DIFF_TEMPLATE = """
<tr>
    <td>{host}</td>
    <td>{id}</td>
    <td>{state}</td>
    <td>{severity}</td>
    <td>{old}</td>
    <td>{new}</td>
</tr>
"""

###
# Configure python libraries
##


# Configure sqlite3 timestamp conversion
# See https://docs.python.org/3/library/sqlite3.html#sqlite3-adapter-converter-recipes
def adapt_date_iso(val: datetime.datetime):
    """Adapt datetime.date to ISO 8601 date."""
    return val.isoformat()


sqlite3.register_adapter(datetime.datetime, adapt_date_iso)


# Return sqlite3 rows as dicts
# See https://docs.python.org/3/library/sqlite3.html#how-to-create-and-use-row-factories
def dict_factory(cursor: sqlite3.Cursor, row: sqlite3.Row):
    fields = [column[0] for column in cursor.description]
    return {key: value for key, value in zip(fields, row)}


# Configure logger (more configuration is done in main)
logger = logging.getLogger("testssl-runner")

###
# testssl-runner.py functions
##


@dataclass
class Finding:
    """
    A single finding from a scan on a particular host and time.
    """

    host: str
    timestamp: datetime.datetime
    test_id: str
    ip: str
    port: int
    severity: str
    finding: str
    cve: Union[str, None] = None
    cwe: Union[str, None] = None

    @classmethod
    def from_testssl_log(
        cls, host: str, timestamp: datetime.datetime, entry: dict[str, Any]
    ) -> "Finding":
        """
        Converts a finding from a testssl.sh json output to a Finding object.
        """
        return Finding(
            host=host,
            timestamp=timestamp,
            **{KEY_TO_SQL[key]: val for key, val in entry.items() if key in KEY_TO_SQL},
        )

    def __str__(self):
        """
        Multiline readable represenation of finding for presentation.
        """
        output = f"{self.timestamp} - {self.host}:\n"
        fields_string = "\n".join(
            f"\t{field}: {getattr(self, field)}"
            for field in FINDING_DISPLAY_FIELDS
            if getattr(self, field) is not None
        )
        output += fields_string
        return output

    def __repr__(self):
        """
        Single line short represenation of finding for logging.
        """
        output = f"{self.timestamp}-{self.host}: "
        fields_string = ",".join(
            f"{getattr(self, field)}"
            for field in FINDING_DISPLAY_FIELDS
            if getattr(self, field) is not None
        )
        output += f"{fields_string}"
        return output

    @classmethod
    def get_fields(cls):
        """
        Returns the names of all defined properties in this class.
        """
        return [field.name for field in fields(cls)]


class FindingDiff:
    """
    A change from one finding to another, including the previous and current state
    of a single finding.
    """

    previous: Union[Finding, None]
    current: Union[Finding, None]
    state: Literal["changed", "new", "removed"]

    def __init__(self, previous: Union[Finding, None], current: Union[Finding, None]):
        if previous is None and current is None:
            raise ValueError("One of previous or current must not be None.")
        self.previous = previous
        self.current = current
        if not self.previous:
            self.state = "new"
        elif not self.current:
            self.state = "removed"
        else:
            self.state = "changed"

    def get_test_id(self) -> str:
        """
        Returns the test ID from the current or previous finding.
        """
        if self.current:
            return self.current.test_id
        elif self.previous:
            return self.previous.test_id
        raise ValueError("One of previous or current must not be None.")

    def get_severity(self) -> str:
        """
        Returns the test ID from the current or previous finding.
        """
        if self.current:
            return self.current.severity
        elif self.previous:
            return self.previous.severity
        raise ValueError("One of previous or current must not be None.")

    def __str__(self) -> str:
        """
        Multiline readable represenation of diff for presentation.
        """
        if self.previous is None and self.current is not None:
            return f"\t[{self.state}] {self.current.test_id}\n\t\t-- None\n\t\t++ {self.current.finding}"
        elif self.current is None and self.previous is not None:
            return f"\t[{self.state}] {self.previous.test_id}\n\t\t-- {self.previous.finding}\n\t\t++ None"
        elif self.current and self.previous:
            return f"\t[{self.state}] {self.current.test_id}\n\t\t-- {self.previous.finding}\n\t\t++ {self.current.finding}"
        raise ValueError("One of previous or current must not be None.")

    def __repr__(self) -> str:
        """
        Single line short represenation of diff for logging.
        """
        if self.previous is None and self.current is not None:
            return f"[{self.state}] {self.current.test_id}: -- None ++ {self.current.finding}"
        if self.current is None and self.previous is not None:
            return f"[{self.state}] {self.previous.test_id}: -- {self.previous.finding} ++ None"
        elif self.current and self.previous:
            return f"[{self.state}] {self.current.test_id}: -- {self.previous.finding} ++ {self.current.finding}"
        raise ValueError("One of previous or current must not be None.")


class SequentialFindings:
    """
    Data container representing sequential findings for a host and their timestamps for easy differentiation.
    """

    host: str
    timestamps: list[str]
    findings: list[dict[str, Finding]]

    def __init__(
        self, host: str, timestamps: list[str], findings: list[dict[str, Finding]]
    ):
        self.host = host
        self.timestamps = timestamps
        self.findings = findings


class FindingDB:
    """
    SQLite integration to store and retrieve findings.
    """

    con: sqlite3.Connection

    def __init__(self, db_file: str = "testssl.db"):
        # Connect to databse
        logger.debug(f"Connecting to database {db_file}")
        self.con = sqlite3.connect(db_file)

        # Create the findings table if it doesn't exist
        cur = self.con.cursor()
        cur.execute(CREATE_FINDINGS_TABLE)

    def __enter__(self):
        # Provide the database connection when a context block starts
        return self

    def __exit__(
        self,
        _exc_type: Union[type[BaseException], None],
        _exc_value: Union[BaseException, None],
        _traceback: Union[TracebackType, None],
    ):
        # Close the connection to the database when a context block ends
        self.close()

    def commit_findings(self, findings: list[Finding]):
        """
        Inserts all provided findings into the database.

        """
        if len(findings) == 0:
            logger.warning("No findings to commit to database")
            return

        cur = self.con.cursor()

        logger.debug(f"Adding {len(findings)} findings to database.")

        # Get the name of all fields in the dataclass for Findings
        keys = Finding.get_fields()
        # Generate the fields section of the SQL statement
        sql_fields = ",".join(keys)
        # Generate the parameterized SQL placeholders for the values
        placeholders = ",".join(f":{key}" for key in keys)
        # Generate a list of values for each finding for insertion
        parameters = [asdict(finding) for finding in findings]
        # Insert findings into database, do nothing on duplicate entries
        cur.executemany(
            f"""
            INSERT INTO findings ({sql_fields}) VALUES ({placeholders})
            ON CONFLICT({UNIQUE_FIELDS}) DO NOTHING;
            """,
            parameters,
        )
        # Inserts are transactions by default, commit transaction
        self.con.commit()

    def get_last_findings(
        self, limit: int = 2, offset: int = 0
    ) -> list[SequentialFindings]:
        """
        Returns all entries from the n (limit) most recently timestamped findings per host.
        Alternatively offset to older entries by the offset parameter.
        """
        cur = self.con.cursor()

        # Get a list of all hosts so they can be searched individually
        hosts = [
            host[0]
            for host in cur.execute("SELECT DISTINCT(host) FROM findings;").fetchall()
        ]

        logger.debug(f"Found {len(hosts)} hosts to fetch findings from.")

        # Generate the column selection for the SQL statement
        columns = ",".join(Finding.get_fields())

        # The findings will be grouped by <host>_p<port> and unique types of findings.
        # The findings themselves are keyed by timestamp to more easily track findings
        # which have disappeared between scans.
        findings: list[SequentialFindings] = []

        # Retrieve the findings from the database
        for host in hosts:
            # Temporarily group findings by a uniquely identifying string for type of test
            host_findings: dict[str, dict[str, Finding]] = {}
            host_timestamps: set[str] = set()

            # Find the <limit> most recent (offset by <offset>) timestamp for this host and
            # retrieve all findings with those timestamps.
            res = cur.execute(
                f"""
                SELECT {columns} FROM findings WHERE timestamp IN (
                    SELECT DISTINCT(timestamp) FROM findings WHERE host=? ORDER BY timestamp DESC LIMIT ? OFFSET ?
                ) ORDER BY timestamp ASC;
                """,
                (host, limit, offset),
            )

            # Output rows as dictionaries instead of lists
            res.row_factory = dict_factory

            # Populate findings object
            for line in res:
                # Store all unique timestamps
                host_timestamps.add(line["timestamp"])
                # Group results by test_id + host + port + severity
                target = f"{line['test_id']}:{line['host']}:{line['port']}:{line['severity']}"
                # Create the grouped target if it doesn't exist
                target_findings = host_findings.setdefault(target, {})
                # Add the findings to the group
                target_findings[line["timestamp"]] = Finding(**line)
            # Add the findings without the identifier to the final findings dict
            findings.append(
                SequentialFindings(
                    host, list(host_timestamps), list(host_findings.values())
                )
            )

            logger.debug(f"Fetched {len(host_findings)} findings for {host}.")

        return findings

    def close(self):
        logger.debug("Closing connection to database.")
        self.con.close()


def get_findings_from_testssl_json_logs(
    path: Union[str, Path] = Path("./logs"),
) -> list[Finding]:
    """
    Scans the output directory for findings from all JSON files matching the
    expected file name pattern.
    """
    # Ensure the path is a Path object
    path = Path(path)

    # Check if the tmp directory actually exists
    if not path.exists() and path.is_dir():
        raise FileNotFoundError("No such directory: %s", path)

    # Parse json log files
    outputs: list[Finding] = []
    for file_path in path.glob("*.json"):
        # Check if the file name matches the expected pattern (<host>_p<port>-YYYYMMDD-hhmm.json)
        # file_path.stem returns the file name without the extension
        match = re.match(r"^(.*_p\d+)-(\d+-\d+)$", file_path.stem)

        # Skip the file if it's not a match
        if not match:
            continue

        # Extract the host and timestamp from the file name
        (host, timestamp) = match.groups()
        # Parse the timestamp into a datetime object
        timestamp = datetime.datetime.strptime(timestamp, "%Y%m%d-%H%M")
        # Read the contents of the file
        with file_path.open("r") as f:
            log = json.load(f)
            # Create Finding objects for every finding in the json log file
            for entry in log:
                outputs.append(Finding.from_testssl_log(host, timestamp, entry))

    logger.debug(f"Gathered {len(outputs)} from testssl.sh output.")

    return outputs


def get_diffs(
    db: FindingDB, limit: int = 2, offset: int = 0
) -> dict[str, list[FindingDiff]]:
    """
    Retrieves the 2 most recent scans for every host and compares them.
    Returns diffs per host and port.
    """
    # Validate input
    if type(limit) is not int:
        raise ValueError(f"Invalid offset: {offset}")
    if type(offset) is not int:
        raise ValueError(f"Invalid offset: {offset}")

    # Fetch the requested findings from the database
    findings = db.get_last_findings(limit, offset)

    diffs: dict[str, list[FindingDiff]] = {}
    for host_findings in findings:
        host_diffs: list[FindingDiff] = []

        # Track count of new/removed/changed for logging
        changed_count = 0
        new_count = 0
        removed_count = 0

        for target_findings in host_findings.findings:
            # Keep track of the previous finding to detect change
            previous = None
            finding: Union[Finding, None] = None

            # If there's only a single finding, the finding is new
            if len(target_findings) == 1:
                new_count += 1
                finding = list(target_findings.values())[0]
                host_diffs.append(FindingDiff(None, finding))
                continue

            # Loop over timestamps to be able to check if entries are new
            for i, timestamp in enumerate(host_findings.timestamps):
                # Get the finding with the currently checked timestamp
                finding = target_findings.get(timestamp)
                # Filter out findings that are likely to change often
                if finding and finding.test_id in IGNORED_CHANGES:
                    break
                # This finding disappeared since the last scan
                if finding is None and previous is not None:
                    removed_count += 1
                    host_diffs.append(FindingDiff(previous, finding))
                # This finding is new since the last scan
                if i > 0 and previous is None and finding is not None:
                    new_count += 1
                    host_diffs.append(FindingDiff(previous, finding))
                # This finding has changed since the last scan
                if previous and finding:
                    if finding.finding != previous.finding:
                        changed_count += 1
                        host_diffs.append(FindingDiff(previous, finding))
                # Update previous for next iteration
                previous = finding

        # Only add diffs if there actually are any to avoid empty lists
        if host_diffs:
            logger.debug(
                f"Found diffs for {host_findings.host}: {changed_count} changed, {new_count} new, {removed_count} removed."
            )
            diffs[host_findings.host] = host_diffs
        else:
            logger.debug(f"No diffs found for {host_findings.host}.")

    return diffs


def format_email(diffs: dict[str, list[FindingDiff]]) -> str:
    output = ""
    return output

def output_mail(diffs: dict[str, list[FindingDiff]], smtp_config: Any, smtp_ssl_config: Any):
    # Format changed findings as HTML output
    diffs_html: str = ""
    for host, host_diffs in diffs.items():
        for diff in host_diffs:
            old_value = "None"
            new_value = "None"
            if diff.previous:
                old_value = diff.previous.finding
            if diff.current:
                new_value = diff.current.finding
            fields: dict[str, str] = {
                "host": host,
                "id": diff.get_test_id(),
                "state": diff.state,
                "severity": diff.get_severity(),
                "old": old_value,
                "new": new_value,
            }
            diffs_html += HTML_DIFF_TEMPLATE.format(**fields)
    output = HTML_MESSAGE_TEMPLATE.format(diffs=diffs_html)

    # Local function to send mail depending on SMTP/SMTPS config
    def send_mail(smtp: SMTP, mail_config: dict[str, Any]):
        message_config = mail_config.get("message", {})
        login_config = mail_config.get("login", None)
        receivers = mail_config.get("receivers", [])
        if mail_config.get("starttls", False):
            context = ssl.create_default_context()
            smtp.starttls(context=context)
        if login_config:
            logger.debug("Authenticating with SMTP server.")
            smtp.login(**login_config)
        for receiver in receivers:
            msg = MIMEText(output, "html")
            from_address = message_config.get("from", "testssl-monitor@localhost")
            to_address = receiver
            msg["Subject"] = message_config.get("subject", "testssl-monitor")
            msg["from"] = from_address
            msg["to"] = to_address
            smtp.sendmail(from_address, to_address, msg.as_string())

    try:
        # Send e-mail notifying changes
        if smtp_ssl_config:
            logger.debug("Sending notification e-mail using SMTP_SSL class")
            with SMTP_SSL(**smtp_ssl_config["server"]) as smtp_ssl:
                send_mail(smtp_ssl, smtp_ssl_config)
        elif smtp_config:
            logger.debug("Sending notification e-mail using SMTP class.")
            with SMTP(**smtp_config["server"]) as smtp:
                send_mail(smtp, smtp_config)
        else:
            logger.error('No SMTP config found, use "smtp" or "smtp_ssl" in config file.')
    except Exception as e:
        logger.error('Failed to send output email: %s', e)

def main():
    # Configure available command line arguments for this script
    parser = argparse.ArgumentParser(SCRIPT_NAME)
    parser.add_argument("-c", "--config", default="config.json")
    parser.add_argument("-d", "--db-file", default="testssl-monitor.db")
    parser.add_argument("-j", "--json-tmp-dir", default="/tmp/testssl-monitor/")
    parser.add_argument(
        "-o", "--offset", default=0, help="Offset to check diffs from earlier scans"
    )
    parser.add_argument(
        "-l", "--limit", default=2, help="Limit to diff more than two scans"
    )
    parser.add_argument("-v", "--verbose", action="count", default=0)
    parser.add_argument(
        "-n",
        "--notify-only",
        action="store_true",
        default=False,
        help="Only run the notify step (no scan)",
    )

    # Run argument parser to extract command line arguments
    args = parser.parse_args()

    # Read configuration file
    with open(args.config) as f:
        config = json.load(f)

    # Extract log entries
    log_config: dict[str, Any] = config.get("logging", {})
    testssl_config = config.get("testssl", {})
    smtp_config = config.get("smtp", None)
    smtp_ssl_config = config.get("smtp_ssl", None)
    notify_filter_config = config.get("notify_filter", {})

    # Use log level from config file or ERROR (40) if not --verbose
    log_level = LOG_LEVELS_MAP.get(log_config.get("level", "").upper(), logging.ERROR)

    ## Apply log levels from --verbose flag
    if args.verbose == 1:
        log_level = logging.CRITICAL  # 50
    elif args.verbose == 2:
        log_level = logging.ERROR  # 40
    elif args.verbose == 3:
        log_level = logging.WARNING  # 30
    elif args.verbose == 4:
        log_level = logging.INFO  # 20
    elif args.verbose >= 5:
        log_level = logging.DEBUG  # 10

    # Merge config log options with script log options
    log_config = {**log_config, "level": log_level}

    # Set logging configuration
    logging.basicConfig(**log_config)

    # Check if testssl.sh is installed
    program_name = None
    for name in TESTSSL_NAMES:
        program_name = shutil.which(name)
        if program_name is not None:
            break
    if program_name is None:
        logger.critical("testssl.sh is not installed")
        sys.exit(1)

    if not args.notify_only:
        # Compile arguments for testssl.sh
        testssl_args: list[str] = testssl_config.get("args", [])

        # Check for conflicting arguments for testssl.sh
        for arg in testssl_args:
            for reserved_arg_pattern in RESERVED_TESTSSL_ARGS:
                if re.match(reserved_arg_pattern, str(arg)):
                    logger.critical(f"Argument reserved by testssl-monitor: {arg}")
                    sys.exit(1)

        # Add required testssl arguments for this script
        testssl_args = [*testssl_args, f"--jsonfile={args.json_tmp_dir}"]

        # Make sure output directory exists
        try:
            logging.info(
                f"Creating json tmp dir for testssl.sh output: {args.json_tmp_dir}"
            )
            json_tmp_dir = Path(args.json_tmp_dir)
            if not json_tmp_dir.exists():
                json_tmp_dir.mkdir(0o711, True)
        except Exception as e:
            logger.critical("Failed to create json tmp dir: %s", e)
            sys.exit(1)

        # Run testssl.sh
        try:
            logging.info(f"Running testssl.sh {' '.join(testssl_args)}")
            subprocess.run(
                [program_name, *testssl_args],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        except subprocess.SubprocessError as e:
            logger.critical("Failed to run testssl.sh: %s", e)
            sys.exit(1)

        # Retrieve findings from temporary json files
        try:
            logger.info("Getting findings from testssl.sh output files.")
            findings = get_findings_from_testssl_json_logs(args.json_tmp_dir)
        except (FileNotFoundError, PermissionError) as e:
            logger.critical("Could not access json tmp dir: %s", e)
            sys.exit(1)

        # Exit if testssl.sh didn't output the expected files
        if not findings:
            logger.critical("No findings detected.")
            sys.exit(1)

        # Remove temporary json files output by testssl.sh
        try:
            logger.info("Removing testssl.sh temporary output directory.")
            for file in json_tmp_dir.glob("*.json"):
                file.unlink()
            json_tmp_dir.rmdir()
        except Exception as e:
            logger.error("Failed to remove temporary json files form testssl.sh: %s", e)

        try:
            # Connect to sqlite database, create it if it doesn't exist.
            with FindingDB(args.db_file) as db:
                # Commit findings to the sqlite database
                try:
                    logger.info(f"Committing findings to database: {args.db_file}.")
                    db.commit_findings(findings)
                except sqlite3.DatabaseError as e:
                    logger.critical("Failed to submit findings to database: %s", e)
                    sys.exit(1)
        except sqlite3.DatabaseError as e:
            logger.critical("Failed to connect to database: %s", e)
            sys.exit(1)

    try:
        # Connect to sqlite database, create it if it doesn't exist.
        with FindingDB(args.db_file) as db:
            # Find changes between scans
            try:
                logger.info("Getting diffs.")
                diffs = get_diffs(db)
            except sqlite3.DatabaseError as e:
                logger.critical("Failed to retrieve scans from database: %s", e)
                sys.exit(1)
    except sqlite3.DatabaseError as e:
        logger.critical("Failed to connect to database: %s", e)
        sys.exit(1)

    # Get notify filters for test ids from config
    whitelist = notify_filter_config.get("mode", "whitelist") != "blacklist"
    filters = notify_filter_config.get("test_ids", [])
    states = notify_filter_config.get("states", ["changed"])
    severity = notify_filter_config.get("severity", None)

    # Filter changes based on config
    filtered_diffs: dict[str, list[FindingDiff]] = {}
    for host, host_diffs in diffs.items():
        filtered_diffs[host] = [
            diff
            for diff in host_diffs
            # Filter changed/new/removed
            if diff.state in states
            and (
                # Check whitelist
                (whitelist and diff.get_test_id() in filters)
                # Check blacklist
                or (not whitelist and diff.get_test_id() not in filters)
            )
            and (
                # Filter severities if filter exists
                severity and diff.get_severity() in severity or True
            )
        ]

    if len(filtered_diffs) == 0:
        logger.info("No diffs found, skipping notify.")
        sys.exit()

    output_mail(filtered_diffs, smtp_config, smtp_ssl_config)

if __name__ == "__main__":
    main()
