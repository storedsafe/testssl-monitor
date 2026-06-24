# TestSSL Monitor

Monitors changes in output from testssl.sh.

## Requirements

Requires testssl.sh to be installed and in your PATH as `testssl` or `testssl.sh`.

## Configuration

The configuration is by default read from `config.json`.

See `config.example.json` or [Example configuration](#example-configuration) for a sample configuration file.

### Description


It may contain the following fields:

- `testssl`
  - `args`
    - Arguments to be passed to testssl.sh, include your test hosts here.
- `smtp` or `smtp_ssl` (for SMTPS port 465)
  - `server`
    - See SMTP class in [python docs](https://docs.python.org/3/library/smtplib.html#smtplib.SMTP).
    - Passed directly to SMTP or SMTP_SSL constructor.
    - `host` and `port` fields can be specified here.
  - `login`
    - See SMTP.login method in [python docs](https://docs.python.org/3/library/smtplib.html#smtplib.SMTP.login).
    - Passed directly to SMTP.login
    - `user` and `password` fields can be specified here.
  - `starttls` - Set to **true** to use STARTTLS.
  - `message`
    - `from`
      - The address notification e-mails should be sent from.
    - `subject`
      - The subject line of notification e-mails.
  - `receivers`
    - List of e-mail addresses that should receive notifications.
- `logging`
  - See logging.basicConfig in [python docs](https://docs.python.org/3/library/logging.html#logging.basicConfig).
  - Passed directly to logging.basicConfig
  - The `level` field may be overridden with command line arguments (`-v` or `--verbose`).
  - `format`, `level` or `filename` for example may be specified here.
  - `level` uses the string representations for [logging levels](https://docs.python.org/3/library/logging.html#levels).
    - `DEBUG`
    - `INFO`
    - `WARNING`
    - `ERROR`
    - `CRITICAL`
- `notify_filter`
  - `mode`
    - **whitelist** or **blacklist**
  - `test_ids`
    - List of testssl.sh test IDs that should be included/excluded (see *mode*).
  - `states`
    - List of states that should be included in notifications.
    - **changed**: A finding has changed its value since the previous scan.
    - **new**: A finding has appeared that didn't exist in the previous scan.
    - **removed**: A finding has disappeared since the previous scan.
  - `severity`
    - List of severities that should be included in notifications.
  
### Example configuration

The following example uses the **--file** flag to specify hosts. The *testssl.sh* script will be run once for every line in this file, using the line as extra command line arguments. Providing a convenient way to specify multiple hosts with extra arguments for particular hosts such as mail servers.

```json
{
  "testssl": {
    "args": ["--file=infile.txt", "--mode=parallel"]
  },
  "smtp": {
    "server": {
      "host": "smtp.example.com",
      "port": "587"
    },
    "starttls": true,
    "login": {
      "user": "testssl-monitor@example.com",
      "password": "testssl-monitor-password"
    },
    "message": {
      "from": "testssl-runner@example.com",
      "subject": "TestSSL Monitor - Changes detected"
    },
    "receivers": ["oscar@xpd.se"]
  },
  "logging": {
    "format": "%(message)s",
    "level": "INFO"
  },
  "notify_filter": {
    "mode": "whitelist",
    "test_ids": [],
    "states": ["changed", "new"],
    "severity": ["WARN", "HIGH", "CRITICAL"]
  }
}

```
