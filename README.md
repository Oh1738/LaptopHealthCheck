# Laptop Health Check

A **read-only** health check for Windows 10/11 laptops, written in Windows PowerShell 5.1 with no extra
modules. It collects the facts a service desk usually asks for, rates them, and writes a one-page HTML report.
An optional AI step explains the results in plain English.

The script decides every status from fixed thresholds. The AI only explains, and it is optional:
**no API key is needed to run the tool.**

![Example report built from fake demo data](docs/demo-report.png)

*The `-Demo` report: fake data, not a real computer.*

## Run it

Open PowerShell in this folder:

```powershell
# Fake data, nothing read from this PC, nothing sent
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\HealthCheck.ps1 -Demo -NoAI

# This PC, fully local
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\HealthCheck.ps1 -NoAI

# This PC, with the optional AI summary (shows what will be sent and asks Y/N first)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\HealthCheck.ps1

# Tests
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Test-HealthCheck.ps1
```

`-ExecutionPolicy Bypass` applies to that one PowerShell process. The system policy is not changed.
No admin rights are needed. Reports go to `.\reports`. A real run usually takes under a minute.

## What it checks

| Check | Warning | Critical |
|---|---|---|
| Free space, per fixed drive | under 15% | under 5% |
| Uptime | over 7 days | - |
| Memory used (plus top 5 apps) | over 85% | over 95% |
| CPU load, average of 5 samples | over 80% | over 95% |
| Network adapter, IP, gateway, DNS, internet | gateway ignores ping, DNS only partly working | that step is broken |
| Windows updates | pending, or no scan for 14 days | - |
| Pending restart | restart waiting | - |
| Defender | - | off with no other antivirus |
| Virus definitions | over 3 days old | over 7 days old |
| Firewall, per profile | - | off |
| Battery | health under 70%, or under 15% charge unplugged | health under 50% |
| System log, last 24 h | 10+ error/critical events, or 1+ critical | 50+ events, or 3+ critical |

Statuses are **OK, Warning, Critical, Skipped**. All thresholds are in one block at the top of
`HealthCheck.ps1`. A check that fails is marked Skipped and the others carry on; if Windows refuses access,
it says `Skipped (needs admin)`.

## AI summary (optional)

1. Create an API key in the Claude Console (API use is billed there). Copy `.env.example` to `.env` and put
   the key after `ANTHROPIC_API_KEY=`, or set it as an environment variable. The key is never printed, and
   `.env` is in `.gitignore`.
2. Run without `-NoAI`. The script shows the exact request and waits for `Y`.

It returns a 2-sentence summary for the user, a technical summary for IT, and 3 next steps, safest first.
The model is set in `$Model` at the top (`claude-haiku-5-5`). One run is a very small request.

**Privacy.** Only one short line per check is sent: status, name, value and details. Before sending, the
computer name, user name, domain, Wi-Fi name, serial numbers, IP and MAC addresses are replaced with tags such
as `[COMPUTER]`. Event log messages are never collected, only source names and counts. Redaction works on
known values and patterns, so it cannot promise to catch everything. Read the preview before typing `Y`.
Names of running apps and pending updates are included.

**No key or no internet:** the report is still written, with a one-line reason instead of the AI section.

## Safety: what "read-only" means here

- It changes no settings, stops no processes, deletes nothing, installs nothing and restarts nothing.
- It writes one thing: a new HTML report (creating the `reports` folder if needed).
- `Test-HealthCheck.ps1` parses the script and fails if it uses any command that is not on a reviewed list,
  or calls methods such as `Delete`, `Kill` or `Install`. This is a static check, not a formal proof.

Things it does that you might notice:

- The network checks ping your gateway, look up `www.microsoft.com`, and connect to `1.1.1.1` or `8.8.8.8`
  on port 443. If both fail, it requests Microsoft's connectivity test page.
- Asking about updates can wake the Windows Update service, as opening Settings would.
- The update search runs in a helper PowerShell process. If it takes over 90 seconds, the helper ends itself.

## Limitations

- A snapshot, not monitoring. It cannot see a fault that happened and went away, apart from System log counts.
- Thresholds are sensible defaults that I chose, not vendor standards.
- It counts log errors but does not interpret them. Some errors are normal background noise.
- Updates come from Windows' last scan; it does not start a new one. A search that times out can make the next
  one slow for a few minutes.
- Pending restart looks at two common registry flags, not every possible one.
- With third-party antivirus it sees that one is on, but not whether its definitions are current.
  Third-party firewalls are not detected.
- Battery health depends on what the battery driver reports, and only the first battery is read.
- Network tests use IPv4, and some networks block ping or direct connections.
- The report holds real details (computer name, IP address, network name). Do not post real reports publicly.
  Use `-Demo` for screenshots.
- Tested on one Windows 11 laptop with a standard account. Not yet tested on Windows 10, a domain-joined PC,
  non-English Windows or an elevated prompt.
- The AI call is tested against a fake API only.

## Files

| File | Purpose |
|---|---|
| `HealthCheck.ps1` | The tool: settings, collect, judge, redact, report |
| `demo_data.json` | Fake laptop with several problems, used by `-Demo` |
| `Test-HealthCheck.ps1` | Thresholds, redaction, error handling, fake API, read-only audit |
| `.env.example`, `.gitignore` | Key template; keeps `.env` and reports out of Git |
