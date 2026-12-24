# Log Pseudonymizer

Replace the names, computers and addresses in SIEM logs with consistent stand-ins before you share them or paste them into an AI chat. Then put the real names back into the AI's answer.

Everything runs in your browser. It works offline, needs no install and collects no data.

![A Rapid7 InsightIDR export, ready to paste into an AI chat](docs/screenshot-quick.png)

## Use it

- **Online:** https://H4xor-hash.github.io/log-pseudonymizer/
- **Offline (recommended for client data):** download `log-pseudonymizer.html` from the [latest release](../../releases/latest), [check it](#check-your-download), and open it in your browser.

The page is a single HTML file with no outside dependencies, so the downloaded copy works on a laptop where you cannot install anything or run a server.

## How it works

1. **Drop a log.** The names are hidden right away, with no settings to choose.
2. **Copy for AI chat.** One button copies the pseudonymized log, with a short explanation of the stand-ins for the AI. Paste it into the chat.
3. **Put real names back.** Paste the AI's answer. Every stand-in turns back into the real value, including inside queries you can run in your SIEM.

Before you paste, look through a few records under "Before and after". The field choices are automatic guesses.

It reads a JSON array, one JSON record per line, or a single export document from Rapid7 InsightIDR, Elastic, Wazuh, Microsoft Sentinel, AWS CloudTrail and others. Gzipped and UTF-16 files work too.

Real names can be put back as long as the tab stays open. To do it later, save the **swap list** and keep it private.

The same value always gets the same stand-in, so you can still follow one user, computer or address across events. Load the swap list next time to get the same stand-ins again.

![Putting the real names back into an AI answer](docs/screenshot-restore.png)

## Adjust (optional)

The defaults work for most logs. If something was missed, or hidden that should stay readable, choose **Adjust fields and settings** on the result screen:

- **Settings:** add your organisation's domains and company names, pick how IP addresses look, and add descriptions for the AI. Without your domains, every domain name is hidden, including an attacker's. With them, outside domains stay readable.
- **Check the fields:** each field got a first guess, which you can change:
  - **Swap:** replace the value with a stand-in.
  - **Clean:** keep the text, but replace the names, addresses and passwords found inside it.
  - **Keep:** leave it as it is.
  - **Remove:** delete the field.

Then create the copy again. Settings are not stored in the browser. The swap list holds them, so loading it next time brings them back.

![Checking the fields of a Rapid7 InsightIDR export](docs/screenshot-fields.png)

## What gets replaced

| Value | Example | Stand-in |
|---|---|---|
| User account | `r.velnik` | `user-001` (`user-adm-001` for an admin account, `user-svc-001` for a service account) |
| Computer | `dc01.corp.local` | `host-dc-001.domain-001` |
| Domain | `CORP` | `domain-002` |
| Internal IPv4 | `10.47.5.17` | `ip-int-01.5.17` (the last two numbers stay, so subnets are easy to spot) |
| Public IPv4 | `152.78.124.121` | `ip-ext-01.124.121` |
| IPv6 | `fe80::84d1:2cff:fe67:a90b` | `ip6-int-001` |
| MAC address | `8e:3d:51:a0:4f:c6` | `mac-001` |
| Windows SID | `S-1-5-21-…-1104` | `sid-001-1104` (the RID stays: 500 is Administrator, 512 is Domain Admins) |
| Email | `t.ondraso@company.example` | `user-002@domain-003` |
| AD organisational unit | `OU=Finance` | `OU=ou-001` |
| Rapid7 resource name | `rrn:uba:eu:<org-id>:user:…` | `id-001` |
| Password or token | `password=Winter2026!` | `password=[REMOVED]` |
| Encoded PowerShell | `-enc SQBFAFgA…` | `-enc [decoded: …]`, with the decoded command pseudonymized too |

Inside free text, the tool finds:
- every value it has already swapped elsewhere
- IP, MAC and email addresses
- `DOMAIN\user`, profile folders (`C:\Users\…`, `/home/…`) and `\\server` shares
- SIDs and distinguished names (`CN=…,OU=…,DC=…`)
- Windows event message labels (`Account Name: …`), event XML and `key=value` pairs such as CEF
- names under your organisation's domains, and JSON written inside text fields

Some values are left readable on purpose:
- built-in accounts and groups such as `SYSTEM`, `root` or `Domain Admins`
- account names that imitate built-in accounts, such as `adminstrator`, because they are clues
- optionally, public IP addresses and domains outside your organisation, so attacker infrastructure stays visible

## Privacy and security

- **No data collection.** There are no analytics, cookies, browser storage, remote scripts, fonts or images.
- **No network access.** The page contains a Content Security Policy (`default-src 'none'`) that blocks every network connection, so even a bug cannot send your log anywhere.
- **Check it yourself.** Open your browser's developer tools on the Network tab while you use it, or switch off the network. The tool keeps working.
- **Hosting.** The online version is served by GitHub Pages. GitHub records visitor IP addresses for security purposes, as described in the [GitHub documentation](https://docs.github.com/en/pages/getting-started-with-github-pages/what-is-github-pages). Your log files are never sent to GitHub or anywhere else. To avoid even that, use the downloaded file.
- **The swap list is sensitive.** It turns the stand-ins back into real names. Keep it as private as the original log and never send it together with the pseudonymized file.

More detail: [PRIVACY.md](PRIVACY.md) and [SECURITY.md](SECURITY.md).

## Check your download

Each release is built from the tagged source by GitHub Actions, with a checksum and a signed build provenance attestation.

```sh
# The file matches the published checksum
sha256sum -c SHA256SUMS.txt

# The file was built by this repository's release workflow (needs the GitHub CLI)
gh attestation verify log-pseudonymizer.html --repo H4xor-hash/log-pseudonymizer
```

On Windows, `Get-FileHash log-pseudonymizer.html` shows the SHA-256 to compare.

The file is not minified. You can read every line of it in a text editor.

## Limits

- **This is pseudonymization, not anonymization.** Whoever holds the swap list can reverse it. Under the GDPR, pseudonymized data that can be linked back to a person is still personal data. Use an AI service your organisation has approved and has a data processing agreement with. This is not legal advice.
- **Names in plain sentences can be missed.** The tool cannot recognise a person's name or a street address written in plain text unless it also appears in a field set to Swap, under your organisation's names, or in the extra words list.
- **Combinations can identify.** Rare details, such as an exact timestamp next to an unusual file path, can still point to a person. Look through a few records under "Before and after" before you share a file.
- **Size.** Browsers can read files up to about 400 MB. Split larger exports and load the swap list from the first part before you do the others.
- **Browsers.** Tested in Chrome.

## For security teams that use AI on logs

1. Use the downloaded file, or the online version on a device you trust.
2. For the best result, add your organisation's and your client's domains under **Adjust fields and settings**. Every host name under them is hidden, also in URLs and text, and outside domains stay readable.
3. Use **Copy for AI chat**. It puts the **context** before the log, which tells the AI what the stand-ins mean, including role tags and your descriptions. If a log is too large to copy, attach the downloaded file and paste the context.
4. Keep the swap list on your own system. Use **Put real names back** for the answer.

## Development

The source is in `src/`. `build.js` puts it together into the single file `index.html`.

```sh
node build.js        # builds index.html and SHA256SUMS.txt (no dependencies)
node tests/test.js   # engine tests (no dependencies)

# browser tests (optional, needs Playwright)
npm install --no-save playwright
npx playwright install chromium
node tests/browser.test.js
```

| Path | What it is |
|---|---|
| `src/core.js` | The engine: field guesses, detection, stand-ins, putting names back. No DOM, no network. |
| `src/ui.js` | The page. Log content is always inserted as text, never as HTML. |
| `src/style.css`, `src/template.html` | Layout and styles. |
| `index.html` | The built page, served by GitHub Pages. Rebuild it after every change in `src/`. |
| `tests/` | Engine tests, browser tests and a benchmark. |
| `examples/` | A sample Rapid7 export with invented data, and an example context file. |

CI rebuilds `index.html` on every push and fails if it does not match the committed file, so the published page always matches the source.

## Reporting a problem

- **Security issues:** please report them privately, as described in [SECURITY.md](SECURITY.md).
- **Missed values and other bugs:** open an issue with a made-up example. Never post real logs.

## License

[MIT](LICENSE)
