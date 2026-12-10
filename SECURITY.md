# Security policy

People use this tool on sensitive logs, so security reports are welcome and taken seriously.

## Reporting a vulnerability

Please do not open a public issue. Report it privately instead:

1. Open the **Security** tab of this repository.
2. Choose **Report a vulnerability**.
3. Describe the problem with a made-up example. Never include real log data.

You will get an answer as soon as possible. Once a fix is released, the report can be published with credit to you, if you want.

## What to report

- Any way the page could send data off the device: a network request, a link, a form, an embedded resource.
- Script injection: log content, field names or swap list content that runs as code or changes the page.
- Values that should be replaced but are not, for example a user name that survives in a Clean field. Please include a small invented example.
- Ways to recover the real values from the pseudonymized output without the swap list, other than by guessing from context.
- Problems in the release process, such as a release file that does not match the source.

## Supported versions

Only the latest release gets fixes. Download a new copy when a new version comes out.

## Threat model

The tool **protects against** accidentally disclosing identifying values (user names, computer names, domains, IP and MAC addresses, SIDs, email addresses, secrets) when sharing logs with an AI service or another third party.

The tool **does not protect against**:

- **A compromised device or browser.** Anything on the device can read the file you open.
- **A modified copy of the page.** Check downloads against the published checksum and attestation (see the README). The built-in Content Security Policy blocks network access, but someone who modifies the file can also remove it.
- **Re-identification from context.** An exact timestamp, an unusual path or rare behaviour can still point to a person.
- **Values the tool does not know about,** such as a person's name in a plain sentence that appears in no field set to Swap. Add such words under Settings, then Advanced.
- **Leaking the swap list.** It reverses the pseudonymization.

## How the page is built to be safe

- **One self-contained file.** No dependencies, no build-time packages, no minification.
- **Content Security Policy.** `default-src 'none'` blocks every network connection, remote script, font, image and form submission.
- **Untrusted data is never treated as HTML.** All log content, field names and file names are inserted with `textContent`. The before-and-after preview escapes everything and adds only its own `<mark>` and `<del>` tags.
- **No browser storage.** Nothing is written to cookies, `localStorage` or IndexedDB.
- **CSV export is safe for spreadsheets.** Values that start with `=`, `+`, `-` or `@` are prefixed, so a spreadsheet does not run them as formulas.
- **Releases are built in public.** GitHub Actions builds each release from the tagged source and attaches a SHA-256 checksum and a signed build provenance attestation.
