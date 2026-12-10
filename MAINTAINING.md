# Maintaining and publishing

## First-time setup on GitHub

1. Create a **public** repository named `log-pseudonymizer` and push this folder to the `main` branch.
2. In this folder, replace `YOUR-USERNAME` with your GitHub user name. It appears in `README.md`.
3. **Settings → Pages:** set the source to *Deploy from a branch*, branch `main`, folder `/ (root)`. The page appears at `https://<user>.github.io/log-pseudonymizer/` after a minute.
4. **Settings → Code security (Advanced Security):** turn on *Private vulnerability reporting*, *Dependabot alerts* and *Dependabot security updates*.
5. **Settings → Rules → Rulesets:** protect `main`. Require a pull request and require the *CI* check to pass, so nobody can push a changed page without it being tested.
6. **Your account:** use a passkey or two-factor authentication. Someone who gets into the account could publish a version that steals logs, so this matters more than anything else here.
7. In the repository's **About** box, set the website to the Pages address and add topics such as `siem`, `pseudonymization`, `log-analysis`, `llm`, `privacy`, `soc`.

## Making a change

1. Edit files in `src/`. Never edit `index.html` by hand.
2. Rebuild and test:

   ```sh
   node build.js
   node tests/test.js
   node tests/browser.test.js   # needs Playwright, see README
   ```

3. Commit `src/`, `index.html` and `SHA256SUMS.txt` together. CI fails if `index.html` does not match `src/`.

## Releasing a version

1. Raise `version` in `package.json` (for example `1.0.1`) and add an entry to `CHANGELOG.md`.
2. Run `node build.js`, commit and push to `main`.
3. Tag the release and push the tag:

   ```sh
   git tag v1.0.1
   git push origin v1.0.1
   ```

   Use `git tag -s` instead to sign the tag if you have signing set up.

4. The *Release* workflow then:
   - builds the page from the tagged source
   - runs the tests
   - creates `log-pseudonymizer.html` and `SHA256SUMS.txt`
   - adds a signed build provenance attestation
   - publishes the GitHub release
5. Post the release link and its SHA-256 when you announce it, so people can check their copy.

## Answering a security report

Reports arrive in the **Security** tab under *Advisories*. Work on the fix in the private advisory, release it, then publish the advisory.
