# Chrome Web Store listing: ready to copy

## Name
Probeon Trust Check

## Short description (limit 132 characters)
Checks the websites you open and warns you about phishing, with most checks done privately on your device.

## Detailed description
Probeon Trust Check tells you at a glance if the website you are on looks safe or like phishing.

How it works
- A small badge on the toolbar icon: OK (likely safe), ! (be careful), X (likely phishing), ? (not enough information).
- Popular websites and addresses already reported as phishing are checked on your computer. Nothing is sent anywhere.
- Other websites are checked by looking at the site's name, how old the domain is, its certificate, and whether the name imitates a well-known brand.
- Pages that ask for a password are examined inside your browser to see if they pretend to be a bank, an email service or a shop that they are not.
- On a likely phishing page, a red bar warns you and lets you leave with one click.

Your privacy
- Only the website's name is ever sent to the Probeon server, never the page you are on, what you type, or your passwords.
- No ads, no selling of data, no tracking profile.

You are in control
- Pause Probeon at any time.
- Mark a website as trusted.
- Tell us about mistakes with "Report a mistake".

Please note: Probeon reduces risk but cannot guarantee that a website is safe. New phishing sites may not be detected, and sometimes a safe site is flagged. Stay careful with passwords and payments.

Data sources: the OpenPhish community feed (reported phishing addresses) and the Tranco list (website popularity ranking).

## Category
Productivity (or Privacy & Security, if offered)

## Single purpose (the store asks for this)
Warn users when the website they are visiting looks like a phishing site.

## Permission justifications (paste each into the matching field)

**host permissions (all http and https sites)**
Probeon must run on the pages the user visits to (1) read the page's own address, (2) look at whether the page asks for a password and which brand it claims to be, and (3) show a warning bar on a dangerous page. The same access lets the extension contact its own server for sites it cannot judge locally.

**storage**
Stores the user's settings (pause, trusted websites), a short-lived cache of results, and the downloaded list of reported phishing addresses (hashed).

**scripting**
Used only to show the red warning bar on a page that is likely phishing.

**Remote code**
No. All code is inside the package.

## Privacy practices tab
- Single purpose: as above.
- Data collected: select **Web history** (the website's name is sent to the server for sites that cannot be checked locally). Nothing else.
- Certify all three: data is not sold to third parties; not used for purposes unrelated to the extension's single purpose; not used to determine creditworthiness or for lending.
- Privacy policy URL: the public address where you host PRIVACY_POLICY.md (see the checklist).

## Screenshots to capture (1280x800 or 640x400, up to 5)
1. A popular site with the green OK badge and the popup open ("Likely safe").
2. A "Be careful" popup with the Trust and Report options visible.
3. The red warning bar on a test phishing-style page (use your own harmless local test page, never a real phishing site).
4. The "Why?" section opened, to show the explanations.
5. The welcome page.
Optional small promo tile: 440x280.

## Submission checklist
1. Run `python tools/build_local_lists.py ../extension/data/lists.json` (from backend) so data/lists.json is fresh.
2. Set API_BASE in background.js to your final https server address, and put the same address in manifest host_permissions.
3. From the extension folder run `python build_store_zip.py`, and upload the zip it prints.
4. Host the privacy policy at a public address (for example GitHub Pages, or the file in your public repo) and paste the address.
5. Fill in your contact email in the policy and in the developer account.
6. Choose visibility: Unlisted for the beta, Public later.
7. Pay the one-time developer registration fee (check the current amount in the dashboard).
