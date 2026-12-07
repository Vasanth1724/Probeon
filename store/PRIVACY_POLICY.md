# Probeon Trust Check: Privacy Policy

Last updated: December 7, 2026

Probeon Trust Check ("Probeon") is a browser extension that tells you whether a website looks safe or like phishing.
This policy explains what it does with your information, in plain words.

## Summary

- Popular websites and websites already reported as phishing are checked **on your computer**. Nothing is sent.
- For other websites, Probeon sends **only the website's name** (for example `https://example.com`) to its server. It never sends the page you are on, what you type, your passwords, cookies, or the contents of pages.
- Probeon does not sell your data, does not show ads, and does not build a profile of you.

## What Probeon reads in your browser (and keeps there)

- **The address of the page you open**, to decide whether it can be checked locally.
- **Parts of the page**: the page title, the site-name tags, whether the page has a password box, and where a password form sends its data. This is used only inside your browser to spot fake login pages. It is never transmitted anywhere.
- **Your settings**, stored on your device: whether Probeon is paused, and the list of websites you chose to trust.
- **Recent results**, stored temporarily by your browser and cleared when you close it.

## What is sent to the Probeon server

For websites that cannot be decided on your device, the extension sends the **website's name** (scheme and host, such as `https://example.com`). The only exception is websites where every page belongs to a different owner (for example `sites.google.com`), where the path is also sent because the path identifies the site. The query string and anything after `#` are never sent.

Every request to any server also reveals your **IP address** to that server, as with any internet connection.

The Probeon application does **not store** the websites you check or link them to you. It keeps short-lived technical results (such as a domain's registration date and certificate details) for up to 24 hours to avoid repeating lookups. These are keyed by domain name only. Rate limiting keeps a temporary counter per IP address in memory.

## Other parties involved

- **Hosting.** The Probeon server runs on Render (United States). Render may record technical request logs, such as IP addresses and times, under its own policy.
- **Lookups made by the server.** To judge a website, the server asks public registration databases (WHOIS/RDAP) about the **domain name**, and connects to the website on the standard secure port to read its certificate. The website operator may therefore see a connection from the Probeon server (not from your computer).
- **Phishing lists.** Probeon downloads public lists of reported phishing addresses (the OpenPhish community feed) and a public ranking of popular sites (Tranco). No information about you is sent when it does this.

## Permissions

Probeon needs access to all websites so it can read the page's title and password fields and show a warning bar on a dangerous page. It uses this access only for the purposes described above.

## Limits of the service

Probeon reduces risk but cannot guarantee that a site is safe or that a warning is right. Do not rely on it as your only protection.

## Your choices

You can pause Probeon from its popup, remove a trusted site, or uninstall it at any time. Uninstalling removes the data stored on your device.

## Children

Probeon is not directed at children under 13 and does not knowingly collect information from them.

## Changes

If this policy changes, the new version will be published at the same address with a new date.

## Contact

kvasanthkumar1724@gmail.com
Source code and issue tracker: https://github.com/Vasanth1724/Probeon
