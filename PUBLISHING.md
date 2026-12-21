# Putting SafeGate online (no coding needed)

Your site: https://joshjohn27.github.io/safegate/   Your repository: github.com/joshjohn27/safegate

## 1. Upload the files (one step, no folders or branches to create)
1. Unzip `SafeGate-upload.zip`. Everything inside goes into your repository as it is.
2. Open github.com/joshjohn27/safegate and choose **Add file > Upload files**.
3. Open the unzipped folder, press Ctrl+A to select everything (all files AND folders, including
   `.github`), and drag it all onto the GitHub page. Wait for the list to finish loading.
4. Scroll down and choose **Commit changes** (leave "Commit directly to the main branch" selected).
Files with the same name are replaced. Nothing else needs creating.

## 2. The website turns itself on
The website files sit at the top level, which is where GitHub Pages looks by default.
If your site was already live at https://joshjohn27.github.io/safegate/ it simply updates in a minute.
Only if it doesn't: **Settings > Pages**, set Source to "Deploy from a branch", Branch **main**, folder
**/ (root)**, then Save.

## 3. Make the Download button work
The button points at your latest release. Make one:
1. **Releases > Create a new release** (or "Draft a new release").
2. Under "Choose a tag", type `v1.4.2` and choose **Create new tag**. Click **Publish release**.
3. Open the **Actions** tab. A job called "Build SafeGate for Windows" runs (about 3 minutes). When
   it finishes, `SafeGateSetup.exe` and its fingerprint file are attached to the release.
4. Click the website's Download button to check it works.
For future updates, repeat with a new tag such as `v1.4.3`.

## 4. Fill in the Bible verses (ESV)
Open `verses.js` on GitHub (pencil icon). Follow the instructions at the top: paste each
verse from esv.org between the quote marks. Commit. Until you do, the site shows
"Read Galatians 5:1 in the ESV" links. Keep the ESV notice in the page footer.
(Crossway allows quoting up to 500 verses with that notice. It asks that the ESV text not be
handled by AI tools, which is why these are left for you to paste.)

## 5. Switch on the feedback form
1. Go to web3forms.com, enter the email where you want feedback, and get your free **access key**.
2. In `index.html`, find `FEEDBACK_KEY = "YOUR-WEB3FORMS-ACCESS-KEY"` near the bottom and
   replace the text in quotes with your key. (The key is meant to be public.) Commit.
3. Send yourself a test message on the site.
Until then the form shows a friendly note pointing people to the GitHub Issues page.

## 6. Your own domain later (safegatedigital.com)
Do this only when you have bought the domain. In **Settings > Pages > Custom domain**, enter it and
follow GitHub's DNS instructions. GitHub then creates the needed file itself. Afterwards, change
the web addresses at the top of `index.html` (canonical, og:url, og:image), `sitemap.xml`,
`robots.txt`, and `SITE_URL` in `safegate.py`.

## 7. Testing before you share it widely
Windows-specific parts (the background task, locking, removing, picture policy) could not be
tested on a real Windows PC while building. Please try on a spare PC or a free Windows virtual
machine first:
- Install with Strict on and "hard to remove" on. Restart. Does the control panel say Protected?
- In Chrome, close all windows, reopen: are pictures hidden? The panel should show a check mark.
- An icon named SafeGate should be on the desktop and in the Start menu; it should open the app window, also from a standard (non-admin) account.
- Try to delete the task in Task Scheduler and the folder in File Explorer: both should be refused.
- Settings > Apps > SafeGate > Uninstall should ask for the password, then clean up fully.
- Keep the emergency removal steps from the README handy.

## About the "Windows protected your PC" warning
New programs without a paid code-signing certificate show this. The site explains how to get past
it. A certificate (about $100 to $300 a year) removes it later if you want.

## If an install gets stuck ("Permission denied" or a leftover copy)
Run `tools/Remove-SafeGate-Emergency.ps1` as administrator. It removes every trace of SafeGate, even a
locked one, then you can install again. (The same script is the "forgot the password" emergency removal.)
