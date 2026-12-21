# SafeGate

A free, password-protected website filter for Windows, for anyone who wants freedom from
pornography and other adult content. No account, no subscription, no tracking.

Website: https://joshjohn27.github.io/safegate/

## What it does
- **Blocks adult websites** in every browser and app, from the moment Windows starts.
- **Needs a password to change.** It works best when a trusted friend, pastor or spouse chooses it.
- **Three picture levels:** Balanced (default) blocks image search such as Google Images but keeps thumbnails
  and icons; Strict hides every picture; Standard leaves pictures alone. Works in Chrome, Edge and Brave.
- **Can be made hard to remove** so that only the password takes it off (see "Hard to remove").
- **Is a real app.** After setup, a SafeGate icon appears on the desktop and in the Start menu. It opens
  a clean window to pause, add trusted websites, hide pictures, see what was blocked, and remove SafeGate.
  (Opening SafeGateSetup.exe again just opens the app.)

## What is in this folder
| Item | What it is |
|---|---|
| `safegate.py` | The filter itself, the control panel and the text-only commands |
| `safegate_app.py` | The setup and dashboard window (becomes `SafeGateSetup.exe`) |
| `index.html`, `fonts/`, `favicon.png`, `og.png` | The website (GitHub Pages) |
| `verses.js` | Where you paste the Bible verse text |
| `tools/` | Emergency removal script |
| `.github/workflows/build.yml` | Builds the Windows download for you on GitHub |
| `PUBLISHING.md` | Step-by-step guide to put it all online |

## Hard to remove (Windows)
Setup has a box, on by default: "Make SafeGate hard to remove". When it is on:
- SafeGate's folder is read-only for everyone except SafeGate itself.
- The background task cannot be stopped or deleted from Task Scheduler, and SYSTEM owns the folder,
  so even an administrator account can't simply change its permissions.
- SafeGate appears in Windows Settings > Apps. Its Uninstall button asks for the password.
- Removing it from the control panel, the app, or the text command all need the password.

No program can stop someone who has full control of their own computer and knows advanced
steps. This makes removal need the password for normal use, which is the point: it adds a pause
and a trusted person.

### Emergency removal (forgotten password)
The easy way: run `tools/Remove-SafeGate-Emergency.ps1` as administrator (see PUBLISHING.md). The manual steps are below.
Someone who manages the computer can do this. It is deliberately not easy.
1. Restart in Safe Mode (Settings > Recovery > Advanced startup > Startup Settings > Safe Mode).
2. Open Command Prompt as administrator and run:
   `takeown /f C:\ProgramData\SafeGate /r /d y`
   `icacls C:\ProgramData\SafeGate /grant Administrators:F /t`
3. Download PsExec (Microsoft Sysinternals) and run `psexec -s cmd`, then:
   `schtasks /Delete /TN SafeGate /F`
4. Delete `C:\ProgramData\SafeGate` and the picture settings under
   `HKLM\SOFTWARE\Policies\Google\Chrome`, `...\Microsoft\Edge` and `...\BraveSoftware\Brave`
   (delete `DefaultImagesSetting` and `ImagesAllowedForUrls`).
5. In Network settings, set your connection's DNS back to "Automatic".

## Pictures not hiding?
- Close **every** browser window (also in the system tray) and open it again. The setup screen and
  the control panel both have a "Close my browsers now" button.
- **Edge** may ignore the setting if you are signed in to Edge with a Microsoft account (Microsoft
  documents this). Use Chrome or Brave.
- Firefox, Opera and Vivaldi cannot be controlled this way.
- The control panel shows a check mark or a warning for each browser. If a warning shows, look at
  `C:\ProgramData\SafeGate\problems.log`.

## Text-only commands (advanced, optional)
Run as administrator: `python safegate.py setup`, `status`, `images status`, `panel`, `uninstall`.
When "hard to remove" is on, change settings in the control panel instead.

## Privacy
No accounts, no tracking, no servers of our own. The list of blocked attempts stays on your
computer. Website addresses are looked up through CleanBrowsing's free family service. The adult
site list is downloaded from GitHub (StevenBlack/hosts). The website's feedback form sends your
message through Web3Forms.

## Scripture
Scripture quotations are from the ESV(R) Bible (The Holy Bible, English Standard Version(R)),
(c) 2001 by Crossway, a publishing ministry of Good News Publishers. Used by permission. All rights
reserved.

## License
SafeGate is MIT licensed (see `LICENSE`). The fonts in `fonts/` use the SIL Open Font License.
Not a substitute for counseling.
