# Office Unbound user guide (beta)

This guide is for the people of an organisation that uses Office Unbound: how to sign in and use mail, calendar, files, documents, chat,
meetings and the phone. Your administrator sets up your account; you never install a server.

Status words follow [ADR-0000](../adr/0000-status-values.md): this guide describes what the project has tested. Anything marked
**not tested** may work, but nobody has proven it yet. The full list of limits is in [known limitations](../admin/known-limitations.md).

## 1. Sign in

1. Open the address your administrator gave you: the **portal**, `https://portal.<your domain>`.
2. Sign in with your user name and password. The first time, the welcome page asks you to choose your own password.
3. Turn on **two-step sign-in**: avatar menu → *Password and two-step sign-in*. You need an authenticator app on your phone (any app
   that shows 6-digit codes). Do this first; the portal's *Get started* checklist reminds you.

One sign-in covers everything below. Avatar menu → *Sign out* ends your sign-in; reload apps that are still open in other tabs.

## 2. The portal home page

The home page brings together what needs you today: your calendar (*Today*, *Upcoming meetings* with a **Join** button when the meeting
has a link to a known meeting service), *Needs your attention* (unread and flagged mail) and *Recent files*. The side bar opens each
app. *New* (top) starts an email, an event, a document or a folder. Search (top) looks through your files.

Settings → *Appearance*: light, dark or follow the computer. Hidden cards come back with Settings → *Reset dashboard*.

## 3. Mail, calendar and contacts

**Mail**, **Calendar** and **Contacts** in the side bar open the web app. Spam is checked on arrival: certain spam and viruses are
refused, likely spam goes to your **Junk** folder; look there if something you expected is missing.

On other devices (portal → *Set up devices*, which detects your system):

| Device | How | State |
|---|---|---|
| iPhone, iPad, Mac | download the configuration profile from *Set up devices* (mail, calendar and contacts in one step) | **not tested** on real devices; the profile is unsigned, so the device warns before installing it |
| Android | Exchange ActiveSync in the phone's own mail app, or DAVx⁵ for calendar and contacts | **not tested** on real devices (ActiveSync tested with a scripted client) |
| Thunderbird, Evolution | add the account with your address; Thunderbird finds the settings automatically | tested automatically ([results](../status/client-compat-results.md)) |
| Classic Outlook (Windows), Outlook for Mac | Exchange account with your address | **not tested** with real Outlook yet |
| New Outlook for Windows, Outlook mobile | these only connect to Microsoft's own servers for Exchange accounts | not supported |

## 4. Files and documents

**Files** keeps your documents and lets you share them with colleagues or by link. **Docs** (side bar) creates and opens documents,
spreadsheets and presentations in the browser; they are saved straight into Files.

- The **Office Unbound app** for Windows and for Mac (preview): *Apps for your computer* on the home page, or *Set up devices*. It signs
  in with your account and syncs your personal Files into a folder named "Office Unbound - your domain"; file sync is new in this preview
  (try it with copies of your files first). From version 0.1.0-alpha.4 Files, Mail, Calendar, Contacts, Meetings and the portal open in
  windows of the app with the same sign-in ([using the app](../desktop/user-guide.md)). It is not code-signed yet: Windows warns before installing it, and on a Mac (macOS 13.3 or
  later) you allow it once under System Settings → Privacy & Security → *Open Anyway*. Neither has been tested on a real computer yet.
- Files on Linux: install the desktop sync app from *Set up devices* (checksums are shown there).
- Files on your phone: the OpenCloud app (links on *Set up devices*).
- Several people editing one document at the same time: **not tested** yet.
- Other office software (LibreOffice, ONLYOFFICE and others): see [office applications](office-applications.md).

## 5. Chat

**Chat** (side bar, and the chat bubble on every portal page) is team chat with rooms and direct messages. You are signed in with your
portal account. Chat is only there when your organisation added it.

Chat is **end-to-end encrypted**: only the people in a conversation can read it, not the server. Because of that, each new browser or
computer has to prove it belongs to you before it can read your earlier messages. The first time you open chat somewhere new you see
**Confirm your digital identity**:

- **Use another device**: on a computer or browser where chat is already open, accept the request and compare the emoji.
- **Use recovery key**: type the recovery key you saved. Save one as soon as chat offers it (Settings → *Encryption* → *Recovery*),
  and keep it somewhere safe, for example a password manager. The button is greyed out until a key exists.
- **Can't confirm?** starts over with a new identity: your earlier encrypted messages become unreadable here, and colleagues see a
  note that your identity changed. Use it only when you have neither another signed-in device nor your key.

The very first time you use chat there is nothing to confirm. That is the moment to save your recovery key.

## 6. Meetings

**Meet** (side bar) starts a video meeting: choose a name or take the suggested one, then share the link. People of your organisation
join with their sign-in; guests open the link and wait in the lobby until someone admits them. Meeting links in your calendar show a
**Join** button on the home page.

Limits: audio and video need the network to allow UDP to the meeting server; people on networks that block it cannot send media yet
(no relay server). Recording is not offered.

## 7. Phone

When your organisation added telephony, **Phone** appears in the side bar (`https://phone.<your domain>`). After you sign in, the page
shows **your extension** and a list of colleagues with theirs; type an extension or click *Call*. Calls ring in the browser tab while it
is open and you are signed in. Calls you miss go to **voicemail**; dial `*97` to listen. Dial `600` for an echo test of your microphone.

- **Emergency calls do not work.** There is no outside line: 112, 911 or 999 reach nobody. Use a mobile or landline.
- Browser phone only: desk phones and phone apps are not offered yet.
- The browser asks for microphone access the first time; allow it.

## 8. Your account

Avatar menu → *Account and security*: your name and phone numbers, password, two-step sign-in, and *Sign out other sessions* (use it
if you lost a device). Your user name and e-mail address are set by your administrator.

**Forgot your password?** On the sign-in page choose *Forgot password?*, enter your user name or e-mail address and open the link in
the message you receive. The message goes to **your own mailbox** in Office Unbound, so this helps when mail is still open on your phone,
in Outlook or in the desktop app; otherwise ask your administrator for a one-time link. The page says the same whether or not the name
exists, the link works once and expires, and repeated failed attempts lock sign-in for a while. The link only appears when your
organisation has mail in Office Unbound.

When you sign out of the portal you are signed out of the sign-in service too; when you sign out elsewhere (or your administrator ends
your sessions), the portal signs you out at once.

## 9. Getting help

Your administrator manages your account, groups, mailbox size and which apps your organisation has. Tell them what you were doing,
the time, and what you saw. Office Unbound never asks for your password by e-mail.
