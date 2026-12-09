# Office Unbound Desktop: using the app (0.1.0-alpha.4, preview)

The app runs in the Windows tray (or the Mac menu bar). Closing its window keeps it running; *Quit Office Unbound* in the tray menu
stops it. It is an unsigned preview and has **not yet been tested on a real Windows PC or Mac against a deployment**.

## Sign in once
Enter your work e-mail address, check the organisation name and sign-in host, and choose *Open sign-in page*. Your organisation's
sign-in page opens **in a window of the app** (your password and MFA are entered only there, never in the app itself). The window
closes by itself when you are done.

That one sign-in is shared by every app window: Files, Mail, Calendar, Contacts, Meetings, the portal and Chat open already signed in.
If an app window still shows your organisation's sign-in page (for example after a restart of the computer, or for an account that was
signed in with an older version of the app, which used your web browser), choose **Sign in again** on Home or in Settings once.

## Services open in app windows
- **Home**: one button per service for each account. Each opens the service in its own window, titled "Files — <organisation>"
  and so on; choosing it again brings the open window to the front.
- **Files**: the state of your folder sync (folder, last sync, and any held change that waits for your decision), *Open sync folder*
  (Explorer or Finder), and *Open Files* (the Files web app in a window). Files On-Demand and a drive letter are not available yet.
- **Mail**, **Calendar**, **Contacts**: one webmail window per account; choose Calendar or Contacts in its left bar.
- **Meetings**: your organisation's meetings page in a window (start or join a video meeting). If meetings are not set up for your
  organisation, that page says so.
- **Chat**: the chat built into the app. *Open chat* opens the chat web app in a window instead.
- Every service page also has a small *Open in browser* action, if you prefer your web browser.

Links in these windows that lead outside your organisation's Office Unbound services open in your web browser. Downloads go to your
Downloads folder.

## File sync
Your personal files sync to the folder "Office Unbound - <your domain>" in your user folder. If a sync would delete or overwrite many
files at once, it stops and asks you first (*Apply these changes* or *Keep my files as they are*), on Home and on Files.
