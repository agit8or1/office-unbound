# Getting help

Office Unbound is an **alpha** (see [Known limitations](docs/admin/known-limitations.md)). Do not put production data in it.

* **Installing**: [Alpha install guide](docs/admin/alpha-install.md). The one-line installer can be run again if it stops half way.
* **Something went wrong**: the job page in the console shows the error in plain words; [Troubleshooting](docs/admin/troubleshooting.md)
  lists the known ones.
* **A bug or an install problem**: open an issue with the matching template (Bug report or Installation problem). Attach the diagnostic report
  (Administration > System > Download diagnostic report; redacted, read it first) or, if the console does not start, the version
  (`cat /opt/office-unbound/ics/BUILD_INFO.json`) and what you ran. **Never paste passwords, tokens,
  enrollment tokens or private keys**; the installer's summary contains a one-time token, remove it before pasting.
* **A security problem**: report it privately ([SECURITY.md](SECURITY.md)), never in a public issue.
* **An idea**: open a Feature request issue.

There is no paid support. Answers are best effort.
