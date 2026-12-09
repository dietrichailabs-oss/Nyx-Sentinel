# Nyx Sentinel user guide

Nyx Sentinel is a free, local-first network monitor by Dietrich AI Labs.
There is no account or subscription. The regular engineering preview does
not install firewall rules. A match is not proof of an attack, and a
country assignment is not proof of a user's physical location.

## Install and open

- **Windows 10 or 11 x64.** Use the Windows setup file for your build after
  checking its SHA-256 against the publisher's matching build receipt.
  Review the license page, install for your user, then open **Nyx Sentinel
  Preview** from Start. Normal use does not require Administrator rights.
- **Ubuntu 24.04 or Lubuntu 26.04, amd64.** Check the package hash against the
  matching receipt. From the directory containing the package, run
  `sudo apt install ./nyx-sentinel-preview_<version>_amd64.deb` using the
  actual filename. Open **Nyx Sentinel (Engineering Preview)** from the
  application menu or run `nyx-sentinel-preview` as your regular user.

Use only packages you obtained through a trusted channel. This guide
describes the preview, not a released production firewall.

## Use the app

1. **Overview** shows socket and list-match counts. **Connections** shows
   observed local and remote addresses, socket states, and PIDs where the OS
   supplies them. Type in the search bar to narrow the results.
2. Open **Country blocking**. Type part of a country name or its two-letter
   code to narrow the list, select a result, and choose **Download / refresh
   country data**. This requests the public list for that country on demand.
   **Stage this country for blocking** saves an inactive selection. Use the
   staging list's remove button to undo that selection.
3. In **IP blocklists**, import a local list that you trust. Sentinel checks
   it and can display matches in Connections. It does not enforce that list.
4. **Policy draft** lets you review staged country data and a loaded local
   list, choose direction and lease, and enter addresses that must remain
   reachable. Review the counts and backend limits before exporting. A
   draft or exported JSON file is not an applied firewall policy.

If a country download fails, Sentinel keeps the last validated copy. If the
OS limits access to some socket details, the app does not elevate to fill in
the missing information.

## Privacy and removal

Observations are kept in memory by default. **History & privacy** lets you
turn local disk recording on or off, review or delete saved history, and
export observations. Exports can contain IP addresses and connection
metadata. Country-list downloads do not send your connection history.

- **Windows.** Close Sentinel and remove **Nyx Sentinel Engineering Preview**
  in **Settings → Apps → Installed apps** (or **Apps & features**).
- **Linux.** Close Sentinel and run `sudo apt remove nyx-sentinel-preview`.

Removing the preview leaves your personal cache, settings, and recorded
history in place. If you also want to remove recorded history, delete it in
**History & privacy** before uninstalling. Save any exports you want to keep.

## Isolated lab builds

The separate Linux native lab can apply an exact reviewed temporary policy.
**Active** means the lab service confirmed installation. **Off** means the
service checked that its trial rules were removed. **Unconfirmed** means
cleanup still needs to be checked. These controls are not available in the
regular preview. The public source repository documents the disposable-host
procedure and package scope under `docs/DESKTOP_NATIVE_LAB.md`.

See the included `LICENSE` and `EULA.txt` for the project license and preview
notice. Any bundled third-party notices apply to their respective components.
