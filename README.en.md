# LinkVault

### Your bookmarks, encrypted on your own server.

A self-hosted bookmark manager in **plain PHP**, installed with one single file. No database, no dependencies, no build step, no requests to third-party servers. Every user's bookmarks are stored encrypted with AES-256-GCM, and the key that opens them is protected by that user's password.

Upload `linkvault-install.php`, open it in the browser, create the first account. That's the whole installation.

> The interface is available in German and English (switchable in the app). The code comments are German.

**Deutsche Fassung: [README.md](README.md)**

**[🌐 Website](https://tech.burnersen.de/en/tools/linkvault-en/)** · <sub>🇩🇪 Auf Deutsch: [tech.burnersen.de/tools/linkvault](https://tech.burnersen.de/tools/linkvault/)</sub>

![LinkVault with sample entries](docs/screenshot.png)

*Sample data, made up for the screenshot.*

> ⚠️ **Before you start:** LinkVault is free hobby software without any warranty, and you use it at your own risk. Make your own `.lvbak` backups regularly and keep the recovery code safe. Details in the disclaimer at the end.


## Requirements

- PHP 7.4 or newer (8.x recommended) with the `openssl` extension
- A web server that runs PHP (Apache works out of the box, Nginx needs one extra rule, see below)
- **HTTPS.** Without it your password travels in clear text and the rest of this document is moot.
- Optional: `sodium` (sealed login history), `curl` (title fetch, link check), `dom` (bookmark import), `mbstring`, `intl`

## Installation

1. Download `linkvault-install.php` from the [latest release](../../releases/latest) and copy it into a directory on your web server.
2. Make sure PHP may write to that directory (it creates `index.php`, the folder `app/` and later `data/` there).
3. Open `linkvault-install.php` in the browser **immediately** and click "Install now". The file unpacks the program, deletes itself and redirects. Create the first account there. This account is the administrator.
4. Check that `data/` is not reachable from outside (see "Protect the data directory").
5. In *Tools → Account & security*: create a recovery code and switch on two-factor login.

> The first visitor who opens a freshly uploaded, not yet configured LinkVault becomes the administrator. Do step 3 right after uploading.

**Prefer doing it by hand?** The release also contains `linkvault-<version>.zip`. Unpack it and upload the contents of the folder `linkvault/`, that is `index.php` **and** the folder `app/`. If you clone the repository, those two are all you need.

### Layout

```
index.php      entry point and settings
app/lib/       functions (storage, accounts, encryption, login, outbound requests, import, interface)
app/routes/    font, icon, manifest, favicons and all JSON actions
app/views/     login page and main page (HTML, CSS, JavaScript)
data/          created at first start, everything secret lives here
```

The files in `app/` do nothing when requested directly, everything goes through `index.php`. On Apache an `.htaccess` locks the folder as well.

### Protect the data directory

LinkVault writes `.htaccess` files that block all access to `data/`. That works on Apache if `AllowOverride` is enabled. Nginx ignores `.htaccess`, so add this to your `server { }` block (the same snippet is written to `data/nginx-deny.conf`):

```nginx
location ^~ /linkvault/data/ {
    deny all;
    return 404;
}
```

The path has to match the folder LinkVault lives in, `/linkvault/` in this example. If it sits directly in the web root, use `location ^~ /data/ {`. If the path is wrong, the rule never matches and `data/` is open. LinkVault writes the matching path into `data/nginx-deny.conf` for you.

Test it. This must **not** return 200:

```bash
curl -sS -o /dev/null -w '%{http_code}\n' https://your-domain.example/linkvault/data/lv_auth.json
```

LinkVault checks this itself as well: if `data/` can be fetched from outside, the administrator gets a clear warning after signing in, every time, until the folder is locked.

Everything in `data/` is encrypted or hashed, so a leak is not an instant disaster. But it would hand an attacker the material for offline password guessing, and that is exactly what you don't want.

## Updating

Upload the new `linkvault-install.php` and open it. It detects the existing installation, replaces only `index.php` and `app/` and deletes itself again. `data/` stays untouched. Older data formats are migrated automatically at the next login.

By hand it works the same way: replace `index.php` and the folder `app/` with the new version.

**Coming from 3.5.0 or older:** Until then LinkVault was just `index.php`. Since then the folder `app/` belongs to it. If you only swap `index.php`, you get a message that `app/` is missing. Re-apply your own values for the constants at the top of `index.php` afterwards.

### Building a release

Only for people who want to distribute LinkVault themselves, nobody needs this to use it:

```bash
php tools/build-release.php
```

This creates `dist/linkvault-install.php` and `dist/linkvault-<version>.zip`. In the repository a workflow does this: by button under *Actions → Release → Run workflow*, or automatically whenever a tag like `LinkVault-3.6.0` is pushed.

## Never publish `data/`

The code contains no credentials, keys or personal data. Everything secret is created at first start and lives in `data/`. The `.gitignore` in this repository excludes it. Keep it that way.

## Reporting security issues

Please open an issue. If the problem is exploitable, describe it without a working exploit first.

## 📖 More

**[Full guide](MANUAL.md):** all features and keyboard shortcuts, accounts and roles, how your data is protected (key structure, sessions, sign-in), what this does not protect against, backups and configuration.

## ⚠️ Disclaimer

LinkVault is free hobby software provided as is, without any warranty, at your own risk. Make `.lvbak` backups regularly and keep the recovery code safe: without password and code nobody can restore the data. As far as the law allows, the author is not liable for damages or data loss. See sections 15 and 16 of the [license](LICENSE).

## License

GNU Affero General Public License v3.0, see [LICENSE](LICENSE). You may use, study, change and share LinkVault freely, privately or commercially. If you pass it on or sell it, changed or unchanged, you must do so under the same license and include the source. The same applies if you offer a modified version to others as a service over a network: you have to publish your source as well.

## Credits

Typeface: [Inter](https://github.com/rsms/inter) by Rasmus Andersson, SIL Open Font License 1.1, embedded as a subset.
CSS utilities generated with [Tailwind CSS](https://tailwindcss.com) (MIT License), embedded.
