# CLI Guide

The executable is `ipatool`, including when built from the IPA Tools Extended
repository. Examples use `./ipatool` from the build directory; omit `./` if
the binary is installed on your `PATH`.

## Login And Saved Sessions

```sh
./ipatool auth login
./ipatool auth info
./ipatool search "Firefox"
./ipatool download --app-id 989804926 --purchase --output firefox.ipa
```

Enter account credentials at the terminal prompts. Avoid putting passwords or
verification codes in shell history or shared logs. Saved credentials and
cookies are reused across commands; changing the download directory does not
select another account. Apple may still expire a session or request 2FA.

`--purchase` explicitly permits acquiring a free app license when missing.
It is not enabled by default and does not support purchasing paid apps.
Use only apps the account is entitled to download.

## Profiles And Headless Linux

An explicit profile keeps a stable directory and keyring namespace. Use the
same `--state-directory` for login, downloads and status checks:

```sh
PROFILE="$HOME/.local/state/ipa-tools-extended"
./ipatool --state-directory "$PROFILE" auth keyring-check
./ipatool --state-directory "$PROFILE" auth login
./ipatool --state-directory "$PROFILE" auth info
./ipatool --state-directory "$PROFILE" download \
  --app-id 989804926 --purchase --output firefox.ipa
```

The directory must be absolute, private (mode `0700`) and not a symlink.
Missing directories are created. Explicit selection does not migrate or merge
existing sessions. Keep the canonical path unchanged after logging in.

On Linux, this route uses the existing default Secret Service collection.
It does not create/unlock collections, open a graphical prompt or fall back
to a file keyring. Make the user's keyring available and unlock it through
the system's normal login/keyring setup before running `auth keyring-check`.
`--keychain-passphrase` does not unlock GNOME Keyring.

Without an explicit profile, ordinary platform keyring selection and the
default session-directory behavior apply.

## Two-Factor Authentication

When Apple requires 2FA, interactive login offers entering an already-sent
code or choosing another available delivery method. The latter lists masked
trusted numbers and the available SMS/phone choices. No first number is
silently selected. Enter the code only at the terminal prompt.

Apple may already have initiated default delivery before returning the
challenge. Choosing another method cannot undo that earlier SMS/call. Login
may also succeed without a challenge; this does not exercise the delivery menu.
See [verification status](development.md#verification-status).

## Versions And Platforms

Find an app's numeric ID through `search`, then list the versions offered to
the account:

```sh
./ipatool list-purchases --max-results 20
./ipatool list-versions --app-id 989804926
```

Set `VERSION_ID` to an external version identifier returned by `list-versions`,
then inspect or download it:

```sh
./ipatool get-version-metadata --app-id 989804926 \
  --external-version-id "$VERSION_ID"
./ipatool download --app-id 989804926 \
  --external-version-id "$VERSION_ID" --output firefox-selected.ipa
```

An external version ID is not a marketing version such as `6.0.1`. Omitting
the version selector downloads the latest available release. Availability of
historical versions and apps is controlled by the App Store.

Commands also accept `--bundle-identifier` where shown by their help. The
platform selectors are `iphone`, `ipad`, `appletv`, `watchos`, `visionos` and
`macos`; use the relevant selector consistently during search and download.

## JSON And Noninteractive Use

```sh
./ipatool --format json auth status
./ipatool --format json --non-interactive download \
  --app-id 989804926 --no-reauth --output firefox.ipa
```

`auth status` checks local session availability, not server-side validity. Its
`session_available` field does not disclose account identity; `auth info`
displays the selected account instead. `auth keyring-check` inspects keyring
metadata without reading credentials or contacting Apple.

Noninteractive mode disables terminal prompts. `--no-reauth` additionally
disables the download command's normal saved-password login retry. Known
failure codes include `session-missing`, `session-expired`, `auth-code-required`
and `license-required`; other failures use `command-failed`. A failing command
returns a nonzero exit status.

Keep account profiles, cookies, logs and personalized downloaded packages
private. JSON output does not make arbitrary error messages safe to publish:
network errors can contain temporary signed download URLs.

## MCP Server

Log in first with the ordinary CLI, then configure the MCP client to run
`ipatool mcp`. For an isolated profile, replace both absolute paths below
and use that same profile for the preceding `auth login`:

```json
{
  "mcpServers": {
    "ipa-tools-extended": {
      "command": "/absolute/path/to/ipatool",
      "args": ["--state-directory", "/absolute/private/profile", "mcp"]
    }
  }
}
```

The server exposes `search_apps`, `download_app`, `list_app_versions`,
`get_version_metadata`, `list_purchases` and `purchase_app`. Purchase tools
support free apps only. Authentication commands are not exposed as MCP tools;
when sign-in is needed, run `ipatool auth login` outside the MCP client.
Diagnostics use stderr so stdout remains the MCP transport.

## Command Reference

Use the executable for the current reference rather than a copied help dump:

```sh
./ipatool --help
./ipatool auth --help
./ipatool download --help
```

Return to the [project overview](../README.md).
