# IPA Tools Extended

**App Store IPA downloader and command-line tools.**

Search the App Store, sign in with your Apple Account, choose an app version
and download its IPA package from the terminal. Keep your session for the next
application, automate repeated downloads, or connect an MCP client to the same
account.

IPA Tools Extended brings the complete download workflow into one CLI:
**find an app, authenticate, obtain a free license when needed, select a release
and download the package.** The executable is called `ipatool`.

## What You Can Do

- **Download App Store packages:** IPA files for iOS, iPadOS, tvOS, watchOS and
  visionOS, plus macOS packages through the platform selector.
- **Keep your session:** reuse saved account credentials and cookies across
  commands and applications, with automatic session refresh when possible.
- **Choose versions:** inspect your purchased apps, available releases and
  release metadata; download the latest or a selected external version.
- **Control authentication:** use ordinary code entry or explicitly select a
  trusted number and SMS/phone delivery when a 2FA challenge appears.
- **Automate downloads:** JSON output, noninteractive commands, classified
  errors and optional `--no-reauth` for callers that manage authentication.
- **Separate accounts and jobs:** stable isolated profiles and a no-GUI
  system-keyring path for headless Linux.
- **Use MCP:** expose search, downloads, purchases and version tools to an MCP
  client without passing account credentials through tool arguments.

## Build From Source

Use Go **1.26.5 or newer**, with CGO enabled and a native C/C++ toolchain for
the dependencies. You also need an Apple Account configured to use the App Store.

```sh
git clone https://github.com/Dejniel/ipa-tools-extended.git
cd ipa-tools-extended
go build -trimpath -o ipatool .
```

This repository does not yet publish its own prebuilt releases or Homebrew
package. The commands above build this project, not another distribution of
`ipatool`. See [build and verification notes](docs/development.md) for details.

## Quick Start

Log in, find an application and download it. For example, Firefox is a free
App Store app:

```sh
./ipatool auth login
./ipatool search "Firefox"
./ipatool download --app-id 989804926 --purchase --output firefox.ipa
```

`--purchase` allows acquiring a missing **free** app license. Without it, the
account must already own the app. Purchasing paid apps is not supported.

Subsequent downloads reuse the saved session. Check the selected account with
`./ipatool auth info`; scripts can use `./ipatool --format json auth status`
without exposing account identity.

On headless Linux, start with the [isolated-profile example](docs/usage.md#profiles-and-headless-linux).

![The ipatool command-line interface](resources/demo.gif)

## Automate Your Workflow

After logging in, download using the saved session without interactive prompts:

```sh
./ipatool --format json --non-interactive download \
  --app-id 989804926 --no-reauth --output firefox.ipa
```

If the session has expired, `--no-reauth` returns a classified error instead of
attempting another login. Omit it to use the normal saved-password refresh.

For integrations, the built-in [MCP server](docs/usage.md#mcp-server) exposes
the same account-backed operations. Authentication remains in the terminal.

## Documentation

| Topic | Guide |
| --- | --- |
| Login, sessions, profiles and 2FA | [CLI guide](docs/usage.md) |
| Version selection, platform options and JSON automation | [Download examples](docs/usage.md#versions-and-platforms) |
| MCP configuration and available tools | [MCP server](docs/usage.md#mcp-server) |
| Building, testing and verified scope | [Development](docs/development.md) |
| Authentication implementation | [Native Store authentication](AMD_RUNTIME.md) |
| Existing export command reference | [Export contract](docs/fairplay-enrollment.md) |

Run `./ipatool --help` or `./ipatool <command> --help` for the current command
and flag reference.

## Support And Contributions

Bug reports and contributions are welcome. Include the operating system,
command and redacted error output, but never passwords, verification codes,
cookies, tokens or personalized app packages.

For custom integrations or commercial support, [get in touch](https://inajiffy.eu).

## Credits And License

Maintained by [Dejniel](https://github.com/Dejniel), based on
[majd/ipatool](https://github.com/majd/ipatool) and its contributors.
Released under the [MIT license](LICENSE). Original copyright notices and
third-party acknowledgments are retained.
