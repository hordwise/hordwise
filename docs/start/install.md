# Install

Hordwise is one program file. Download it, make it runnable, and it is ready to use. You can also
run it from a USB stick or a file share.

## Download

Choose the file for your system from the
[latest release](https://github.com/hordwise/hordwise/releases/latest):

| System | File |
| --- | --- |
| Linux | `hordwise-linux-amd64`, or `hordwise-linux-arm64` for ARM |
| Windows | `hordwise-windows-amd64.exe` |
| macOS | `hordwise-darwin-arm64` for Apple silicon, `hordwise-darwin-amd64` for Intel |
| FreeBSD | `hordwise-freebsd-amd64` |

## Linux and FreeBSD

Give the file a short name and make it runnable. Use the name of the file you downloaded:

```sh
mv hordwise-linux-amd64 hordwise
chmod +x hordwise
./hordwise version
```

To run `hordwise` from any folder, move it to a folder on your `PATH`, the list of folders where the
system looks for commands. `/usr/local/bin` is the usual choice:

```sh
sudo mv hordwise /usr/local/bin/
```

If `sudo hordwise` then says that the command is not found, type `sudo /usr/local/bin/hordwise`.

## Windows

Rename the file to `hordwise.exe`. In PowerShell, from the same folder:

```powershell
.\hordwise.exe version
```

The file has no Microsoft signature. If Windows says that it protected your PC,
[check the file](#check-your-download), then choose **More info** and **Run anyway**.

## macOS

The file has no Apple signature. [Check it](#check-your-download) first, then allow it to run:

```sh
mv hordwise-darwin-arm64 hordwise
chmod +x hordwise
xattr -d com.apple.quarantine hordwise
./hordwise version
```

Hordwise has been tested on an Intel Mac with macOS 26. On Apple silicon the automated tests pass,
but no real scan has been tried.

## Check your download

Do this before you rename the file. Compare its checksum with the line for it in `SHA256SUMS`, from
the same release page:

| System | Command |
| --- | --- |
| Linux | `sha256sum -c --ignore-missing SHA256SUMS` compares it for you |
| Windows | `Get-FileHash .\hordwise-windows-amd64.exe` |
| macOS | `shasum -a 256 hordwise-darwin-arm64` |
| FreeBSD | `sha256 hordwise-freebsd-amd64` |

A checksum shows that the download is complete. To check that the file was built from Hordwise's
own source, use [GitHub's `gh` tool](https://cli.github.com/), signed in to a GitHub account:

```sh
gh attestation verify hordwise-linux-amd64 --repo hordwise/hordwise
```

If this check fails, do not run the file.

The page also has `hordwise-licences.txt`, the licences of Hordwise and of the libraries in it. Keep it
with any copy you pass on. `hordwise licences` prints the same.

## Build it yourself

With [Go](https://go.dev/dl/) installed, in the project folder:

```sh
CGO_ENABLED=0 go build -o hordwise ./cmd/hordwise
```

In PowerShell, run `$env:CGO_ENABLED=0` first, then `go build -o hordwise.exe ./cmd/hordwise`. To
build for another system, set `GOOS` and `GOARCH`, for example `GOOS=windows GOARCH=amd64`.

## Next

- [Your first scan](first-scan.md): from a command to a report in five minutes.
