# The Harnesty daemon

The Harnesty daemon connects your computer to a Harnesty Workspace as a Machine. It opens one outbound tunnel to your Workspace and listens on no network port. This repository holds its source, so you can read what runs on your computer.

The Harnesty monorepo publishes this repository. Each release tag here is one commit that holds the monorepo's `Harnesty.Daemon` folder, the files that build it, the public files, the release keys and the third-party notices. The source and its build files come from one monorepo commit, and the release binaries are built from that commit.

## Install on Debian or Ubuntu

The daemon runs on Debian 12 or later and on Ubuntu 22.04 or later, on a computer with an Intel, AMD or 64-bit ARM processor. Download the package for that computer's processor from the latest release: `amd64` for Intel or AMD, `arm64` for ARM. If you are not sure, run `dpkg --print-architecture` on that computer: it prints `amd64` or `arm64`. The daemon has no package for any other answer. Check the package as [Check a release](#check-a-release) states, and install it.

On Intel or AMD:

```bash
sudo apt install ./harnesty-daemon_<version>_amd64.deb
```

On ARM:

We tested the ARM package on Debian 13.

```bash
sudo apt install ./harnesty-daemon_<version>_arm64.deb
```

The package starts the service `harnesty-daemon`, which starts again with the computer. Then enroll the computer with an enrollment code from your Workspace. The command asks for the code and does not show it:

```bash
sudo harnesty-daemon enrol --workspace-host <your Workspace address> --workspace-environment production --region <country>
```

`--workspace-environment` names the Workspace Environment the Machine works in, one that the code covers. `--region` is the country where the computer stands, as two capital letters such as `DE`. The Machines section of your Workspace shows this command with your values.

It prints the identifier of the new Machine, or a code that names what went wrong.

| Task | Command |
|---|---|
| See whether it runs | `systemctl status harnesty-daemon` |
| See the Machine this computer is enrolled as, the state of its credential and the version that runs | `sudo harnesty-daemon status` |
| Share one folder with the Agents of your Workspace, see [Share a folder](#share-a-folder) | `sudo harnesty-daemon share <folder> --account <name>` |
| Stop sharing it | `sudo harnesty-daemon unshare` |
| End the enrollment of this computer, delete its key and stop sharing, so that you can enroll it again | `sudo harnesty-daemon forget` |
| Ask for a credential again after your Workspace refused one | `sudo harnesty-daemon resume` |
| Remove it, and keep the Machine's key and the shared folder for a later install | `sudo apt remove harnesty-daemon` |
| Remove it with its key and its log | `sudo apt purge harnesty-daemon` |

Removing the package keeps the shared folder and the access you gave. To end it, run `unshare` first.

A removal on the computer does not revoke the Machine. Revoke it in your Workspace too.

## What the service needs and what it stores

- **Connections:** the service opens only outgoing connections, on port 443, to your Workspace address and to `id.harnesty.com`. The connection to your Workspace uses HTTP/2. Its updates come from your Workspace address.
- **Rights:** the service itself runs as root, for example to update itself. It lists, reads and writes files in the shared folder under the account you name, never as root.
- **Files:** the program is in `/usr/lib/harnesty-daemon`, its key and settings are in `/var/lib/harnesty-daemon`, and its log is in `/var/log/harnesty-daemon`. Only root can read the last two.
- **Version:** the service updates itself, so `apt` can show an older version than the one that runs. `sudo harnesty-daemon status` shows the right one.

## Share a folder

No Agent reaches a file on this computer until three things are true: `Files` is on for this Machine on the Gateway page of your Workspace, an administrator of this computer shares a folder, and an owner of the Workspace, or the person who connected this computer, gives an Agent access to it.

```bash
sudo harnesty-daemon share /home/<name>/<folder> --account <name>
```

`--account` names the person who owns the folder. Agents can read. Add `--write` if they may also change and add files. You can share one folder on each computer, on Linux with a kernel of version 5.11 or later. If you share another folder of the same user account on this computer, it replaces this one, and you give the Agents access again. To share a folder of another user account, run `unshare` first.

**The daemon works on the files as that person, never as root.** It opens nothing outside the folder. It refuses:

- a system folder, a home folder itself, and each folder above one
- a file or a folder whose name starts with a dot
- a link, and a file that has a second hard link
- a file on another disk that is mounted inside the folder
- a file that is not UTF-8 text, or that is over 8 MB
- a change to an executable file, to a file with Windows line ends or to another account's file, and a text over 256 KB

After `unshare`, no Agent reaches the folder. If you share it again, it gets a new name, and an Agent needs access again.

## What the daemon sends

At the enrollment, the daemon sends your Workspace the name of the computer, the description of its operating system, the country you typed, its public key and the kind of store that holds the private key. The private key stays on the computer.

While the tunnel is open, it sends the names of its own events, such as `tunnel-opened`, with their times, and counts, such as the seconds it ran. After an update it sends the version, the version before it, and the reason if the update failed. These reports hold no file, no path, no account and nothing a person typed.

**When you share a folder, its full path goes to Harnesty and is stored there.** An owner of the Workspace and the person who connected this computer can see it. Harnesty deletes it when you run `unshare` while the daemon is connected. If the daemon was not connected, run `unshare` again once it is. If you revoke the Machine in your Workspace, Harnesty deletes it within about an hour. `forget` alone does not delete it. An Agent does not get this path with the access you give it on the Gateway page: it sees a name such as `/shared-1a2b3c4d`. The command also confirms `Files` for this computer, and the name of the account that ran it is sent. Harnesty does not store the name: the workspace audit log keeps a keyed digest of it.

**When an Agent lists, reads or changes files, their names or their text go through Harnesty to that Agent.** Harnesty keeps the text encrypted for the time of the call and deletes it within minutes. What an Agent has read, it can keep. Harnesty keeps a list of what each Agent did, with the path of each file inside the shared folder, for as long as your audit log goes back. The app does not show this list. An owner of the Workspace can ask us for it at support@harnesty.com. The log on this computer, `/var/log/harnesty-daemon`, holds the same paths.

## Updates

The daemon updates itself. It asks your Workspace for a signed manifest, checks the signature against the release key it was built with, and runs the new version on trial. It keeps the new version when that version proves healthy, and returns to the version before it when it does not. You can also install a newer package over the old one.

The signature proves that a version is ours. It does not prove that it is the newest one: your Workspace names the version to run, and it can name an older version that we signed.

### Keep a Machine at one version

You can hold a Machine at one published version through the API of your Workspace. **A Machine you hold at one version gets no security fix until you release it.**

A key never acts as a person, so the call needs an agent or a service of your Workspace, and three things:

1. The identifier of the Machine, which `sudo harnesty-daemon status` prints.
2. A Mandate for that agent or service, with the verb `harnesty:daemon.update.pin`, the permission `write` and the Workspace Environment of the Machine. A Workspace owner issues it under `Trust Graph`, `Issue a Mandate`, with the Workspace as the scope. **It covers every Machine of the Workspace.**
3. An API key for the same agent or service and the same Workspace Environment, which a Workspace owner creates under `Settings`, `API keys`. Under `More`, set `Sign-in and security` to `Read and change`. Without that choice the key cannot hold a Machine at one version.

Then hold the Machine:

```bash
printf 'Authorization: Bearer %s\n' "$HARNESTY_TOKEN" |
  curl -X POST https://<your Workspace address>/api/v1/daemon/update/pin \
  -H @- \
  -H "Content-Type: application/json" \
  -d '{"machine": "<machine>", "channel": "stable", "version": "<version>"}'
```

The Machine asks for its version about once an hour, and moves to the one you name, an older one too. To release it, send the same call without `version`:

```bash
printf 'Authorization: Bearer %s\n' "$HARNESTY_TOKEN" |
  curl -X POST https://<your Workspace address>/api/v1/daemon/update/pin \
  -H @- \
  -H "Content-Type: application/json" \
  -d '{"machine": "<machine>", "channel": "stable"}'
```

## Check a release

Each release attaches the packages and the binaries for Intel and AMD processors (`amd64`, `linux-x64`) and for 64-bit ARM processors (`arm64`, `linux-arm64`). It also attaches these files:

- `SHA256SUMS`: the SHA-256 digest of every file of the release, except itself, `SHA256SUMS.sig` and `SHA256SUMS.kid`.
- `SHA256SUMS.sig`: the ES256 signature of `SHA256SUMS`, as R and S concatenated (64 bytes).
- `SHA256SUMS.kid`: the version of the key that signed `SHA256SUMS`.
- `update-manifest.json` and `update-manifest.json.sig`: the manifest a running daemon checks, and its signature.
- `release-manifest.json`: the version of the release and the monorepo commit it was built from.
- `THIRD-PARTY-NOTICES.txt`, and the source of each glibc version that a binary links.

The public half of each version of the release key is in `release-keys/` in this repository, as `release-signing-key-<version>.pem`. `SHA256SUMS.kid` holds the `<version>` to use. Convert the signature to DER, check it with that key, then check the digests:

```bash
python3 -c 'import sys;b=open(sys.argv[1],"rb").read();t=lambda x:(x.lstrip(b"\0") or b"\0");p=lambda x:(b"\0"+x if x[0]&128 else x);r,s=p(t(b[:32])),p(t(b[32:]));q=b"\x02"+bytes([len(r)])+r+b"\x02"+bytes([len(s)])+s;sys.stdout.buffer.write(b"\x30"+bytes([len(q)])+q)' SHA256SUMS.sig > SHA256SUMS.der
openssl dgst -sha256 -verify release-keys/release-signing-key-<version>.pem -signature SHA256SUMS.der SHA256SUMS
sha256sum --ignore-missing -c SHA256SUMS
```

`openssl` prints `Verified OK` for a good signature. Do not install a package when either check fails.

## Build from source

The daemon is a .NET project. `global.json` names the SDK version. A native build on Debian or Ubuntu also needs `clang` and `zlib1g-dev`. To build a native binary:

```bash
dotnet publish Harnesty.Daemon/Harnesty.Daemon.csproj -c Release -r linux-x64 -p:PublishAot=true
```

A daemon you build yourself updates itself too: once it is enrolled, it replaces itself with an official release that has a higher version than your build. A build is version 1.0.0 unless you add `-p:Version=<version>`, three numbers such as `1.2.3`.

## Licence

The Harnesty daemon is licensed under the Apache License, Version 2.0. `LICENSE` holds the text, `NOTICE` names the owner of the copyright, and `THIRD-PARTY-NOTICES.txt` the notices of the components that a release binary contains. `CONTRIBUTING.md` states how to send a change, and `SECURITY.md` how to report a vulnerability.
