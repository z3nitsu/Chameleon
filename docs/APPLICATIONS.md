# Offline application intake

The v0.2 development CLI identifies and retains a single authorized, harmless Linux application as data. It never invokes the program, its interpreter or a dependency resolver. The existing controllers continue to accept only their reviewed fixtures.

## Inspect a file

Use a regular file on trusted local storage. Keep its directory and ancestors under trusted control throughout inspection. Avoid network mounts, shared folders and cloud placeholders. On Linux use a root-owned or operator-owned file and parent directory with no group or other write access. Choose simple path components containing letters, digits, dots, underscores and hyphens. Symlinks and hard links are refused. On Windows the inspection command rejects UNC paths, mapped network drives, reparse points and alternate data streams.

```sh
python -m chameleon application inspect ./example
```

The input must be at most 16 MiB. Chameleon recognizes little-endian x86-64 ELF executables and position-independent images with at most 128 program headers and a file-backed executable entry point. It checks load segment bounds and reports whether an interpreter segment exists. It makes no determination about dependency availability, behavior, loader compatibility or safety.

The JSON result includes the original file's SHA-256, byte size, ELF type, architecture and `execution_allowed: false`. Compare the digest with an independently trusted build record before import. The inspection result alone cannot establish provenance.

## Retain and verify on Linux

Choose an exclusive directory outside the repository, evidence roots, lab state and boot inputs. The following commands assume that `PIN` holds the trusted lowercase 64-character digest.

```sh
mkdir -m 700 "$HOME/chameleon-applications"
python -m chameleon application import ./example --store "$HOME/chameleon-applications" --sha256 "$PIN"
python -m chameleon application verify --store "$HOME/chameleon-applications" --sha256 "$PIN"
```

Import checks the bytes in memory and atomically installs a new mode 0600 file named `<digest>.cham`. It refuses existing entries. The format consists of the ASCII string `CHAMELEON-APPLICATION`, one zero byte, version byte 1 and the exact input bytes. Verification checks the private directory and file, framing, original digest and ELF structure without consulting the source file. The operator must protect the stored bytes and trusted pin separately. The format provides no encryption.

A failed publication can leave a private staging file or an installed entry if the final readback failed. Preserve unexpected entries for investigation. Verify any installed entry before relying on it. Use an operator-managed storage quota to limit total space across imports.
