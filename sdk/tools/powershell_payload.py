#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Writes the PowerShell payload of a LiberNT release:
#   libernt-powershell-<release>-<arch>.msi
# PowerShell 7 (MIT) from the official release zip, installed to Program Files\PowerShell\7
# and registered under HKLM\SOFTWARE\Microsoft\PowerShellCore\InstalledVersions the way the
# official MSI registered it, which is where %SystemRoot%\System32\WindowsPowerShell\v1.0\
# powershell.exe (base/applications/powershell) looks for pwsh.exe. PowerShell publishes no MSI
# from 7.6 on, only the zip, so LiberNT packages it. The MSI is written by wixl (msitools).

import argparse
import hashlib
import shutil
import subprocess
import sys
import tempfile
import urllib.request
import uuid
import zipfile
from pathlib import Path
from xml.sax.saxutils import quoteattr

VERSION = "7.7.0"
SOURCES = {
    "amd64": ("https://github.com/PowerShell/PowerShell/releases/download/v7.7.0/PowerShell-7.7.0-win-x64.zip",
              "7c74e03b20a75b59715847439d046a6214b1863ee79b187872980f139bb4a05f"),
}
MSI_ARCH = {"amd64": ("x64", "ProgramFiles64Folder", "yes")}
UPGRADE_NAMESPACE = uuid.UUID("6f0c2d8a-3b7e-4e15-9a4d-2c81f5e7b390")
INSTALLED = r"SOFTWARE\Microsoft\PowerShellCore\InstalledVersions"
APP_PATH = r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\pwsh.exe"
COUNT = [0]


def sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def directory_xml(path, win64, components, indent):
    lines = []
    for entry in sorted(path.iterdir()):
        COUNT[0] += 1
        if entry.is_dir():
            lines.append(f'{indent}<Directory Id="d{COUNT[0]}" Name={quoteattr(entry.name)}>')
            lines += directory_xml(entry, win64, components, indent + "  ")
            lines.append(f"{indent}</Directory>")
        else:
            ident = f"c{COUNT[0]}"
            components.append(ident)
            lines.append(f'{indent}<Component Id="{ident}" Guid="*" Win64="{win64}">'
                         f'<File Id="f{ident}" Source={quoteattr(str(entry))} KeyPath="yes"/></Component>')
    return lines


def write_msi(stage, arch, release, version, output, work):
    wixl_arch, folder, win64 = MSI_ARCH[arch]
    upgrade = str(uuid.uuid5(UPGRADE_NAMESPACE, arch)).upper()
    instance = "{" + str(uuid.uuid5(UPGRADE_NAMESPACE, "installed-" + arch)).upper() + "}"
    components = []
    lines = "\n".join(directory_xml(stage, win64, components, "            "))
    refs = "\n".join(f'      <ComponentRef Id="{c}"/>' for c in components)
    wxs = work / "powershell.wxs"
    wxs.write_text(f'''<?xml version="1.0" encoding="utf-8"?>
<Wix xmlns="http://schemas.microsoft.com/wix/2006/wi">
  <Product Id="*" Name="PowerShell {VERSION} (LiberNT {release})" Language="1033" Version="{version}"
           Manufacturer="LiberNT" UpgradeCode="{upgrade}">
    <Package InstallerVersion="500" Compressed="yes" InstallScope="perMachine"/>
    <MajorUpgrade DowngradeErrorMessage="A newer PowerShell is already installed."/>
    <Media Id="1" Cabinet="powershell.cab" EmbedCab="yes"/>
    <Directory Id="TARGETDIR" Name="SourceDir">
      <Directory Id="{folder}">
        <Directory Id="PowerShellFolder" Name="PowerShell">
          <Directory Id="INSTALLDIR" Name="7">
{lines}
            <Component Id="registration" Guid="*" Win64="{win64}">
              <RegistryValue Root="HKLM" Key={quoteattr(INSTALLED + "\\" + instance)} Name="InstallLocation"
                             Type="string" Value="[INSTALLDIR]" KeyPath="yes"/>
              <RegistryValue Root="HKLM" Key={quoteattr(INSTALLED + "\\" + instance)} Name="SemanticVersion"
                             Type="string" Value="{VERSION}"/>
              <RegistryValue Root="HKLM" Key={quoteattr(APP_PATH)} Type="string" Value="[INSTALLDIR]pwsh.exe"/>
              <RegistryValue Root="HKLM" Key={quoteattr(APP_PATH)} Name="Path" Type="string" Value="[INSTALLDIR]"/>
            </Component>
          </Directory>
        </Directory>
      </Directory>
    </Directory>
    <Feature Id="PowerShell" Level="1">
{refs}
      <ComponentRef Id="registration"/>
    </Feature>
  </Product>
</Wix>
''')
    subprocess.run(["wixl", "-a", wixl_arch, "-o", str(output), str(wxs)], check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--arch", required=True, choices=sorted(SOURCES))
    parser.add_argument("--release", required=True, help="payload release, e.g. 7.7.0-1")
    parser.add_argument("--zip", type=Path, help="the official zip, instead of downloading it")
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()

    if not shutil.which("wixl"):
        sys.exit("wixl (msitools) is required")
    url, expected = SOURCES[args.arch]
    numbers = [int(part) for part in args.release.split("-", 1)[0].split(".")[:3]]
    numbers += [0] * (3 - len(numbers))
    version = ".".join(str(n) for n in numbers + [int(args.release.rsplit("-", 1)[1])])
    args.out.mkdir(parents=True, exist_ok=True)
    output = args.out / f"libernt-powershell-{args.release}-{args.arch}.msi"
    with tempfile.TemporaryDirectory() as work:
        work = Path(work)
        source = args.zip
        if source is None:
            source = work / Path(url).name
            urllib.request.urlretrieve(url, source)
        if sha256(source) != expected:
            sys.exit(f"{source}: SHA-256 does not match {expected}")
        stage = work / "stage"
        with zipfile.ZipFile(source) as archive:
            archive.extractall(stage)
        if not (stage / "pwsh.exe").is_file():
            sys.exit(f"{source} lacks pwsh.exe")
        write_msi(stage, args.arch, args.release, version, output, work)
    print(f"{sha256(output)}  {output.name}  {output.stat().st_size} bytes")


if __name__ == "__main__":
    main()
