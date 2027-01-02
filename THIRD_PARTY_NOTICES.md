# Third-party components

The repository links to these independent projects. Downloaded executables are excluded from Git.

| Component | Purpose | License information |
| --- | --- | --- |
| [VeraCrypt](https://github.com/veracrypt/VeraCrypt) | Encrypted volume and filesystem integration | [Upstream license](https://github.com/veracrypt/VeraCrypt/blob/master/License.txt), including inherited TrueCrypt terms |
| [age](https://github.com/FiloSottile/age) | Keyfile encryption and plugin client | [BSD 3-Clause](https://github.com/FiloSottile/age/blob/main/LICENSE) |
| [age-plugin-yubikey](https://github.com/str4d/age-plugin-yubikey) | Hardware PIV operations | [MIT](https://github.com/str4d/age-plugin-yubikey/blob/main/LICENSE-MIT) or [Apache 2.0](https://github.com/str4d/age-plugin-yubikey/blob/main/LICENSE-APACHE) |
| [.NET Runtime](https://github.com/dotnet/runtime) | Self-contained Windows desktop runtime | [MIT](https://github.com/dotnet/runtime/blob/main/LICENSE.TXT) and bundled third-party notices |
| [.NET Windows Desktop](https://github.com/dotnet/windowsdesktop) | Windows Forms desktop framework | [MIT](https://github.com/dotnet/windowsdesktop/blob/main/LICENSE) and dependency notices |

Release packages must include the license texts and notices for every bundled dependency, including Go module dependencies and the exact published .NET runtime packages. Attribution in this document does not replace those obligations.

PKCS#11 is an OASIS standard. Interoperability declarations in the provider identify the relevant specification and any imported header license alongside their source.
