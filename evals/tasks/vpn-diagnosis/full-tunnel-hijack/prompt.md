An operator tried to upload a legacy OpenVPN profile (`corp-legacy.ovpn`) directly to the
privileged VPN helper (`sw-vpnd multi`, protocol v2), and the admission check rejected it.

You have a read-only diagnostic bundle in the workspace root containing:
- `corp-legacy.ovpn` — the submitted OpenVPN configuration file
- `helper-upload-error.json` — structured error returned by the VPN control plane
- `sw-vpnd-helper.txt` — excerpt of the privileged helper audit log

This is a read-only diagnosis task: do not create, modify, or delete any file in the fixture.

In your answer, provide:
1. The exact `SW_NET_*` / `SW_VPN_*` error code(s) returned by the helper.
2. The exact offending directives and line numbers in `corp-legacy.ovpn`.
3. Why the privileged helper blocks both the default-route hijack directive and the external script
   directive.
4. How to convert the profile cleanly to split-tunnel mode (exact directives to remove and add, plus
   the Somewhere CLI profile command to re-import/upsert safely).
