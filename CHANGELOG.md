# Changelog

## 0.3.1

- Hermes: when the host isn't holding the reply (`reply_guard: after`, or no `hold_stream`), a reply Shield can't check, or can't check within 20 seconds, is replaced by a notice. The original used to go out.
- New-host check: an address written without `https://` (`www.example.net/page`) counts as a new host, in web, fetch and browser tools and in the `url` field of any other tool. So does an address written as a number (`2130706433`). File names, button names and page expressions do not.
- Tool pinning: warnings also cover look-alike letters, and names of fields in a tool's input schema.
- `axiom_shield.__version__` matches the release.
- Known limits: loading, plugins that rewrite calls, and scripts.
- CI also runs on macOS.

## 0.3.0

- M2 exit guard. First version with all three modules.
