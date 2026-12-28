# Changelog

## 0.3.1

- Hermes: when the host isn't holding the reply (`reply_guard: after`, or no `hold_stream`), a reply Shield can't check, or can't check within 20 seconds, is replaced by a notice. The original used to go out. That holds too when the check can't be started.
- New-host check: an address written without `https://` (`www.example.net/page`) counts as a new host, in web, fetch and browser tools and in the `url` field of any other tool. So do an address written as a number (`2130706433`) and one with a single label (`localhost:8080/docs`) in an address field of a tool that loads pages. File names, button names, page expressions, formats and request headers do not.
- Tool pinning: warnings also cover look-alike letters, and names of fields in a tool's input schema.
- Both engines treat the same characters as blank.
- `axiom_shield.__version__` matches the release.
- Known limits: loading, plugins that rewrite calls, and scripts.
- CI also runs on macOS.

## 0.3.0

- M2 exit guard. First version with all three modules.
