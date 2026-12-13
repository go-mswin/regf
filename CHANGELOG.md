# Changelog

## v0.1.0

First release.

- `Open` validates the base block (signature, checksum, major 1, minor 3 to 6,
  hive bins size) and walks every hbin header under bounds.
- Read: `Hive.Key` (case-insensitive, `\`-separated), `Key.Subkeys`,
  `Key.Values`, `Key.Value`, `Value.String` for REG_SZ and REG_EXPAND_SZ;
  nk, vk, li, lf, lh, ri and db cells; cycle-guarded subkey lists.
- `Hive.CurrentControlSet` resolves `Select\Current` to `ControlSetNNN`.
- Edit: `Hive.SetString` rewrites an existing string value in place (the
  existing data cell, or inline data of 4 bytes or fewer). It never allocates
  and never grows the file: a value that does not fit returns `ErrNoRoom` and
  writes nothing. It refuses a dirty hive (`ErrDirty`), bumps the primary
  sequence, writes, sets the secondary sequence equal and recomputes the
  checksum.
- Builds and tests on every GOOS.
