# Third-Party Notices

## GoSearch (Optional External Provider)
- **Project:** `ibnaleem/gosearch`
- **Repository:** https://github.com/ibnaleem/gosearch
- **Pinned Reference Commit:** `f512612242844b81a3fa5dece63d58f52697444e` (2026-11-16)
- **License:** GNU General Public License v3.0 (GPL-3.0)
- **Distribution Model:** OpenTrace does **not** bundle, copy, modify, or statically link GoSearch source code or binaries. `GoSearchProvider` invokes an operator-installed external `gosearch` binary over an isolated subprocess (`OPENTRACE_GOSEARCH_EXECUTABLE_PATH` or `PATH`) solely for public username-discovery checks. Operators who choose to install and use GoSearch must comply with the upstream GPL-3.0 license terms.
