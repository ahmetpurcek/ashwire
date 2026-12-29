# Ashwire lab

Runs the real engine against a synthetic office: 11 mock devices, generated
traffic, mock endpoint agents. No live network is used.

    cmake -S . -B build && cmake --build build -j
    ctest --test-dir build -L lab --output-on-failure -j7

## Isolation

* Each test moves itself into an empty user + network namespace (only `lo`).
  If the system does not allow that, the test is skipped (exit code 77).
* Configuration, database and certificates live in a throwaway directory under
  `/tmp/ashwire-lab-*`, removed at the end. `ASHWIRE_LAB_KEEP=1` keeps it.
* Raw sockets are replaced at link time (`--wrap`, see `lab_wire.c`). ARP frames
  the engine sends are counted in memory and go nowhere.

## Tests

| Test | Question |
| --- | --- |
| `lab_posture` | What do the grade and the compliance matrix say without evidence? |
| `lab_detection` | Which attacks are recognised, and what does a normal day raise? |
| `lab_sandbox` | Does analysing an uploaded capture leave the live engine alone? |
| `lab_capture` | Whom does the engine ARP-spoof under each capture mode? |
| `lab_agents` | Is what agents report attributed to the right machine? |
| `lab_response` | What does AEGIS remember across restarts? |
| `lab_restart` | What survives a restart or crash of the real `ashwire` binary? |
| `lab_feeds` | Do threat lists, rules and CVE data stay right when downloads fail, stop halfway or bring only a part? |
| `lab_routers` | Are periodic calls, slow scans and uploads judged right when only a router's NetFlow/IPFIX records tell of them? |
| `lab_scale` | Is a site with 4,096 devices watched as completely as a small office, and how long does it take? |
| `lab_ipv6` | Is IPv6 traffic counted for the right device: temporary addresses, devices without IPv4, impostors? |
| `lab_detection_ipv6` | `lab_detection` once more with the same traffic sent over IPv6. |

## Reading the result

* `ok` / `FAIL`: ordinary checks. A FAIL fails the test.
* `XFAIL [ID]`: a known defect was reproduced. The test stays green.
* `XPASS [ID]`: the defect is gone. The test fails on purpose: replace
  `LAB_KNOWN_DEFECT(id, cond, ...)` with `LAB_CHECK(cond, ...)`, which turns it
  into a regression test.
* `ASHWIRE_LAB_STRICT=1` makes every XFAIL fail, to see what is still open.

The condition in `LAB_KNOWN_DEFECT` always states the *correct* behaviour.

## Adding a scenario

Build traffic with `lab_traffic.h` (`lab_cap_new`, `lab_tls`, `lab_dns`, ...),
write it with `lab_cap_write` and replay it. Use `lab_boot` when a scenario
needs its own engine lifetime. Pair every defect with a control check that shows
the setup works, so that an XFAIL cannot come from a broken test.
