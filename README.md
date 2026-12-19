# cavchat-p2p

Direct connections engine for CavCode remote sessions: one Rust engine on
[iroh](https://iroh.computer) that CavCode (host) and the CavChat apps
(clients) drive to move a remote session off the relay when the two devices
can reach each other, and to run local sessions when the relay is out of
reach.

The wire contract is `docs/DIRECT.md` in `orelvis15/cavchat-cloud`.

## Licence

Proprietary. Copyright (c) 2026 Bit Lake Lab. All rights reserved.
