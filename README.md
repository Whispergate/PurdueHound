# PurdueHound

<div style="text-align: center;">
<img src="assets/PurdueHound.png" alt="PurdueHound Logo" width="40%" >
</div>

BloodHound OpenGraph collector for OT/ICS device data. PurdueHound reads
passive and active observations of an OT environment, pcap captures, Zeek
logs, nmap XML, inventory CSVs, merges them into a device inventory, and
writes a BloodHound OpenGraph JSON payload where every observed interaction
becomes a directed attack-path edge. BloodHound then finds paths from an
IT-side foothold to physical process impact, for example:

```
AD User → MemberOf → Group → AdminTo → Engineering Workstation
        → Purdue_CanProgram → PLC → Purdue_Controls → Process Asset
```

> **OPSEC warning**: active ICS scanning can crash legacy PLCs, serial
> gateways and embedded HMIs. Collection is passive first. nmap ingestion is
> opt-in via `--nmap`, runs nothing on the network itself, and any nmap scan
> you feed it is your responsibility, only scan networks you are authorized
> to scan.

## How it works

1. **Collect**, point PurdueHound at evidence you already have: pcap files
   from a tap or span port, Zeek sensor logs, an nmap XML run (opt-in), or a
   manually maintained inventory CSV.
2. **Merge**, devices are keyed on MAC (survives DHCP), aliased with IPs,
   and deduplicated across sources with `first_seen`/`last_seen` spanning.
3. **Type**, device roles (PLC, HMI, engineering workstation, historian...)
   are inferred from vendor OUIs, protocol usage, traffic patterns and nmap
   evidence; every inference records its `role_evidence` so you can audit it.
4. **Export**, one OpenGraph JSON payload: upload it to BloodHound CE with
   your AD data and query the combined graph.

## Requirements

- Python 3.10 or later.
- BloodHound CE v8+ for generic graphs; v9.9+ to install the extension bundle
  in `schema/` as a structured graph (pathfinding and findings).
- Zeek 7.x (only if you want to replay pcaps to Zeek logs yourself; PurdueHound
  also parses pcaps natively).

## Install

pipx (recommended, installs the `purduehound` command on your PATH):

```bash
pipx install git+https://github.com/Whispergate/PurdueHound   # from GitHub
pipx install .                                               # from a clone
```

From source with uv:

```bash
git clone https://github.com/Whispergate/PurdueHound
cd PurdueHound
uv sync --extra dev
uv run pytest                     # 223 tests, no network needed
```

## Getting started

1. Collect or obtain captures of the OT network. A switch span port or a
   network tap is enough; do not actively scan a live plant.

   ```bash
   purduehound export --pcap tap-capture.pcap -o purduehound.json
   ```

   Multiple files merge into one inventory:

   ```bash
   purduehound export --pcap day1.pcap --pcap day2.pcap -o purduehound.json
   ```

2. In BloodHound CE, upload `purduehound.json` under **Ingest** (or the
   file-upload page) alongside your SharpHound/AzureHound data.

3. Set the node icons with an API token from **My Profile** >
   **API Key Management** (or a session JWT):

   ```bash
   purduehound icons --url http://bloodhound:8080 --token-id <id> --token-key <key>
   ```

4. Explore: search for `Purdue_` node kinds, or import the Cypher starter
   pack:

   ```bash
   purduehound queries -o purduehound-queries.zip
   ```

   then **Explore > Cypher > Saved Queries > Import** the zip.

## Update workflow

Re-uploading a newer export does not remove stale edges from the previous
one. Clear the PurdueHound edges first, wait for the analysis to finish, then
upload:

```bash
purduehound clear --url http://bloodhound:8080 --token-id <id> --token-key <key>
purduehound export --pcap new-capture.pcap -o purduehound.json
# upload purduehound.json
```

`clear` deletes only the `Purdue_*` edge kinds (no nodes) and waits on the
BloodHound datapipe before returning.

## Data sources

| Flag | Source | Notes |
|------|--------|-------|
| `--pcap` | pcap / pcapng, repeatable | Native protocol parsing with TCP stream reassembly; Ethernet, VLAN/QinQ, SLL and raw-IP link types; raw layer-2 PROFINET DCP and GOOSE frames |
| `--zeek` | Zeek log directory | JSON and tabular formats; conn/protocol logs; missing logs are skipped, never an error |
| `--nmap` | nmap XML | **Opt-in.** Passive for PurdueHound, but the scan itself is active. ICS NSE script evidence feeds role typing |
| `--inventory` | CSV `ip,mac,name,role,zone,notes` | Manual annotation, DHCP name resolution, MAC↔IP aliasing for sources that lack layer-2 data |
| `--zones` | zones.yaml | Subnet → Purdue level / IEC 62443 zone mapping |
| `--process-map` | CSV `device,asset` | `Purdue_Controls` edges to process assets; never inferred automatically |

## Protocol support

Protocols are never node or edge kinds in the graph, they are values of the
`protocols` property and `proto` evidence on edges. The graph model stays
stable as parsers are added.

| Tier | Protocol | Transport / port | Edge extraction |
|------|----------|------------------|-----------------|
| 1 | Modbus/TCP | TCP 502 | FC 1-4 → CanRead; FC 5/6/15/16 → CanWrite |
| 1 | S7comm | TCP 102 | Read Var → CanRead; Write Var (0x05) → CanWrite; block insert (0x28) and downloads (0x1A/0x1F) → CanProgram; PLC control (0x29) → CanReset |
| 1 | S7comm-plus | TCP 102 | Get*/Explore → CanRead; Set* → CanWrite; Create/DeleteObject → CanProgram; Invoke → CanOperate |
| 1 | EtherNet/IP + CIP | TCP/UDP 44818, 2222 | Read → CanRead; Write → CanWrite; Reset → CanReset; download services → CanProgram |
| 1 | DNP3 | TCP/UDP 20000 | Read → CanRead; Select/Operate → CanOperate; restart → CanReset |
| 1 | BACnet/IP | UDP 47808 | ReadProperty → CanRead; WriteProperty → CanWrite; ReinitializeDevice → CanReset |
| 1 | OPC UA binary | TCP 4840 | Read/Browse → CanRead; Write → CanWrite; Call → CanOperate; TLS degrades to CanReach |
| 2 | MELSEC / MC | TCP 5006/5007 | read/write; remote RUN → CanReset, STOP → CanOperate |
| 2 | Omron FINS | TCP/UDP 9600 | memory read/write; program transfer → CanProgram; mode change → CanReset |
| 2 | IEC 60870-5-104 | TCP 2404 | interrogation → CanRead; command ASDUs → CanOperate/CanWrite |
| 2 | PROFINET (DCP + RPC) | EtherType 0x8892, UDP 34964 | DCP Identify → inventory; Set → CanWrite; reset-to-factory → CanReset; RPC acyclic read/write |
| 2 | IEC 61850 MMS | TCP 102 | GetNameList → inventory; Read/Write; domain download → CanProgram |
| 2 | GOOSE | EtherType 0x88b8 | publisher → subscriber CanOperate (`goose_control` evidence property) |
| 2 | CODESYS V3 | TCP 2455 | POU download → CanProgram; variable read/write |
| 2 | PCWorx | TCP 1962 | identification → inventory (conservative) |
| 2 | Niagara Fox | TCP 1911/4911 | read/write ops |
| 2 | MQTT / Sparkplug B | TCP 1883/8883 | CONNECT/SUBSCRIBE → CanRead; PUBLISH → CanWrite with topic evidence |

Deferred: raw cyclic fieldbuses (EtherCAT, CC-Link IE, SERCOS, POWERLINK),
OPC DA (DCOM), serial-line taps. They still produce `Purdue_CanReach` from
connection metadata, degraded to reachability, never silence.

## Graph model

Node kinds (all prefixed `Purdue_`, all tagged with the `PurdueHound` kind):

| Kind | Meaning |
|------|---------|
| `Purdue_PLC` | Programmable controller (PLC, RTU, safety controller) |
| `Purdue_HMI` | Human-machine interface |
| `Purdue_EWS` | Engineering workstation |
| `Purdue_Historian` | Data historian |
| `Purdue_Server` | OT app server |
| `Purdue_NetworkDevice` | Switch / firewall / router seen in traffic |
| `Purdue_ProcessAsset` | Physical or logical process asset |
| `Purdue_Zone` | Purdue level / IEC 62443 zone container |

Edge kinds, every one traversable, every direction the attack direction:

| Edge | Meaning |
|------|---------|
| `Purdue_CanReach` | TCP/UDP reachability observed |
| `Purdue_CanRead` | Can read process data |
| `Purdue_CanWrite` | Can modify process data points |
| `Purdue_CanOperate` | Can issue control commands (start/stop/setpoint) |
| `Purdue_CanProgram` | Can upload/change program or logic |
| `Purdue_CanReset` | Can restart or reset the device |
| `Purdue_Controls` | Device actuates or supervises a process asset (from `--process-map`) |
| `Purdue_HostedIn` | Zone membership (from `--zones`) |
| `Purdue_CanBridge` | IT host (AD `Computer`) talking into the OT network (`--it-bridge`) |

Node ids are MACs when known (uppercase, no colons, colons break
pathfinding), otherwise IPs. `--owned` marks devices you control and anchors
the starter queries.

## Options

```
purduehound export --pcap capture.pcap [--pcap more.pcap] [--zeek <dir>]
                   [--nmap scan.xml] [--inventory devices.csv] [--zones zones.yaml]
                   [--process-map map.csv] [--owned IP|MAC|NAME] [--it-bridge]
                   [--min-connections N] -o purduehound.json
purduehound icons  --url http://bloodhound:8080 --token-id ID --token-key KEY
purduehound clear  --url http://bloodhound:8080 --token-id ID --token-key KEY [--timeout S]
purduehound queries -o purduehound-queries.zip
```

- `--min-connections N` (default 3) suppresses one-off `Purdue_CanReach`
  edges on chatty networks.
- `--it-bridge` emits `Purdue_CanBridge` edges from AD `Computer` nodes
  (matched by uppercase name property), off by default so a pure-OT upload
  in an AD-less BloodHound does not dangle stub nodes.
- `icons` accepts `--token-id`/`--token-key`, or `BH_TOKEN_ID`/`BH_TOKEN_KEY`
  environment variables; `clear` adds `--timeout` (default 600 seconds).

## Extension bundle

`schema/` contains a BloodHound v9.9+ extension bundle, `schema.json`,
`pz_rules.json` and `saved_queries.json` at the ZIP root. Installing it
converts the data from a generic graph (search + raw Cypher) to a structured
graph: pathfinding, privilege-zone rules for OT PLCs and the saved-query
starter pack become first-class. Upload the ZIP under OpenGraph management
(or `PUT /api/v2/extensions`).

## Release

Pushes to `main` are released automatically: GitHub Actions runs the test
suite, packages the extension bundle as `PurdueHound-v<version>.zip` (version
from `schema/schema.json`), and publishes it as a GitHub release. To cut a
release, bump `schema.version` in `schema/schema.json` and push to main.

Build a bundle locally with the same script the workflow uses:

```
python scripts/build_bundle.py
```

## Lab and tests

- `tests/`, pytest suite with synthetic captures and golden-file
  expectations; runs offline.
- `lab/generate_fixtures.py`, regenerates every pcap fixture deterministically.
- `lab/run_zeek.sh`, dockerized Zeek 7.0 replay (`zeek/zeek:7.0`).
- `lab/demo.sh`, end-to-end cross-check: the same traffic through the pcap
  path and the Zeek path must produce byte-identical graph output.

## OPSEC summary

- PurdueHound sends no packets. It reads evidence you already collected.
- Feed it captures from taps/span ports, not from scans of a live plant.
- `--nmap` ingestion is inert: it reads XML you produced. The scan is yours.
- Uploaded captures can leak plant topology, handle BloodHound instances
  holding OT data accordingly.

## Credits

- SpecterOps BloodHound OpenGraph documentation and Andy Robbins' attack
  graph model design posts.
- [CAPHound](https://github.com/chryzsh/CAPHound) by chryzsh, the CLI shape
  (export / icons / clear / queries), the edge-clearing update workflow and
  the API client patterns are adapted from it.
- The 4SICS Geek Lounge ICS captures, the public dataset used to validate
  the collectors against real plant traffic.

## Licence

See [LICENSE](LICENSE).
