# Hestia NTN Dongle Quick Start

This guide has four chapters, one for each dongle type and firmware:

1. [A1 / A2](#chapter-1--a1--a2)
2. [GEO, A1 plus / A2 plus](#chapter-2--geo-a1-plus--a2-plus)
3. [LEO, A1 plus / A2 plus](#chapter-3--leo-a1-plus--a2-plus)
4. [LoRa settings and query (A2 / A2 plus)](#chapter-4--lora-settings-and-query-a2--a2-plus)

**Which chapter is mine?** Check the information label on the dongle for the model name: **A1**, **A2**, **A1 plus** or **A2 plus**.

Chapters 1–3 split the work into **setup**, **query**, **upload** and **downlink**, so you can test one thing at a time. Chapter 4 covers LoRa configuration and keys. Once each step works on its own, you can combine options in one command.

Everything is controlled over **Modbus RTU** with `ntn_modbus_master_sample.py`. Replace `<PORT>` with your serial port (for example `/dev/ttyUSB0` or `COM3`).

## 0. Install

```bash
git clone https://github.com/CREATIVE5-io/Hestia-sample-Python
cd Hestia-sample-Python
pip install -r requirements.txt
```

### How the script runs

- **One-shot commands** (`--ntn_config`, `--csq_gps_interval`, `--plmn`, `--network_registration_status`, `--ntn_query ... --ntn_query_once`) do their job and exit.
- **Everything else runs the status loop.** Every `--interval` seconds (default `600`), the script logs the status register, upload availability, RSRP/SINR and GPS position. If you pass `--ntn_query` or `--upload`, it also runs the queries and sends the uplink. Press **Ctrl+C** to stop.
- `--dl` starts a background thread that prints every downlink the dongle receives.
- Everything is logged to `ntn_modbus.log`. Use `--log_file ''` to turn file logging off.
- Only one script can use the serial port at a time.

---

## Chapter 1 — A1 / A2

A1 and A2 support only the **common** options (the first group in `--help`). The following options are for A1 plus / A2 plus and don't work on A1 or A2: `--ntn_trigger`, `--ntn_query`, `--plmn`, `--leo_config`, `--mobuf`, `--network_registration_status`.

Set `--type` to match the dongle firmware: `UDP` (default) or `NIDD`.

### 1.1 Setup

**UDP server and APN (UDP firmware only, one time):**

```bash
python ntn_modbus_master_sample.py --port <PORT> --ntn_config --ip <UDP server IP> --remote_port <port> --apn <apn>
```

- `--local_port` is optional (default `55001`).
- The settings are saved on the dongle. **Unplug and replug the dongle** so they take effect.
- NIDD firmware doesn't need this step.

**CSQ/GPS read interval (optional):** sets how often the dongle reads signal and GPS from the module. The value is saved to EEPROM.

```bash
python ntn_modbus_master_sample.py --port <PORT> --csq_gps_interval 10     # off | 1 | 10 | 30 | 60 (min) | default
python ntn_modbus_master_sample.py --port <PORT> --csq_gps_interval get    # read back only
```

### 1.2 Query

Run the status loop with no upload, polling every 60 s:

```bash
python ntn_modbus_master_sample.py --port <PORT> --interval 60                # UDP firmware
python ntn_modbus_master_sample.py --port <PORT> --interval 60 --type NIDD    # NIDD firmware
```

At startup the script logs device info (SN, model, FW/HW version, IMSI). Each iteration it logs:

- **status register `0xEA71`**: `0x1F` means ready on UDP firmware (AT ready, downlink ready, SIM ready, registered, socket ready). `0x0F` means ready on NIDD firmware, which has no socket bit.
- **upload availability** (`0xEA7D`, `0` = ready)
- **RSRP / SINR** and **latitude / longitude**

Wait until the status register shows ready before you test uplink or downlink.

### 1.3 Upload

Each command sends one uplink per status loop iteration (every 60 s here):

```bash
# Signal + GPS (default --ud_type all)
python ntn_modbus_master_sample.py --port <PORT> --interval 60 --upload

# Signal only: {"c":[rsrp,sinr]}   GPS only: {"g":[lat,lon]}
python ntn_modbus_master_sample.py --port <PORT> --interval 60 --upload --ud_type signal
python ntn_modbus_master_sample.py --port <PORT> --interval 60 --upload --ud_type gps

# Your own text, sent as-is
python ntn_modbus_master_sample.py --port <PORT> --interval 60 --ud_data "Hello Hestia"

# Payload size test: exactly 150 bytes of 1234567890...
python ntn_modbus_master_sample.py --port <PORT> --interval 60 --ud_fill --ud_size 150
```

- Add `--type NIDD` for NIDD firmware.
- After each uplink, the script waits for the dongle's ACK (`0xF060`/`0xF061`) and logs the reply.

**CeresGate gateway (all modules, MCU firmware version starting with `E`, UDP only):**

1. Register and log in at https://ceresgate.aiotxems.io to get the gateway IP and port.
2. Write them to the dongle with `--ntn_config` ([1.1](#11-setup)), then unplug and replug it.
3. Add `--ceresgate` to your upload/downlink commands:

```bash
python ntn_modbus_master_sample.py --port <PORT> --interval 60 --upload --dl --ceresgate
```

- The MCU firmware version is logged at startup (`FW ver`). If it doesn't start with `E`, the script exits with `'--ceresgate' not supported`.
- Each uplink is prefixed with the dongle's 15-digit IMSI. Downlinks are hex-decoded, and repeated downlinks are flagged.

### 1.4 Downlink

Listen for downlinks without uploading:

```bash
python ntn_modbus_master_sample.py --port <PORT> --dl
```

Send a message from your UDP server (or the NIDD platform) to the dongle. The script prints the length and data of each downlink as it arrives.

To test the round trip, run upload and downlink together:

```bash
python ntn_modbus_master_sample.py --port <PORT> --interval 60 --upload --dl
```

---

## Chapter 2 — GEO, A1 plus / A2 plus

GNSS, UDP uplink/downlink and mode switching are handled by the Hestia application firmware. You don't need the `AT#X*` commands for any of this.

### 2.1 Setup

**UDP server and APN (one time):** same as [1.1](#11-setup).

```bash
python ntn_modbus_master_sample.py --port <PORT> --ntn_config --ip <UDP server IP> --remote_port <port> --apn <apn>
```

Unplug and replug the dongle afterwards.

**CSQ/GPS read interval (optional):** same as [1.1](#11-setup), `--csq_gps_interval <off|1|10|30|60|default|get>`.

**PLMN (optional):** set the NTN PLMN with `AT+ESOPLMN`, available as `--plmn`.

```bash
python ntn_modbus_master_sample.py --port <PORT> --plmn <MCCMNC>   # e.g. your Terrestar MCCMNC
python ntn_modbus_master_sample.py --port <PORT> --plmn get        # show override / effective PLMN
python ntn_modbus_master_sample.py --port <PORT> --plmn auto       # clear, back to automatic selection
```

- The PLMN is a 5–6 digit MCCMNC. It's saved on the dongle and applied the next time the dongle enters NTN mode.
- If the dongle is already in NTN mode, it re-selects the network immediately.
- After 5 failed attempts in a row, it falls back to automatic network selection.

### 2.2 Why does the dongle boot in TN mode?

This is by design. The dongle **always boots in TN mode**, and the firmware never switches networks on its own. The host controls mode changes.

After each power-up, your host application should:

1. send `GNSS_TRIGGER` and wait for a valid fix ([2.4](#24-switch-to-ntn-geo)),
2. send `NTN_TRIGGER`.

These settings **are** kept across power cycles:

- the UDP server, port and APN from `--ntn_config`,
- the PLMN from `--plmn`.

### 2.3 Query

**One-time snapshot** (no status loop, exits when done):

```bash
python ntn_modbus_master_sample.py --port <PORT> --ntn_query all --ntn_query_once        # every status query
python ntn_modbus_master_sample.py --port <PORT> --ntn_query nstate ncheck --ntn_query_once
python ntn_modbus_master_sample.py --port <PORT> --network_registration_status           # sends AT+CEREG?
```

**Continuous monitoring** (repeats every 60 s):

```bash
python ntn_modbus_master_sample.py --port <PORT> --ntn_query nstate nsignal nreg --interval 60
```

The queries that matter most for GEO:

| Query | Shows |
|---|---|
| `NSTATE` | current state, registered, socket open (state values below) |
| `NCHECK` | readiness bitmap, also logged as named flags (`sim_ready`, `gnss_fix_valid`, `ntn_registered`, `socket_open`, …) |
| `NGNSS` | GNSS fix status and position |
| `NSIGNAL` | signal quality |
| `NREG` | registration status |
| `NERR` | last error |
| `NVER` | firmware version |

`NSTATE` `state` values on GEO:

| `state` | Meaning |
|---|---|
| `boot` | starting up, not in a mode yet. Wait. |
| `tn` | terrestrial LTE-M (the mode after every power-up) |
| `gnss` | getting a GNSS fix. GEO stays here after the fix until the next trigger. |
| `sgp4` | pass prediction (LEO only, not used on GEO) |
| `ntn` | GEO satellite mode |
| `idle` | low-power standby, LTE/NTN offline |

### 2.4 Switch to NTN (GEO)

**Step 1. Get a GNSS fix.**

```bash
python ntn_modbus_master_sample.py --port <PORT> --ntn_trigger gnss --ntn_query nstate ngnss --interval 60
```

This switches the dongle to GNSS mode and logs the mode and GNSS fix every 60 s. A fix can take up to 180 s. Once `NGNSS` shows a valid fix with your real latitude/longitude, press **Ctrl+C**.

If there's no fix after 180 s, the attempt has timed out. The dongle stays in `gnss` and doesn't retry on its own. Check the GNSS antenna and its view of the sky, then run the same command again to resend the GNSS trigger.

**Step 2. Switch to NTN and wait for registration.**

```bash
python ntn_modbus_master_sample.py --port <PORT> --ntn_trigger ntn --ntn_query nstate nreg --interval 60
```

Check the `NSTATE` line in the log. The `state` field tells you which mode the dongle is actually in:

```
NSTATE: {'state': 'tn', 'exit_reason': '0', 'registered': '0', 'sock_open': '0'}    <- still TN, not switched yet
NSTATE: {'state': 'ntn', 'exit_reason': '0', 'registered': '1', 'sock_open': '1'}   <- switched to NTN and registered
```

- **Connecting to the NTN network takes several minutes.** `state` may show `tn` (or `gnss`) for a while after `NTN_TRIGGER sent`. That's normal. Leave the step 2 command running: it sends `NTN_TRIGGER` once at startup and then only queries, every 60 s.
- **Don't re-run the step 2 command, or send `--ntn_trigger ntn` again, while you wait.** Each run sends another `NTN_TRIGGER`, which can disrupt the modem's state machine mid-attach. If you stopped the script, keep checking with a query-only command:

  ```bash
  python ntn_modbus_master_sample.py --port <PORT> --ntn_query nstate nreg --interval 60
  ```

- Wait until `state` = `ntn`, `registered` = `1`, `sock_open` = `1`, and the status register `0xEA71` reads `0x1F`.

Then press **Ctrl+C** and go on to upload and downlink. The dongle stays in NTN mode after the script exits.

To confirm it's still in NTN mode before an upload or downlink test:

```bash
python ntn_modbus_master_sample.py --port <PORT> --ntn_query nstate --ntn_query_once
```

To return to terrestrial LTE-M: `--ntn_trigger tn`. `NSTATE` should then show `state` = `tn`.

### 2.5 Upload

Each command sends one UDP uplink every 60 s:

```bash
# Signal + GPS
python ntn_modbus_master_sample.py --port <PORT> --interval 60 --upload

# Signal only / GPS only
python ntn_modbus_master_sample.py --port <PORT> --interval 60 --upload --ud_type signal
python ntn_modbus_master_sample.py --port <PORT> --interval 60 --upload --ud_type gps

# Your own text
python ntn_modbus_master_sample.py --port <PORT> --interval 60 --ud_data "Hello Hestia"
```

CeresGate (`--ceresgate`, MCU firmware version starting with `E`) works the same way as in [1.3](#13-upload).

The same commands work in TN mode (after `--ntn_trigger tn`). That's a quick way to check the path to your UDP server before you try satellite.

### 2.6 Downlink

```bash
python ntn_modbus_master_sample.py --port <PORT> --dl
```

Send a UDP packet from your server to the dongle's IP and local port (default `55001`). The script prints each downlink as it arrives.

To test the round trip, run upload and downlink together:

```bash
python ntn_modbus_master_sample.py --port <PORT> --interval 60 --upload --dl
```

---

## Chapter 3 — LEO, A1 plus / A2 plus

The LEO firmware works with Sateliot low-orbit satellites. A satellite is overhead for only a few minutes per pass, so the flow is different from GEO:

- The dongle needs a **TLE** (satellite orbit) and a **GNSS position** to predict the next pass with SGP4.
- Like GEO, it **boots in TN mode**. If LTE-M connects, it stays in TN and never starts waiting for passes. You start the LEO flow with a GNSS trigger ([3.1](#31-setup-load-the-tle-and-start-the-leo-flow)).
- Between passes it waits in `idle`. It wakes up and attaches about 20 s before the satellite reaches its highest point.
- During the pass it **sends the auto-MO queue automatically** ([3.3](#33-upload-auto-mo-queue)), checks for downlinks, then goes back to `idle`.
- If the GNSS fix times out (300 s), the firmware uses its built-in default coordinates.

### 3.1 Setup: load the TLE and start the LEO flow

Load the TLE and send the GNSS trigger in one command. Pick one TLE source:

```bash
# From CelesTrak by NORAD catalog number (60534 = SATELIOT_2); needs internet
python ntn_modbus_master_sample.py --port <PORT> --leo_config --tle_norad 60534 --ntn_trigger gnss --ntn_query nstate nextpass --interval 60

# From CelesTrak by exact satellite name
python ntn_modbus_master_sample.py --port <PORT> --leo_config --tle_name SATELIOT_2 --ntn_trigger gnss --ntn_query nstate nextpass --interval 60

# From a local 3-line file: line 1 = SATELIOT_<id>, lines 2-3 = the TLE
python ntn_modbus_master_sample.py --port <PORT> --leo_config --tle_file tle.txt --ntn_trigger gnss --ntn_query nstate nextpass --interval 60
```

`--leo_config` writes the target satellite ID and TLE, then `--ntn_trigger gnss` moves the dongle out of TN. With a valid TLE, the firmware goes through these states (watch `NSTATE`):

`tn` → `gnss` (fix, up to 300 s) → `sgp4` (pass prediction) → `idle` (waiting for the pass)

- If the GNSS fix times out, the LEO firmware uses its built-in default coordinates and carries on. It doesn't stop in `gnss` the way GEO does.
- Once `NSTATE` shows `idle` and `NEXTPASS` shows a pass, press **Ctrl+C**. The dongle keeps waiting for the pass on its own.
- As with GEO, send the trigger once and keep querying. Don't resend `--ntn_trigger` while the dongle is moving through the states.
- `--ntn_trigger sgp4` only recalculates the next pass in the background, for example after you load a new TLE. It doesn't move the dongle out of TN.

TLEs go out of date. Reload the TLE every few days, or the pass predictions drift.

### 3.2 Query

**Next pass** (AOS / TCA / LOS in UTC, max elevation):

```bash
python ntn_modbus_master_sample.py --port <PORT> --ntn_query nextpass --ntn_query_once
```

The reply is `!NEXTPASS: <sat>,<aos>,<tca>,<los>,<max_el>`, or `NONE` if no pass is predicted yet (no TLE or no GNSS position).

**Readiness snapshot:**

```bash
python ntn_modbus_master_sample.py --port <PORT> --ntn_query nstate ncheck ngnss ntle --ntn_query_once
python ntn_modbus_master_sample.py --port <PORT> --ntn_query all --ntn_query_once
```

| Query | Shows |
|---|---|
| `NSTATE` | current state, registered, socket open (state values below) |
| `NCHECK` | readiness flags: `gnss_fix_valid`, `tle_valid`, `ntn_registered`, `mo_queue_pending`, … |
| `NTLE` | stored TLE(s) |
| `NEXTPASS` | next predicted pass |
| `MOBUF` | auto-MO queue depth |
| `NMO` | `<queue_depth>,<queue_bytes>,<mo_sent_count>,<last_sent_ts>` |
| `SIB32` | latest raw satellite ephemeris received during a pass |

`NSTATE` `state` values on LEO:

| `state` | Meaning |
|---|---|
| `boot` | starting up, not in a mode yet. Wait. |
| `tn` | terrestrial LTE-M (the mode after every power-up) |
| `gnss` | getting a GNSS fix (falls back to default coordinates after 300 s) |
| `sgp4` | predicting the next pass from the TLE(s) |
| `idle` | waiting for the next pass |
| `ntn` | attached to the satellite during a pass |

**Monitoring through a pass** (every 30 s):

```bash
python ntn_modbus_master_sample.py --port <PORT> --ntn_query nstate nextpass nmo --interval 30
```

### 3.3 Upload (auto-MO queue)

On LEO, uplink goes through the **MO queue**, not `--upload`. You fill the queue at any time, and the firmware sends it on its own during the next pass, so the script doesn't need to be running then. The queue is kept across power cycles.

**Step 1. Clear the queue** (optional, removes old payloads):

```bash
python ntn_modbus_master_sample.py --port <PORT> --mobuf_clear --ntn_query mobuf --ntn_query_once
```

**Step 2. Add your payloads.** Each value after `--mobuf` is a separate payload. This adds two, `hello` and `world`:

```bash
python ntn_modbus_master_sample.py --port <PORT> --mobuf hello world --ntn_query mobuf --ntn_query_once
```

To queue one payload that contains spaces, put it in quotes. This adds a single payload, `hello world`:

```bash
python ntn_modbus_master_sample.py --port <PORT> --mobuf "hello world" --ntn_query mobuf --ntn_query_once
```

**Step 3. Set how many times each payload is sent per pass** (`--mocount`):

```bash
python ntn_modbus_master_sample.py --port <PORT> --mocount 3 --ntn_query nmo --ntn_query_once
```

During a pass, the dongle sends the first payload N times, 5 s apart. Then it removes that payload from the queue and moves on to the next one. With `--mocount 3` and the two payloads `hello` and `world`, one pass sends:

```
hello, hello, hello, world, world, world      (5 s apart)
```

- `N` is `1`–`100`. `0` sets it back to the firmware default of `5`. The value is saved on the dongle, so you only need to set it once.
- Pick N so the queue fits in a pass. Sending takes about (number of payloads × N × 5 s), and a pass lasts only a few minutes. Whatever doesn't fit stays in the queue for the next pass.
- When the queue is empty, the firmware sends a GNSS position report (`GNSS,lat,lon,alt`) N times instead.
- Your server will receive duplicates: each payload can arrive up to N times.

**Step 4. Check after the pass:**

```bash
python ntn_modbus_master_sample.py --port <PORT> --ntn_query mobuf nmo --ntn_query_once
```

`MOBUF` should show a shorter queue, and `NMO` should show a higher `mo_sent_count` and a new `last_sent_ts`.

Steps 1–3 also work as one command:

```bash
python ntn_modbus_master_sample.py --port <PORT> --mobuf_clear --mobuf hello world --mocount 3 --ntn_query mobuf nmo --ntn_query_once
```

Keep payloads short. Large payloads take longer to send, so they may not all go out N times before the satellite sets.

### 3.4 Downlink

Downlinks are only received during a pass. Start the listener before the AOS that `NEXTPASS` reports and leave it running until after LOS:

```bash
python ntn_modbus_master_sample.py --port <PORT> --dl --ntn_query nstate --interval 60
```

**The downlink window is short.** The dongle only listens while it's attached, and it leaves the pass about 15 s after its last uplink, or 10 s before LOS at the latest. So your server has to send the downlink **right after it receives the dongle's uplink**. A downlink sent at any other time during the pass will most likely be missed.

---

## Chapter 4 — LoRa settings and query (A2 / A2 plus)

LoRa is supported only on **A2** and **A2 plus**. A1 and A1 plus have no LoRa module. All settings and keys come from `lora.ini` in the script directory. If the file is missing, the script creates it with defaults.

**These commands don't exit on their own.** Each one does its job, then continues into the status loop. Press **Ctrl+C** once the result is logged. If you leave it running, use `--interval <seconds>` to set how often the loop repeats (default 600 s).

### 4.1 Edit `lora.ini`

```ini
[LORA]
frequency = 923200000
sf = 9
ch_plan = 0   # 0=AS923, 1=US915, 2=AU915, 3=EU868, 4=KR920, 5=IN865, 6=RU864

[PRIVATE_KEY]
# ABP: <name> = <slot>:<devaddr>:<nwkskey>:<appskey>
device0 = 0:<devaddr>:<nwkskey>:<appskey>

[OTAA_EUI]
# OTAA (LoRa FW >= V1.3.0): <name> = <slot>:<DevEUI>:<AppEUI>:<AppKey>
device0 = 0:<DevEUI>:<AppEUI>:<AppKey>

[PUBLIC_KEY]
pubkey = <hex_key>:<hex_key>
```

Slots are `0`–`30` on LoRa firmware V1.3.2 or newer, and `0`–`15` on older firmware. The script reads the firmware version first. It skips, with a warning, any slot above the limit and any OTAA entry on firmware older than V1.3.0.

### 4.2 Module settings (frequency, SF, channel plan)

```bash
python ntn_modbus_master_sample.py --port <PORT> --lora_setup
```

### 4.3 Node keys

```bash
# Write ABP keys + OTAA EUIs from [PRIVATE_KEY] / [OTAA_EUI]
pyt
hon ntn_modbus_master_sample.py --port <PORT> --lora_node_setup

# Read back all slots (0-30 on FW >= V1.3.2, 0-15 on older FW)
python ntn_modbus_master_sample.py --port <PORT> --lora_node_query

# Wipe all slots
python ntn_modbus_master_sample.py --port <PORT> --lora_node_cleanup
```

The setup and cleanup commands also log the LoRa firmware version, whether OTAA is supported, and the node count.

### 4.4 Public key

```bash
python ntn_modbus_master_sample.py --port <PORT> --lora_pubkey_setup     # write from [PUBLIC_KEY]
python ntn_modbus_master_sample.py --port <PORT> --lora_pubkey_cleanup   # wipe
```

### 4.5 Receive LoRa data

Poll the LoRa module for node data in each status loop iteration:

```bash
python ntn_modbus_master_sample.py --port <PORT> --lora --interval 60
```

---

## More

- All options: `python ntn_modbus_master_sample.py --help` and [README.md](README.md)
