# Building with Weft

How to run Weft's own node, build a bridge or device on it, and what it
keeps on disk. The API reference is `cargo doc --workspace --no-deps --open`.

Weft's node runs on Linux and presents itself as an Ethernet device, with
IPv6. It has no Bluetooth, Thread or NFC transport yet, so it is
commissioned over the network it is already on ([PLAN.md](PLAN.md)).

## Try it

You need device attestation credentials. Real products get theirs under
the Alliance's rules; the repository holds test ones, for vendor 0xFFF1 and
product 0x8000. Controllers warn about test credentials or refuse them,
depending on the controller.

```sh
V=crates/weft-cert/tests/vectors
cargo run -p weft-node --bin weft-node -- provision --dir ./node \
    --dac $V/dac.der --pai $V/pai.der --dac-key $V/dac.key.der \
    --test-cd-key $V/cd-signer.key.der --test-cd-cert $V/cd-signer.der \
    --vendor-id 0xFFF1 --product-id 0x8000
cargo run -p weft-node --bin weft-node -- run \
    --dir ./node --interface eth0 --demo bridge
```

`provision` prints the QR code string and the manual pairing code. With
the standard flow, `run` opens the commissioning window by itself when it
starts without a fabric. The window closes after a while: restart the node,
or send it SIGUSR1, to open it again.

## The `weft-node` program

Every option takes a value. An unknown option is an error. Numbers may be
decimal or hexadecimal (`0x`), except in `--utc-offset` and `--terms`. The
program exits with 0 after an orderly stop, and with 1 and a message on
standard error otherwise.

### `weft-node provision`

Makes a node's factory data. Running it again on the same directory makes
new factory data, with a new pairing code, and leaves `state.tlv` as it is.

| Option | Meaning | Default |
| --- | --- | --- |
| `--dir DIR` | Where the node's files go; made if missing | required |
| `--dac FILE`, `--pai FILE` | Device and intermediate attestation certificates, DER or PEM | required |
| `--dac-key FILE` | The device attestation private key, DER or PEM | required |
| `--cd FILE` | The Certification Declaration | this, or the next two |
| `--test-cd-key FILE`, `--test-cd-cert FILE` | Sign a test Certification Declaration with this key and certificate | |
| `--device-type N` | The device type a test declaration names | 0x0016 |
| `--vendor-id N`, `--product-id N` | Must match the certificates | required |
| `--vendor-name S`, `--product-name S` | Shown to the user | `Weft`, `Weft node` |
| `--serial S` | Serial number | none |
| `--hardware-version N`, `--hardware-version-string S` | | 1, `1` |
| `--software-version N`, `--software-version-string S` | | 1, the crate's version |
| `--flow F` | Commissioning flow: `standard`, `user-intent` or `custom` | `standard` |
| `--passcode N`, `--discriminator N` | Setup passcode, and discriminator (0 to 4095) | random |
| `--iterations N` | PBKDF iterations of the passcode verifier | 1000 |
| `--supported-fabrics N` | How many fabrics the node can join | 5 |

### `weft-node run`

| Option | Meaning | Default |
| --- | --- | --- |
| `--dir DIR` | The provisioned directory | required |
| `--interface NAME` | The network interface to publish on | required |
| `--port N` | The Matter port, UDP and TCP | 5540 |
| `--tcp on\|off` | Matter over TCP as well as UDP | `on` |
| `--utc-offset S` | Local time less UTC, in seconds | 0 |
| `--terms V:BITS` | Terms and conditions to accept: version and required acknowledgements, decimal | none |
| `--demo bridge` | Run the made-up bridge | root node only |
| `--app-pipe FIFO` | A pipe the demo reads commands from, one JSON object a line | none |

| Signal | Effect |
| --- | --- |
| SIGTERM, SIGINT | Stops in order: the ShutDown event goes out first |
| SIGUSR1 | The user asks for the commissioning window |
| SIGUSR2 | Goes to the application; the demo adds or removes a lamp |

## Files and state

| File | Written by | Contents |
| --- | --- | --- |
| `factory.tlv` | `provision` | Device information, attestation certificates and private key, passcode verifier |
| `onboarding.txt` | `provision` | QR code string and manual pairing code. The node does not read it: move it somewhere safe |
| `state.tlv` | the running node | Everything the node must remember, fabric private keys included |

All three are readable by their owner only. Back up `factory.tlv` and
`state.tlv` together, with the node stopped, and never run two nodes from
copies of the same files: both would be the same node to every controller.

`state.tlv` is replaced whole on each save (temporary file, sync, rename),
so a power cut leaves the old record or the new one. It is one Matter TLV
structure:

| Tag | Holds |
| --- | --- |
| 0 | Record version, now 1 |
| 1 | Node core: fabrics, keys and root cluster data (a TLV record with a version of its own) |
| 2, 5 | Access Control entries; Extension entries |
| 3, 4 | Event number reservation; ConfigurationVersion |
| 6 | Endpoint numbers by application key |
| 7 | Non-volatile data of each endpoint's clusters |
| 8, 9 | Secret for generated unique IDs; digest of the root endpoint |
| 10 | Endpoints hidden from each fabric |

The table is for diagnosis. Do not write the file from outside: change
state through the node. A node refuses a record whose version it does not
know. Fields added since version 1 began are optional, so a newer build
reads an older file. An older build ignores a field it does not know and
drops it at its next save, so back up before going back a version.

An application can keep the record elsewhere by implementing
`runtime::Store`, which loads and saves it as one block of bytes. A save
must happen whole or not at all.

## Build your own

[`crates/weft-node/examples/bridge.rs`](../crates/weft-node/examples/bridge.rs)
is a complete small bridge, with a lamp and a temperature sensor. Provision
a directory as above, then:

```sh
cargo run -p weft-node --example bridge -- ./node eth0
```

Weft is not on crates.io. Depend on it by commit:

```toml
[dependencies]
weft-node = { git = "https://github.com/Monofin/weft", rev = "<commit>" }
```

and likewise for the other crates you name, such as `weft-im`, `weft-tlv`
and `weft-dnssd`, all at the same commit.

### The steps

1. **Start.** Decode the `FactoryData`, make a `Config` and a `Store`, and
   create the `Node`.
2. **Expose the devices.** Build a `Device` from its clusters, have
   `Node::device` make them, put them in an `Endpoint` with its device
   types, and give it to `Node::expose` with a key. The node checks the
   endpoint against the Device Library, and an error names what is missing.
3. **Say you have finished** with `Node::exposure_restored`, after exposing
   everything at start. Devices from the last run that are not back count
   as removed.
4. **Run.** `io::run_with` drives the node and calls your `Application`.

Keys matter. The endpoint number belongs to the key across restarts, and is
never given to another key, so use something that never changes, such as
the device's hardware address. `Node::withdraw` takes a device away but
keeps its number; `Node::forget` gives the number up for good.

### Commands and reports

There are two ways to tie an endpoint to its device:

| | Default | `Device::following_reports()` |
| --- | --- | --- |
| Attributes change | When the command is accepted | When you report what the device did |
| The controller's answer | At once | When you complete the command |
| You take work from | `Node::take_effects` | `Node::take_commands`, and `take_effects` for writes |
| Suits | A device the node itself controls | A device across another network, which may fail or be slow |

For a device that follows its reports:

1. Take the `DeviceCommand`. Its `effects` say what to do, and `cluster`,
   `command` and `fields` hold the command as it was received.
2. Send it to the device.
3. When the device answers, call `Node::report_attribute` with its new
   state, then `Node::complete_command` with the ticket and `Ok(())`. If it
   failed, complete with a status such as `FAILURE` and report nothing.

Ticket 0 is a group command: carry it out, but there is nobody to answer.
Report changes made at the device itself in the same way, without a
command.

### Threads and your own loop

The node is single threaded. Other threads or tasks hand it work through a
channel of yours and an `io::Waker`, and the loop then calls
`Application::woken`.

To use your own loop, for instance an async runtime, drive the node with
`io::bind_matter`, `bind_mdns`, `recv_matter`, `send_all`,
`sync_multicast`, `watch_interfaces` and `interfaces_changed`. After giving
the node anything, call `send_all`, then sleep until a socket is readable
or `Node::poll_timeout` comes. `io::run_with` is the model to follow.

### Useful to a user interface

| Need | Call |
| --- | --- |
| Open the commissioning window | `Node::open_window_by_user` |
| List fabrics; see whether the window is open | `Node::core`, then `fabrics` and `window()` |
| Show a device as unreachable | `Node::set_reachable` |
| Hide endpoints from one fabric | `Node::set_hidden` (read [deviations.md](deviations.md) first) |
| Delivery figures for each controller | `Node::peer_delivery` |
| Sessions and subscriptions as they come and go | `Node::set_lifecycle_observer` |
| Factory reset | `Node::factory_reset` |

Weft logs through the `log` crate. Install a logger to see why a
commissioning attempt was refused; the `weft-node` program installs none.

## What may change

Weft has had no release, and its crates are at 0.1.0. Pin a commit, and
expect the Rust API and the command line to change between commits. Two
things already say more: `lifecycle` documents its events as stable, adding
to them only, and both stored records carry a version, as described above.

Elements the specification marks provisional are behind the `provisional`
feature of `weft-node` and `weft-controller`, off by default. They cannot
be certified.
