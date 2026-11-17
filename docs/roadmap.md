# Roadmap

## Where it stands

The receiver works end to end with only our firmware on the MT7996: up to
320 Msps of 14-bit IQ from any of the three bands, packed on the radio to fit
one 10 GbE link, received completely by the host, shown live in the browser.
Mid-stream controls tune the LO, set AGC or manual gain, set the analog filter
and switch bands. A load brings a power-cycled radio up in about 2 s; streams
start and stop without a reload. No MediaTek code is loaded, and nothing
transmits.

Around that: a stream fits the link the unit's port negotiates (160 Msps
lossless and 320 Msps at 14 bits per I/Q pair on 5 Gbit/s, fewer bits below
that); the front LED says what the unit is doing; an installed unit is
updated over ssh, root and loader, with every update undone unless confirmed;
its login key is set, switched off and erased with the reset button, so a unit
can be handed over with no key on it; and a SoapySDR module gives the stream
to other programs. The serial console is still needed for a first
installation, the first loader and the kernel image.

## How the firmware became ours

1. **Our code on the MT7996.** The ROM does not authenticate the patch's hook
   table; a hook that makes the RAM-image CRC check pass lets our WM and WA
   load. A third hook counts the DSP as started, so none of MediaTek's DSP
   image is needed.
2. **Discovery.** A minimal WM of ours could replay register state captured
   from MediaTek's initialisation, and a radio warmed by MediaTek's firmware
   received; a power-cycled one received once the ROM patch's radio init and
   the A-die writes of MediaTek's load were replayed too. That showed what
   matters, and was not the product.
3. **Trace and decode.** MediaTek's firmware was traced on a power-cycled unit,
   every D-die register access (the WM core's own debug triggers) and every
   A-die SPI access (the ROM's SPI slots) in one ordered log with the code
   address of each, one calibration item at a time over 69 cold loads. Every
   procedure of the load was then regenerated record for record from
   MediaTek's code and tables, taking only read values and the EEPROM as
   inputs: the ROM patch's radio init, the common and per-band PHY init, the
   A-die RF init, every calibration item, the channel sets, and the capture
   set-up of the SPECTRUM command. Their registers and fields are in
   `include/hw/`.
4. **Reduce.** Measured on the bench against MediaTek's firmware: reception
   needs the RF init, the R-cal and RC calibrations and the synthesizer; the
   DC-offset calibration lowers the DC spur; the TTG IQ calibration's filters
   sit after the capture tap and do not touch the stream; every TX calibration,
   PHY table A, the 320 MHz background receiver and the channel set's MAC words
   can go. The MAC's receive path must be enabled (its transmit path stays
   off).
5. **Write it.** Each procedure was written in C for our WM from the headers,
   and checked access for access against the trace on the host before it ran
   on hardware. On a power-cycled unit the result leaves the radio as
   MediaTek's load does, register for register apart from measured
   calibration codes, and receives as well on every band.
6. **Commands.** Streams, band set-up, rate and RF control (tune, gain,
   filter, trim, band switch) are commands to our firmware, one per parameter,
   with no channel numbers; the host writes no radio
   register, and the vendor path (MediaTek's firmware, the replay, the
   SPECTRUM prime, the REG_ACCESS edit, the vendor download) is gone.

## Next

### A unit in someone else's hands

- **Login keys from the host.** The list is changed on the unit, over ssh
  (`w1700k-login add`, `drop`). A host tool for it, and a signed request that
  adds or drops a key, are not built.
- **Signed releases, the rest.** A keyed unit holds a list of keys with
  scopes, takes only a release a release key of it sealed, and takes a new
  list only from a root or keys key of the one it holds (`init/sign`,
  `init/bench`, `seal/`). Whitehat Hardware's development keys are issued and
  sign away from the build host, and their first list is sealed
  (`seal/development/`). Open: no release sealed by those keys has been on a
  unit yet, and no list of theirs, only throwaway ones; the unit checks the loader
  against the manifest but not the root, which is its own, built on the host
  from the release's, so the check waits for one root that fits every unit
  (the item above); and nothing yet fetches the newest release and the
  rotations for a host to hand to its unit.
- **Keyed units, before one ships.** Found by review and not built:
  - *What is current, published.* The statement of the newest list and
    release is built and has been through a unit with the development keys:
    a good one kept, one out of date said and stopping nothing, a stale copy
    disregarded, and a unit shown a newer list refusing releases until given
    it (`seal/README.md`). Not yet done: an address where statements are
    published and the habit of sealing one each week; and all of it for the
    production domain.
  - *The first list, checked by machine.* The bench shows fingerprints and a
    person compares them. For a unit that ships, the tool should hold the
    list to a signed record of the keys issued, as an exact set.
  - *A way to ship.* One step that installs a sealed release and no login
    key, keys the unit, and sets its release number, so that none of it
    depends on remembering a flag. Keying a unit again at the bench resets
    its release number to 0, which is right for a unit being set up and a
    way back to an old release for one that shipped: in this mode it must
    not.
  - *Which list was the last.* A unit keeps its lists sealed and reads the
    one it holds by their seals, so nothing altered in its storage reads as a
    list. A file cut back to where an earlier list ended still reads as that
    earlier list, and somebody else's whole chain reads as theirs: nothing
    outside the storage says which list a unit held last.
  - *Development and production.* Nothing in a unit or an envelope says which
    it is: only the list a unit was given does.
  - *A unit that lost its list* is pointed at `--unsigned`, which checks
    nothing, though the release it is offered carries the whole chain of
    lists from the first.
- **The kernel image over ssh.** It is a volume beside the root and could be
  staged and confirmed the same way; today it takes the console.
- **The first loader over ssh.** It is the one part a unit in the field can
  never have replaced. Two things would change that, and both have to be in
  place before a unit leaves, since stock's boot command and the first loader
  are written from the console:
  - Stock U-Boot carries on after a `bootm` that fails (measured: an image with
    a wrong hash, and erased flash, both return to the script, and `bootm
    damaged; bootm good` boots the good one). A boot command that tries
    `loader` and then `loader-b` would therefore survive a first loader torn by
    a power cut, and a confirmed second loader could then rewrite the first.
  - A watchdog armed by the first loader before it starts the second, so that
    one that hangs is reset without a hand on the plug.
- **The paths not yet run on a unit:** a console install with
  `--no-login-key`, an RSA key handed over by the loader (both pass the
  tests and the loader's model), and a list of keys being written when the
  plug is pulled. That last one was run with a forced restart, with no sync,
  at a random moment of the write: 50 times, and each time the unit held the
  list it had or the new one, read by its seals. A forced restart leaves the
  flash chip powered, so a write it was in the middle of is finished; a
  pulled plug does not, and takes a hand.

### The low-power radio

Decided: the EFR32MG21 (Bluetooth LE, Zigbee, Thread) is held in reset by the
loader at every boot unless its owner's switch says on, and its serial port is
there only then; `w1700k-efr32 link` hands that port to a host over ssh
(`platform/README.md`, `host/w1700k/README.md`). Nothing on the unit speaks to
it. To take up later:

- **A stack on the unit.** With the factory firmware (a Bluetooth co-processor
  that takes commands over the port) a small client on the unit could scan or
  advertise without anything else installed. A standard Bluetooth host, a
  Thread border router or a Zigbee coordinator on the unit needs other firmware
  in the radio and far more in the root (shared libraries, IPv6, a message
  bus); on the host they need only the link.
- **Other firmware in it**, which is what Thread, Zigbee or a standard
  Bluetooth controller would need. The factory image cannot be read back over
  the port, only through the debug header on the board: it is saved first.
- **Transmitting.** Anything that makes the radio advertise, scan actively or
  connect transmits at 2.4 GHz beside the unit's own 2.4 GHz antennas: its
  owner's decision each time, and the 2.4 GHz band's captures will show it.

### The GPS receiver

Decided: the receiver is off by default, switched off by the loader at every
boot unless its owner's switch says on, and its serial port is there only
then; `w1700k-gps link` hands that port to a host over ssh, where
`w1700k gps pty` makes it a device for gpsd, pygpsclient or any program that
reads a serial GPS (`platform/README.md`, `host/w1700k/README.md`). Nothing
on the unit reads it. To take up later:

- **A reader on the unit**, for a unit that should know its own place or time
  without a host attached.
- **What it is for.** Telling the units of a fleet apart and saying where each
  is; handing position and time to the host with the samples; time-stamping
  captures. There is no pulse-per-second line to the SoC that we know of.
- **What it is never for.** It is not a trust input: nothing a unit accepts
  is judged by GPS time, which anyone nearby can transmit. And where a unit
  is leaves the unit only by its owner's choice.

### The control plane

- **Unit-side control daemon.** The control plane is small (load, configure,
  start, stop, RF commands). A daemon on the unit can serve it on a socket, so
  the host no longer needs ssh for it, and a login key is for administration
  alone.
- **A dedicated command ring.** Commands use words in the firmware's mailbox
  page, relayed by the stream pump while it runs. A WFDMA command/event ring
  pair of its own (or the MT7996's second PCIe host interface) would give
  events and queueing. It would also let code be called on the WM during a
  stream, which the mailbox cannot do: the WM is inside the producer then.
- **Sample rate mid-stream.** A new sample rate is a RATE between streams; it
  could run inside a stream as a resumable program.

### Using the samples

- **Lower sample rates.** The stream and the SoapySDR module offer the
  radio's own rates, 40 Msps and up, which many SDR programs cannot take.
  Decimation in the stream service would serve them.
- **Calibrated levels.** dBFS to dBm per band and gain setting.
- **Frequency coverage.** Measured LO coverage is 2.081–2.748 GHz and
  4.647–7.576 GHz (unit A; above 7.41 GHz by the lock flag only). Below and between needs external conversion, or capture of the
  2.4 GHz monitor receiver (chain 4 of band 0), whose own PLL is known but whose
  capture path is not.
- **Fewer datagrams.** At 320 Msps on 5 Gbit/s the host takes 127,000
  datagrams a second, and a single-queue adapter is where slices are lost.
  Two of the radio's chunks to a datagram would halve that.

### Processing on the chip

- **The DSP cores.** Three RISC-V cores, one per band. A memory-to-memory
  DMA path into a core's data memory was found by a contributor
  (`tools/dsp/`), and core 0 now uses it: beside a stream it takes the
  spectrum of a chunk now and then and keeps account of what is in the air
  (`firmware/README.md`, "Occupancy"; `w1700k occupancy`). Cores 1 and 2
  run the same program and are asked nothing yet.
- **The other two radios at once.** A stream captures one band. A second
  capture engine can take a snapshot of another band into the SYSRAM window
  while the stream runs, and the DMA path reaches cores 1 and 2 from there:
  done by hand from the host on a unit, all three radios' spectra right and
  the stream whole. In the firmware it would give occupancy on all three
  bands at once.
- **What else the cores are for.** Not the stream itself: the path carries
  0.9 GB/s against the 1.28 of 320 Msps, and a core has four clock cycles a
  sample at 160 Msps. A share of the chunks, one way, is enough for a
  detector: a squelch or trigger for a capture, a faster level meter for
  the shift of the split packing.

### Understanding the radio

- **The tables as formulas.** SETUP still applies MediaTek's per-frequency-group
  and per-bandwidth-class tables (and a TUNE does not reload the group tables);
  each should become a computed function of the LO and the sample rate.
- **More of the radio understood.** Many A-die registers of the RF init tables
  have no known function yet; they carry offset names and MediaTek's values.

### Proving it

- **Long runs.** A 24-hour stream with the export validated. The longest so
  far is 9 h 23 min at 320 Msps on a 5 Gbit/s link, the samples not checked:
  1 slice in 3.6 million lost, every one of them a datagram the host's adapter
  missed ([the measurements](../tools/r8152-rtl8159/README.md)).
- **Links not yet run.** The 2.5 and 1 Gbit/s rows of the link table are
  arithmetic; 10 Gbit/s was run into a second unit as the far end, not into a
  host.
- **The second loader's failures** have now happened on a unit and recovered
  as the loader's model said: one that hangs, one that never boots the system,
  and a `loader-b` damaged at rest in four ways, each repaired over ssh
  afterwards (`init/README.md`, "The loader"). Still only in the model: power
  lost while the first loader writes or removes `loader-b`. And a loader that
  hangs for good waits for someone to cut the power; nothing resets the unit.

## Release checklist

- [x] Only our firmware on the MT7996, bringing the radio up from cold by
      itself, controlled only through commands.
- [x] Our firmware reaches registers only by their header names.
- [ ] Every known register named in `include/hw/` (offset names stand in where
      the function is unknown).
- [x] A clean clone builds (`make`) and passes `make check`; its firmware is
      byte-identical to the development tree's.
- [ ] The same on a fresh machine (only the development machine has built it).
- [x] Install and return to stock run on a second unit (a W1700K2).
- [x] Updates run on a second unit (a W1700K2 from the factory: installed,
      every stream mode, then `init/flash --ssh`).
- [ ] Recovery (`init/flash --recovery`) run on a second unit.
- [ ] A W25N04LV unit (some W1700K2s) read raw and installed: the part, its
      spare layout and its vendor bad-block reserve are supported from three
      community driver tables and the W1700K's stock U-Boot, none read on one.
